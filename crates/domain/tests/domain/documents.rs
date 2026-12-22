//! The SBOM documents kept with uploads: stored as received, read back with the authorization of
//! the project's other data.

use std::io::Read;

use nanobom_domain::{
    Error,
    access::{Actor, Reader},
    documents::{self, CYCLONEDX_MEDIA_TYPE, SPDX_MEDIA_TYPE},
    inventory::{self, UploadSource},
    organizations, projects, testing,
    tokens::{self, Scope},
    users::{self, NewUser},
    versions,
};
use nanobom_entity::{sbom_documents, upload_tokens};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, DatabaseConnection, EntityTrait, IntoActiveModel,
    PaginatorTrait,
};
use sha2::{Digest, Sha256};

fn sbom(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/sboms/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).expect("the fixture")
}

fn hexadecimal(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

async fn user(database: &DatabaseConnection, username: &str) -> Actor {
    let user = users::create(
        database,
        NewUser {
            username: username.to_owned(),
            ..NewUser::default()
        },
        false,
    )
    .await
    .unwrap();
    Actor::from_user(&user)
}

struct Fixture {
    database: DatabaseConnection,
    owner: Actor,
    organization: i64,
    web: i64,
    token: upload_tokens::Model,
}

async fn fixture_with_project() -> Fixture {
    let database = testing::database().await;
    let owner = user(&database, "owner").await;
    let acme = organizations::create(&database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let web = projects::create(&database, &owner, acme.id, "web", "Web")
        .await
        .unwrap();
    let created = tokens::create(&database, &owner, acme.id, None, "CI")
        .await
        .unwrap();
    let token = tokens::authenticate(&database, &created.secret)
        .await
        .unwrap()
        .unwrap();
    Fixture {
        database,
        owner,
        organization: acme.id,
        web: web.id,
        token,
    }
}

impl Fixture {
    async fn upload(&self, document: &[u8], version: Option<&str>) -> i64 {
        inventory::ingest(
            &self.database,
            &self.token,
            "acme",
            "web",
            inventory::parse(document).unwrap(),
            UploadSource {
                version: version.map(str::to_owned),
                ..UploadSource::default()
            },
        )
        .await
        .unwrap()
        .upload_id
    }
}

fn read_all(mut document: documents::Document) -> Vec<u8> {
    let mut bytes = Vec::new();
    document.take_reader().read_to_end(&mut bytes).unwrap();
    bytes
}

#[tokio::test]
async fn a_document_is_stored_as_received_with_its_digest() {
    let fixture = fixture_with_project().await;
    // Not minified: the bytes of the upload are kept, whitespace included.
    let received = sbom("cyclonedx-npm.json");
    let upload = fixture.upload(&received, None).await;

    let document = documents::of_upload(&fixture.database, &fixture.owner, "acme", "web", upload)
        .await
        .unwrap();
    assert_eq!(document.media_type, CYCLONEDX_MEDIA_TYPE);
    assert_eq!(document.extension(), "cdx.json");
    assert_eq!(document.size, received.len() as u64);
    assert_eq!(document.digest, hexadecimal(&received));
    assert_eq!(document.upload.id, upload);
    assert_eq!(document.organization_slug, "acme");
    assert_eq!(document.project_slug, "web");
    assert_eq!(read_all(document), received);
}

#[tokio::test]
async fn an_spdx_document_has_the_spdx_media_type() {
    let fixture = fixture_with_project().await;
    let received = sbom("syft-spdx.json");
    let upload = fixture.upload(&received, None).await;

    let document = documents::of_upload(&fixture.database, &fixture.owner, "acme", "web", upload)
        .await
        .unwrap();
    assert_eq!(document.media_type, SPDX_MEDIA_TYPE);
    assert_eq!(document.extension(), "spdx.json");
    assert_eq!(read_all(document), received);
}

#[tokio::test]
async fn the_document_is_stored_compressed() {
    let fixture = fixture_with_project().await;
    let received = sbom("syft.json");
    fixture.upload(&received, None).await;

    let row = sbom_documents::Entity::find()
        .one(&fixture.database)
        .await
        .unwrap()
        .unwrap();
    let stored = row.content.expect("the content");
    assert!(
        stored.len() < received.len() / 2,
        "{} stored bytes for {} received",
        stored.len(),
        received.len()
    );
}

#[tokio::test]
async fn a_rejected_document_stores_nothing() {
    let fixture = fixture_with_project().await;
    assert!(inventory::parse(b"not json").is_err());
    // A valid document that the upload refuses: the version name is not valid.
    let outcome = inventory::ingest(
        &fixture.database,
        &fixture.token,
        "acme",
        "web",
        inventory::parse(&sbom("cyclonedx-npm.json")).unwrap(),
        UploadSource {
            version: Some("not valid".to_owned()),
            ..UploadSource::default()
        },
    )
    .await;
    assert!(matches!(outcome, Err(Error::Invalid(_))), "{outcome:?}");
    assert_eq!(
        sbom_documents::Entity::find()
            .count(&fixture.database)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn every_upload_keeps_its_document_and_the_latest_of_a_version_is_the_newest() {
    let fixture = fixture_with_project().await;
    let first = sbom("cyclonedx-npm.json");
    let second = sbom("cyclonedx-py.json");
    let other_version = sbom("syft.json");
    let first_upload = fixture.upload(&first, Some("1.0")).await;
    let second_upload = fixture.upload(&second, Some("1.0")).await;
    fixture.upload(&other_version, Some("2.0")).await;

    let old = documents::of_upload(
        &fixture.database,
        &fixture.owner,
        "acme",
        "web",
        first_upload,
    )
    .await
    .unwrap();
    assert_eq!(old.version, "1.0");
    assert_eq!(read_all(old), first);

    let latest = documents::latest_of_version(
        &fixture.database,
        &fixture.owner,
        "acme",
        "web",
        Some("1.0"),
    )
    .await
    .unwrap();
    assert_eq!(latest.upload.id, second_upload);
    assert_eq!(read_all(latest), second);

    // `None` is the project's latest version, the one created last.
    let latest =
        documents::latest_of_version(&fixture.database, &fixture.owner, "acme", "web", None)
            .await
            .unwrap();
    assert_eq!(latest.version, "2.0");
    assert_eq!(read_all(latest), other_version);

    assert!(matches!(
        documents::latest_of_version(
            &fixture.database,
            &fixture.owner,
            "acme",
            "web",
            Some("9.9")
        )
        .await,
        Err(Error::NotFound)
    ));
}

#[tokio::test]
async fn an_upload_without_a_document_is_not_found() {
    let fixture = fixture_with_project().await;
    let upload = fixture.upload(&sbom("syft.json"), None).await;
    // What an upload made before nanobom kept documents looks like.
    sbom_documents::Entity::delete_by_id(upload)
        .exec(&fixture.database)
        .await
        .unwrap();

    assert!(matches!(
        documents::of_upload(&fixture.database, &fixture.owner, "acme", "web", upload).await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        documents::latest_of_version(&fixture.database, &fixture.owner, "acme", "web", None).await,
        Err(Error::NotFound)
    ));
}

#[tokio::test]
async fn deleting_a_version_or_a_project_deletes_its_documents() {
    let fixture = fixture_with_project().await;
    fixture
        .upload(&sbom("cyclonedx-npm.json"), Some("1.0"))
        .await;
    fixture.upload(&sbom("syft.json"), Some("2.0")).await;
    let count = || async {
        sbom_documents::Entity::find()
            .count(&fixture.database)
            .await
            .unwrap()
    };
    assert_eq!(count().await, 2);

    versions::delete(&fixture.database, &fixture.owner, fixture.web, "1.0")
        .await
        .unwrap();
    assert_eq!(count().await, 1);

    projects::delete(&fixture.database, &fixture.owner, fixture.web)
        .await
        .unwrap();
    assert_eq!(count().await, 0);
}

#[tokio::test]
async fn reading_a_document_needs_access_to_the_project() {
    let fixture = fixture_with_project().await;
    let upload = fixture.upload(&sbom("syft.json"), None).await;

    // Another organization's owner, and a user in no organization: not found, never forbidden.
    let stranger = user(&fixture.database, "stranger").await;
    let globex = organizations::create(&fixture.database, &stranger, "globex", "Globex")
        .await
        .unwrap();
    let outsider = user(&fixture.database, "outsider").await;
    for reader in [&stranger, &outsider] {
        assert!(matches!(
            documents::of_upload(&fixture.database, reader, "acme", "web", upload).await,
            Err(Error::NotFound)
        ));
        assert!(matches!(
            documents::latest_of_version(&fixture.database, reader, "acme", "web", None).await,
            Err(Error::NotFound)
        ));
    }

    // The upload id is no way around the project: it must belong to the project in the path.
    projects::create(&fixture.database, &stranger, globex.id, "other", "Other")
        .await
        .unwrap();
    assert!(matches!(
        documents::of_upload(&fixture.database, &stranger, "globex", "other", upload).await,
        Err(Error::NotFound)
    ));
}

#[tokio::test]
async fn tokens_read_documents_within_their_reach() {
    let fixture = fixture_with_project().await;
    let upload = fixture.upload(&sbom("syft.json"), None).await;
    projects::create(
        &fixture.database,
        &fixture.owner,
        fixture.organization,
        "api",
        "API",
    )
    .await
    .unwrap();

    let mut readers = Vec::new();
    for (project, scope) in [
        (None, Scope::Read),
        (Some("web"), Scope::Read),
        (Some("api"), Scope::Read),
    ] {
        let created = tokens::create_with_scope(
            &fixture.database,
            &fixture.owner,
            fixture.organization,
            project,
            "reader",
            scope,
        )
        .await
        .unwrap();
        readers.push(
            tokens::authenticate(&fixture.database, &created.secret)
                .await
                .unwrap()
                .unwrap(),
        );
    }
    // An upload token reads too, as it does everywhere else.
    for token in [&readers[0], &readers[1], &fixture.token] {
        documents::of_upload(
            &fixture.database,
            Reader::from(token),
            "acme",
            "web",
            upload,
        )
        .await
        .unwrap();
    }
    // A token of another project of the organization does not reach this one.
    assert!(matches!(
        documents::of_upload(
            &fixture.database,
            Reader::from(&readers[2]),
            "acme",
            "web",
            upload
        )
        .await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        documents::latest_of_version(
            &fixture.database,
            Reader::from(&readers[2]),
            "acme",
            "web",
            None
        )
        .await,
        Err(Error::NotFound)
    ));
}

#[tokio::test]
async fn summaries_list_the_documents_of_one_project_without_content() {
    let fixture = fixture_with_project().await;
    let document = sbom("syft.json");
    let first = fixture.upload(&document, Some("1.0")).await;
    let second = fixture.upload(&sbom("cyclonedx-py.json"), None).await;
    let other = projects::create(
        &fixture.database,
        &fixture.owner,
        fixture.organization,
        "api",
        "API",
    )
    .await
    .unwrap();
    let other_upload = inventory::ingest(
        &fixture.database,
        &fixture.token,
        "acme",
        "api",
        inventory::parse(&sbom("syft.json")).unwrap(),
        UploadSource::default(),
    )
    .await
    .unwrap()
    .upload_id;

    // The upload of the other project is not in the result, whatever the ids asked for.
    let summaries = documents::summaries(
        &fixture.database,
        &fixture.owner,
        fixture.web,
        &[first, second, other_upload],
    )
    .await
    .unwrap();
    assert_eq!(summaries.len(), 2);
    let summary = &summaries[&first];
    assert_eq!(summary.media_type, CYCLONEDX_MEDIA_TYPE);
    assert_eq!(summary.size, document.len() as u64);
    assert_eq!(summary.digest, hexadecimal(&document));
    assert!(summary.available());
    assert!(summary.stored_size.is_some_and(|size| size > 0));
    assert!(summaries.contains_key(&second));
    // Only the uploads asked for are read.
    assert_eq!(
        documents::summaries(&fixture.database, &fixture.owner, fixture.web, &[first])
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        documents::summaries(
            &fixture.database,
            &fixture.owner,
            other.id,
            &[first, other_upload]
        )
        .await
        .unwrap()
        .len(),
        1
    );

    // A user outside the organization sees nothing: not found, never forbidden.
    let outsider = user(&fixture.database, "outsider").await;
    assert!(matches!(
        documents::summaries(&fixture.database, &outsider, fixture.web, &[first]).await,
        Err(Error::NotFound)
    ));
}

#[tokio::test]
async fn a_removed_document_is_unavailable_in_the_summary_and_to_the_download() {
    let fixture = fixture_with_project().await;
    let upload = fixture.upload(&sbom("syft.json"), None).await;
    let row = sbom_documents::Entity::find()
        .one(&fixture.database)
        .await
        .unwrap()
        .unwrap();
    let mut removed = row.into_active_model();
    removed.content = Set(None);
    removed.removed_at = Set(Some(chrono::Utc::now().fixed_offset()));
    removed.update(&fixture.database).await.unwrap();

    let summaries = documents::summaries(&fixture.database, &fixture.owner, fixture.web, &[upload])
        .await
        .unwrap();
    let summary = &summaries[&upload];
    assert!(!summary.available());
    assert!(summary.stored_size.is_none());
    assert!(summary.removed_at.is_some());
    // The size and the digest remain.
    assert_eq!(summary.digest, hexadecimal(&sbom("syft.json")));
    assert!(matches!(
        documents::of_upload(&fixture.database, &fixture.owner, "acme", "web", upload).await,
        Err(Error::NotFound)
    ));
}

#[tokio::test]
async fn the_upload_history_is_paged_by_the_database() {
    let fixture = fixture_with_project().await;
    let first = fixture.upload(&sbom("syft.json"), Some("1.0")).await;
    let second = fixture
        .upload(&sbom("cyclonedx-py.json"), Some("1.0"))
        .await;
    let third = fixture
        .upload(&sbom("cyclonedx-npm.json"), Some("2.0"))
        .await;

    let page = inventory::uploads_page(&fixture.database, &fixture.owner, fixture.web, 2, 0)
        .await
        .unwrap();
    assert_eq!(page.total, 3);
    let ids: Vec<i64> = page.uploads.iter().map(|upload| upload.id).collect();
    assert_eq!(ids, [third, second]);
    let mut names: Vec<&str> = page.version_names.values().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["1.0", "2.0"]);

    let page = inventory::uploads_page(&fixture.database, &fixture.owner, fixture.web, 2, 2)
        .await
        .unwrap();
    assert_eq!(page.total, 3);
    let ids: Vec<i64> = page.uploads.iter().map(|upload| upload.id).collect();
    assert_eq!(ids, [first]);

    // The latest upload of a version, wherever it is in the history.
    let version = page.uploads[0].version_id.expect("a named version");
    let latest = inventory::latest_upload(&fixture.database, &fixture.owner, fixture.web, version)
        .await
        .unwrap()
        .expect("an upload");
    assert_eq!(latest.id, second);

    let outsider = user(&fixture.database, "outsider").await;
    assert!(matches!(
        inventory::uploads_page(&fixture.database, &outsider, fixture.web, 2, 0).await,
        Err(Error::NotFound)
    ));
}

/// Sets the upload date, to age an upload without waiting.
async fn age(database: &DatabaseConnection, upload: i64, days: i64) {
    let mut row: nanobom_entity::sbom_uploads::ActiveModel =
        nanobom_entity::sbom_uploads::Entity::find_by_id(upload)
            .one(database)
            .await
            .unwrap()
            .unwrap()
            .into();
    row.uploaded_at = sea_orm::ActiveValue::Set(
        (chrono::Utc::now() - chrono::Duration::days(days)).fixed_offset(),
    );
    sea_orm::ActiveModelTrait::update(row, database)
        .await
        .unwrap();
}

async fn kept(database: &DatabaseConnection, upload: i64) -> sbom_documents::Model {
    sbom_documents::Entity::find_by_id(upload)
        .one(database)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn a_period_beyond_the_range_of_dates_removes_nothing() {
    let fixture = fixture_with_project().await;
    let upload = fixture.upload(&sbom("syft.json"), Some("1.0")).await;
    fixture
        .upload(&sbom("cyclonedx-py.json"), Some("1.0"))
        .await;
    age(&fixture.database, upload, 400).await;
    let now = chrono::Utc::now().fixed_offset();
    // The cutoff would be before the first date: no panic, and nothing is old enough.
    let removed = documents::remove_older_than(&fixture.database, now, chrono::Duration::MAX)
        .await
        .unwrap();
    assert_eq!(removed, 0);
    assert!(kept(&fixture.database, upload).await.content.is_some());
}

#[tokio::test]
async fn the_retention_removes_old_content_and_keeps_the_proof() {
    let fixture = fixture_with_project().await;
    let document = sbom("syft.json");
    let old = fixture.upload(&document, Some("1.0")).await;
    let recent = fixture
        .upload(&sbom("cyclonedx-py.json"), Some("1.0"))
        .await;
    // The latest upload of version 1.0, however old, and an old upload of another version.
    let newest = fixture
        .upload(&sbom("cyclonedx-npm.json"), Some("1.0"))
        .await;
    let other_old = fixture.upload(&sbom("syft.json"), Some("2.0")).await;
    age(&fixture.database, old, 400).await;
    age(&fixture.database, recent, 10).await;
    age(&fixture.database, newest, 5).await;
    age(&fixture.database, other_old, 400).await;

    let now = chrono::Utc::now().fixed_offset();
    let removed = documents::remove_older_than(&fixture.database, now, chrono::Duration::days(365))
        .await
        .unwrap();
    // `old` goes. `other_old` is the latest of version 2.0: it stays.
    assert_eq!(removed, 1);
    let row = kept(&fixture.database, old).await;
    assert!(row.content.is_none());
    assert!(row.removed_at.is_some());
    // What proves the document stays.
    assert_eq!(row.size as usize, document.len());
    assert_eq!(row.digest, hexadecimal(&document));
    assert_eq!(row.media_type, CYCLONEDX_MEDIA_TYPE);
    for upload in [recent, newest, other_old] {
        assert!(kept(&fixture.database, upload).await.content.is_some());
    }
    // A removed document is not found, and the summary says why.
    assert!(matches!(
        documents::of_upload(&fixture.database, &fixture.owner, "acme", "web", old).await,
        Err(Error::NotFound)
    ));
    let summaries = documents::summaries(
        &fixture.database,
        &fixture.owner,
        fixture.web,
        &[old, recent],
    )
    .await
    .unwrap();
    assert!(!summaries[&old].available());
    assert!(summaries[&recent].available());

    // A second pass has nothing left to remove, and keeps the time of the first.
    let first_removal = row.removed_at;
    let later = now + chrono::Duration::days(1);
    assert_eq!(
        documents::remove_older_than(&fixture.database, later, chrono::Duration::days(365))
            .await
            .unwrap(),
        0
    );
    assert_eq!(kept(&fixture.database, old).await.removed_at, first_removal);
}

#[tokio::test]
async fn an_old_version_keeps_its_latest_document_and_a_shorter_period_removes_the_others() {
    let fixture = fixture_with_project().await;
    let first = fixture.upload(&sbom("syft.json"), Some("1.0")).await;
    let second = fixture
        .upload(&sbom("cyclonedx-py.json"), Some("1.0"))
        .await;
    age(&fixture.database, first, 40).await;
    age(&fixture.database, second, 30).await;

    let now = chrono::Utc::now().fixed_offset();
    let removed = documents::remove_older_than(&fixture.database, now, chrono::Duration::days(7))
        .await
        .unwrap();
    assert_eq!(removed, 1);
    assert!(kept(&fixture.database, first).await.content.is_none());
    assert!(kept(&fixture.database, second).await.content.is_some());
    // The document of the latest upload is still served.
    documents::latest_of_version(
        &fixture.database,
        &fixture.owner,
        "acme",
        "web",
        Some("1.0"),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn an_upload_that_belongs_to_no_version_has_no_latest_to_protect() {
    let fixture = fixture_with_project().await;
    let upload = fixture.upload(&sbom("syft.json"), None).await;
    age(&fixture.database, upload, 400).await;
    let mut row: nanobom_entity::sbom_uploads::ActiveModel =
        nanobom_entity::sbom_uploads::Entity::find_by_id(upload)
            .one(&fixture.database)
            .await
            .unwrap()
            .unwrap()
            .into();
    row.version_id = sea_orm::ActiveValue::Set(None);
    sea_orm::ActiveModelTrait::update(row, &fixture.database)
        .await
        .unwrap();

    let removed = documents::remove_older_than(
        &fixture.database,
        chrono::Utc::now().fixed_offset(),
        chrono::Duration::days(365),
    )
    .await
    .unwrap();
    assert_eq!(removed, 1);
}
