//! The audit archive of a project version: what it holds, what its manifest says, and who may
//! read it.

use std::collections::BTreeMap;

use chrono::Utc;
use nanobom_domain::{
    Error,
    access::Actor,
    audit_archive::{Archive, Selection, collect},
    findings::{self, Justification},
    inventory::{self, UploadSource},
    organizations, projects, testing, tokens,
    users::{self, NewUser},
};
use nanobom_entity::{findings as findings_entity, sbom_documents, upload_tokens, vulnerabilities};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::zip::read;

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
    project: i64,
    token: upload_tokens::Model,
}

async fn fixture() -> Fixture {
    let database = testing::database().await;
    let owner = user(&database, "owner").await;
    let acme = organizations::create(&database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let web = projects::create(&database, &owner, acme.id, "web", "Web shop")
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
        project: web.id,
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
                source_commit: Some("9f2c1ab".to_owned()),
                ..UploadSource::default()
            },
        )
        .await
        .unwrap()
        .upload_id
    }

    /// An open finding on the latest version, ignored by the owner.
    async fn ignored_finding(&self) -> i64 {
        vulnerabilities::ActiveModel {
            id: Set("GHSA-0000-0000-0001".to_owned()),
            modified: Set(Utc::now().fixed_offset()),
            published: Set(Some(Utc::now().fixed_offset())),
            summary: Set(Some("Summary".to_owned())),
            aliases: Set("[]".to_owned()),
            severity: Set("high".to_owned()),
            cvss_score: Set(Some(7.5)),
            cvss_version: Set(Some("3.1".to_owned())),
            cvss_vector: Set(Some(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".to_owned(),
            )),
            record: Set("{}".to_owned()),
            fetched_at: Set(Utc::now().fixed_offset()),
            ..Default::default()
        }
        .insert(&self.database)
        .await
        .unwrap();
        let finding = findings_entity::ActiveModel {
            project_id: Set(self.project),
            version_id: Set(Some(
                testing::latest_version(&self.database, self.project).await,
            )),
            purl: Set("pkg:npm/lodash@4.17.20".to_owned()),
            ecosystem: Set("npm".to_owned()),
            vulnerability_id: Set("GHSA-0000-0000-0001".to_owned()),
            status: Set("open".to_owned()),
            severity: Set("high".to_owned()),
            first_seen_at: Set(Utc::now().fixed_offset()),
            last_seen_at: Set(Utc::now().fixed_offset()),
            ..Default::default()
        }
        .insert(&self.database)
        .await
        .unwrap()
        .id;
        findings::ignore(
            &self.database,
            &self.owner,
            finding,
            "only used by the build",
            Some(Justification::CodeNotReachable),
            None,
        )
        .await
        .unwrap();
        finding
    }

    async fn archive(
        &self,
        reader: &Actor,
        version: Option<&str>,
        selection: Selection,
    ) -> Vec<u8> {
        let collected = collect(&self.database, reader, "acme", "web", version, selection)
            .await
            .unwrap();
        stream(&self.database, collected, b"<html>report</html>").await
    }
}

/// The whole archive, as a server streams it.
async fn stream(
    database: &DatabaseConnection,
    collected: nanobom_domain::audit_archive::Collected,
    report: &[u8],
) -> Vec<u8> {
    let mut archive = Archive::new(collected, report.to_vec(), Utc::now()).unwrap();
    let mut bytes = Vec::new();
    while let Some(chunk) = archive.next_chunk(database).await.unwrap() {
        bytes.extend(chunk);
    }
    bytes
}

fn entries(archive: &[u8]) -> BTreeMap<String, Vec<u8>> {
    read(archive)
        .into_iter()
        .map(|entry| (entry.name, entry.content))
        .collect()
}

#[tokio::test]
async fn the_archive_holds_the_documents_the_vex_the_report_and_the_history() {
    let fixture = fixture().await;
    let first = sbom("cyclonedx-npm.json");
    let second = sbom("cyclonedx-py.json");
    let first_upload = fixture.upload(&first, Some("1.0")).await;
    let second_upload = fixture.upload(&second, Some("1.0")).await;
    let finding = fixture.ignored_finding().await;
    // Another version of the same project is not part of the archive of 1.0.
    fixture.upload(&sbom("syft.json"), Some("2.0")).await;

    let archive = fixture
        .archive(&fixture.owner, Some("1.0"), Selection::All)
        .await;
    // The archive is read with an independent reader that checks every size and checksum.
    let entries = entries(&archive);
    let names: Vec<&str> = entries.keys().map(String::as_str).collect();
    assert_eq!(names.len(), 6, "{names:?}");
    assert!(names.contains(&"manifest.json"));
    assert!(names.contains(&"vex.cdx.json"));
    assert!(names.contains(&"report.html"));
    assert!(names.contains(&"finding-history.json"));
    assert_eq!(entries["report.html"], b"<html>report</html>");
    let documents: Vec<&String> = entries
        .keys()
        .filter(|name| name.starts_with("sbom/"))
        .collect();
    assert_eq!(documents.len(), 2);

    // The manifest names the documents of the version, oldest first, with their digests.
    let manifest: Value = serde_json::from_slice(&entries["manifest.json"]).unwrap();
    assert_eq!(manifest["format"], "nanobom-audit-archive");
    assert_eq!(manifest["format_version"], 1);
    assert_eq!(manifest["organization"], "acme");
    assert_eq!(manifest["project"]["slug"], "web");
    assert_eq!(manifest["project"]["name"], "Web shop");
    assert_eq!(manifest["version"], "1.0");
    assert_eq!(manifest["documents"], "all");
    let uploads = manifest["sbom"].as_array().unwrap();
    assert_eq!(uploads.len(), 2);
    assert_eq!(uploads[0]["upload"], first_upload);
    assert_eq!(uploads[1]["upload"], second_upload);
    for (upload, original) in uploads.iter().zip([&first, &second]) {
        assert_eq!(upload["source_commit"], "9f2c1ab");
        assert_eq!(upload["media_type"], "application/vnd.cyclonedx+json");
        assert_eq!(upload["size"], original.len());
        assert_eq!(upload["sha256"], hexadecimal(original));
        assert_eq!(upload["omitted"], Value::Null);
        assert_eq!(upload["removed_at"], Value::Null);
        // The token that sent the document, by name.
        assert_eq!(upload["uploaded_by_token"], "CI");
        let file = upload["file"].as_str().unwrap();
        assert!(
            file.starts_with("sbom/") && file.ends_with(".cdx.json"),
            "{file}"
        );
        assert_eq!(
            &entries[file], original,
            "{file} is the document as received"
        );
    }
    // The digests of the generated entries match the entries.
    for file in manifest["files"].as_array().unwrap() {
        let name = file["name"].as_str().unwrap();
        assert_eq!(file["size"], entries[name].len(), "{name}");
        assert_eq!(file["sha256"], hexadecimal(&entries[name]), "{name}");
    }
    let listed: Vec<&str> = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed,
        ["vex.cdx.json", "report.html", "finding-history.json"]
    );

    // The VEX document is the export of the version.
    let vex: Value = serde_json::from_slice(&entries["vex.cdx.json"]).unwrap();
    assert_eq!(vex["bomFormat"], "CycloneDX");
    assert_eq!(vex["metadata"]["component"]["version"], "1.0");
    assert_eq!(vex["vulnerabilities"][0]["id"], "GHSA-0000-0000-0001");
    let history: Value = serde_json::from_slice(&entries["finding-history.json"]).unwrap();
    assert_eq!(history[0]["finding"], finding);
}

#[tokio::test]
async fn the_history_lists_each_finding_with_who_changed_it_and_why() {
    let fixture = fixture().await;
    fixture.upload(&sbom("cyclonedx-npm.json"), None).await;
    let finding = fixture.ignored_finding().await;
    let archive = fixture
        .archive(&fixture.owner, None, Selection::Latest)
        .await;
    let history: Value =
        serde_json::from_slice(&entries(&archive)["finding-history.json"]).unwrap();
    let history = history.as_array().unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0]["finding"], finding);
    assert_eq!(history[0]["vulnerability"], "GHSA-0000-0000-0001");
    assert_eq!(history[0]["purl"], "pkg:npm/lodash@4.17.20");
    assert_eq!(history[0]["status"], "ignored");
    let events = history[0]["events"].as_array().unwrap();
    let ignored = events.last().unwrap();
    assert_eq!(ignored["kind"], "ignored");
    assert_eq!(ignored["actor"], "owner");
    assert_eq!(ignored["reason"], "only used by the build");
    assert_eq!(ignored["justification"], "code_not_reachable");
}

#[tokio::test]
async fn the_latest_selection_keeps_the_newest_document_only() {
    let fixture = fixture().await;
    let first = sbom("cyclonedx-npm.json");
    let second = sbom("cyclonedx-py.json");
    fixture.upload(&first, None).await;
    let newest = fixture.upload(&second, None).await;

    let archive = fixture
        .archive(&fixture.owner, None, Selection::Latest)
        .await;
    let entries = entries(&archive);
    let documents: Vec<&String> = entries
        .keys()
        .filter(|name| name.starts_with("sbom/"))
        .collect();
    assert_eq!(documents.len(), 1);
    assert_eq!(entries[documents[0]], second);
    let manifest: Value = serde_json::from_slice(&entries["manifest.json"]).unwrap();
    assert_eq!(manifest["documents"], "latest");
    assert_eq!(manifest["version"], "");
    assert_eq!(manifest["sbom"].as_array().unwrap().len(), 1);
    assert_eq!(manifest["sbom"][0]["upload"], newest);
}

#[tokio::test]
async fn a_document_that_is_not_kept_is_listed_and_left_out() {
    let fixture = fixture().await;
    let first = sbom("cyclonedx-npm.json");
    let removed = fixture.upload(&first, None).await;
    let kept = fixture.upload(&sbom("cyclonedx-py.json"), None).await;
    // What the retention does: the content goes, the proof stays.
    let row = sbom_documents::Entity::find_by_id(removed)
        .one(&fixture.database)
        .await
        .unwrap()
        .unwrap();
    let mut row: sbom_documents::ActiveModel = row.into();
    row.content = Set(None);
    row.removed_at = Set(Some(Utc::now().fixed_offset()));
    row.update(&fixture.database).await.unwrap();
    // An upload that never had a document, as before nanobom kept them.
    let before = fixture.upload(&sbom("syft.json"), None).await;
    sbom_documents::Entity::delete_many()
        .filter(sbom_documents::Column::UploadId.eq(before))
        .exec(&fixture.database)
        .await
        .unwrap();

    let archive = fixture.archive(&fixture.owner, None, Selection::All).await;
    let entries = entries(&archive);
    assert_eq!(
        entries
            .keys()
            .filter(|name| name.starts_with("sbom/"))
            .count(),
        1
    );
    let manifest: Value = serde_json::from_slice(&entries["manifest.json"]).unwrap();
    let uploads = manifest["sbom"].as_array().unwrap();
    assert_eq!(uploads.len(), 3);
    assert_eq!(uploads[0]["upload"], removed);
    assert_eq!(uploads[0]["omitted"], "removed");
    assert!(uploads[0]["removed_at"].is_string());
    assert_eq!(uploads[0]["file"], Value::Null);
    assert_eq!(uploads[0]["sha256"], hexadecimal(&first));
    assert_eq!(uploads[1]["upload"], kept);
    assert_eq!(uploads[1]["omitted"], Value::Null);
    assert_eq!(uploads[2]["upload"], before);
    assert_eq!(uploads[2]["omitted"], "no_document");
    assert_eq!(uploads[2]["sha256"], Value::Null);
}

#[tokio::test]
async fn the_manifest_names_the_token_until_it_is_deleted() {
    let fixture = fixture().await;
    fixture.upload(&sbom("cyclonedx-npm.json"), None).await;
    upload_tokens::Entity::delete_by_id(fixture.token.id)
        .exec(&fixture.database)
        .await
        .unwrap();

    let archive = fixture.archive(&fixture.owner, None, Selection::All).await;
    let manifest: Value = serde_json::from_slice(&entries(&archive)["manifest.json"]).unwrap();
    // The upload and its document stay; only the name of the token is gone.
    assert_eq!(manifest["sbom"][0]["uploaded_by_token"], Value::Null);
    assert!(manifest["sbom"][0]["file"].is_string());
}

#[tokio::test]
async fn a_document_removed_while_the_archive_streams_aborts_it() {
    let fixture = fixture().await;
    let upload = fixture.upload(&sbom("cyclonedx-npm.json"), None).await;
    let collected = collect(
        &fixture.database,
        &fixture.owner,
        "acme",
        "web",
        None,
        Selection::All,
    )
    .await
    .unwrap();
    let mut archive = Archive::new(collected, Vec::new(), Utc::now()).unwrap();
    sbom_documents::Entity::delete_by_id(upload)
        .exec(&fixture.database)
        .await
        .unwrap();
    // The manifest comes first; the document next.
    archive
        .next_chunk(&fixture.database)
        .await
        .unwrap()
        .unwrap();
    assert!(archive.next_chunk(&fixture.database).await.is_err());
}

#[tokio::test]
async fn reading_an_archive_needs_access_to_the_project() {
    let fixture = fixture().await;
    fixture.upload(&sbom("syft.json"), None).await;
    let outsider = user(&fixture.database, "outsider").await;
    for version in [None, Some("1.0")] {
        assert!(matches!(
            collect(
                &fixture.database,
                &outsider,
                "acme",
                "web",
                version,
                Selection::All
            )
            .await,
            Err(Error::NotFound)
        ));
    }
    // An unknown version is not found either.
    assert!(matches!(
        collect(
            &fixture.database,
            &fixture.owner,
            "acme",
            "web",
            Some("9.9"),
            Selection::All
        )
        .await,
        Err(Error::NotFound)
    ));
    // A token of the organization reads.
    collect(
        &fixture.database,
        nanobom_domain::access::Reader::from(&fixture.token),
        "acme",
        "web",
        None,
        Selection::All,
    )
    .await
    .unwrap();
}

#[test]
fn the_selection_is_parsed_from_its_name() {
    assert_eq!(Selection::parse("all"), Some(Selection::All));
    assert_eq!(Selection::parse("latest"), Some(Selection::Latest));
    assert_eq!(Selection::parse("everything"), None);
    assert_eq!(Selection::All.as_str(), "all");
}
