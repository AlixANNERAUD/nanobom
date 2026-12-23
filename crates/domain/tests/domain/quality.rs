//! The quality report ([`nanobom_domain::quality`]) stored with an upload.

use nanobom_domain::{
    access::Actor,
    inventory::{self, UploadSource},
    organizations,
    quality::{Check, Report, Tally},
    testing, tokens,
    users::{self, NewUser},
};

/// A report in which every document check is met and no component is listed.
fn report() -> Report {
    let mut tally = Tally::default();
    for check in
        Check::all().filter(|check| check.scope() == nanobom_domain::quality::Scope::Document)
    {
        tally.document(check, true);
    }
    tally.component([Check::ComponentVersion]);
    tally.finish()
}

#[tokio::test]
async fn the_report_is_stored_with_the_upload_and_returned() {
    let database = testing::database().await;
    let owner = users::create(
        &database,
        NewUser {
            username: "owner".to_owned(),
            ..NewUser::default()
        },
        false,
    )
    .await
    .unwrap();
    let owner = Actor::from_user(&owner);
    let organization = organizations::create(&database, &owner, "acme", "Acme")
        .await
        .unwrap()
        .id;
    let created = tokens::create(&database, &owner, organization, None, "CI")
        .await
        .unwrap();
    let token = tokens::authenticate(&database, &created.secret)
        .await
        .unwrap()
        .unwrap();
    let document = br#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1}"#;

    // An SBOM that no check covers: no result is stored or returned.
    let mut unchecked = inventory::parse(document).unwrap();
    unchecked.quality = None;
    let outcome = inventory::ingest(
        &database,
        &token,
        "acme",
        "web",
        unchecked,
        UploadSource::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.quality, None);

    let mut sbom = inventory::parse(document).unwrap();
    sbom.quality = Some(report());
    let outcome = inventory::ingest(
        &database,
        &token,
        "acme",
        "web",
        sbom,
        UploadSource::default(),
    )
    .await
    .unwrap();
    let assessment = outcome.quality.clone().unwrap();
    assert_eq!(assessment, report().assess());

    let history = inventory::uploads(&database, &owner, outcome.project_id)
        .await
        .unwrap();
    assert_eq!(history[0].quality, Some(report().to_stored()));
    assert_eq!(history[1].quality, None);
    assert_eq!(
        Report::from_stored(history[0].quality.as_deref()).map(|stored| stored.assess()),
        Some(assessment)
    );
}
