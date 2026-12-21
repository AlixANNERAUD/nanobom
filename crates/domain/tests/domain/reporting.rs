//! Reporting candidates under the Cyber Resilience Act: detection, isolation between
//! organizations and roles.

use chrono::Utc;
use nanobom_domain::{
    Error,
    access::{Actor, Reader, Role},
    exploitation::{Evidence, ExploitationSource},
    memberships, organizations, projects,
    reporting::{self, candidate_identifier},
    testing, tokens,
    users::{self, NewUser},
};
use nanobom_entity::{
    exploitation, findings, project_versions, reporting_candidates, reporting_events,
    vulnerabilities,
};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder,
};

const CVE: &str = "CVE-2026-0001";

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

/// A vulnerability record with aliases.
async fn vulnerability(database: &DatabaseConnection, id: &str, aliases: &[&str]) {
    vulnerabilities::ActiveModel {
        id: Set(id.to_owned()),
        modified: Set(Utc::now().fixed_offset()),
        aliases: Set(serde_json::to_string(aliases).unwrap()),
        summary: Set(Some(format!("Summary of {id}"))),
        severity: Set("high".to_owned()),
        record: Set("{}".to_owned()),
        fetched_at: Set(Utc::now().fixed_offset()),
        ..Default::default()
    }
    .insert(database)
    .await
    .unwrap();
}

/// CISA KEV lists the CVE.
async fn known_exploited(database: &DatabaseConnection, cve: &str) {
    exploitation::ActiveModel {
        cve_id: Set(cve.to_owned()),
        known_exploited: Set(true),
        kev_date_added: Set(Some("2026-12-01".to_owned())),
        kev_ransomware: Set(true),
        ..Default::default()
    }
    .insert(database)
    .await
    .unwrap();
}

/// Where a finding is: a project and one of its versions.
#[derive(Clone, Copy)]
struct Place {
    project: i64,
    version: i64,
}

/// A finding of `lodash` (or of `package`, with `Some`) with a status and an ignore
/// justification.
async fn finding(
    database: &DatabaseConnection,
    place: Place,
    vulnerability_id: &str,
    (status, justification): (&str, Option<&str>),
    package: Option<&str>,
) {
    findings::ActiveModel {
        project_id: Set(place.project),
        version_id: Set(Some(place.version)),
        purl: Set(format!("pkg:npm/{}@1.0.0", package.unwrap_or("lodash"))),
        ecosystem: Set("npm".to_owned()),
        vulnerability_id: Set(vulnerability_id.to_owned()),
        status: Set(status.to_owned()),
        severity: Set("high".to_owned()),
        first_seen_at: Set(Utc::now().fixed_offset()),
        last_seen_at: Set(Utc::now().fixed_offset()),
        ignore_justification: Set(justification.map(str::to_owned)),
        ..Default::default()
    }
    .insert(database)
    .await
    .unwrap();
}

const OPEN: (&str, Option<&str>) = ("open", None);

/// The canonical identifiers of a project's candidates, sorted.
async fn candidates(database: &DatabaseConnection, project: i64) -> Vec<String> {
    reporting_candidates::Entity::find()
        .filter(reporting_candidates::Column::ProjectId.eq(project))
        .order_by_asc(reporting_candidates::Column::VulnerabilityId)
        .all(database)
        .await
        .unwrap()
        .into_iter()
        .map(|candidate| {
            assert_eq!(candidate.state, "candidate");
            candidate.vulnerability_id
        })
        .collect()
}

/// Acme, with a member and a viewer, and its project `web`; Globex, owned by another user.
struct Fixture {
    database: DatabaseConnection,
    owner: Actor,
    member: Actor,
    viewer: Actor,
    stranger: Actor,
    acme: i64,
    globex: i64,
    web: Place,
}

async fn fixture() -> Fixture {
    let database = testing::database().await;
    let owner = user(&database, "owner").await;
    let member = user(&database, "member").await;
    let viewer = user(&database, "viewer").await;
    let stranger = user(&database, "stranger").await;
    let acme = organizations::create(&database, &owner, "acme", "Acme")
        .await
        .unwrap()
        .id;
    let globex = organizations::create(&database, &stranger, "globex", "Globex")
        .await
        .unwrap()
        .id;
    memberships::add(&database, &owner, acme, "member", Role::Member)
        .await
        .unwrap();
    memberships::add(&database, &owner, acme, "viewer", Role::Viewer)
        .await
        .unwrap();
    let project = projects::create(&database, &owner, acme, "web", "Web")
        .await
        .unwrap()
        .id;
    let version = testing::latest_version(&database, project).await;
    Fixture {
        database,
        owner,
        member,
        viewer,
        stranger,
        acme,
        globex,
        web: Place { project, version },
    }
}

#[test]
fn a_candidate_is_named_by_the_smallest_exploited_identifier() {
    let evidence = |identifier: &str| Evidence {
        source: ExploitationSource::Kev,
        identifier: identifier.to_owned(),
        since: None,
        ransomware: false,
    };
    let listed = [evidence("CVE-2026-0002"), evidence("cve-2026-0001")];
    assert_eq!(candidate_identifier(&listed).as_deref(), Some(CVE));
    assert_eq!(candidate_identifier(&[]), None);
}

#[tokio::test]
async fn only_exploited_vulnerabilities_affecting_a_reportable_version_make_candidates() {
    let fixture = fixture().await;
    let database = &fixture.database;
    let web = fixture.web;
    let old = Place {
        version: project_versions::ActiveModel {
            project_id: Set(web.project),
            name: Set("1.0".to_owned()),
            latest: Set(false),
            active: Set(false),
            created_at: Set(Utc::now().fixed_offset()),
            dependencies_partial: Set(false),
            ..Default::default()
        }
        .insert(database)
        .await
        .unwrap()
        .id,
        ..web
    };
    for number in 1..=6 {
        let cve = format!("CVE-2026-100{number}");
        vulnerability(database, &format!("GHSA-{number}"), &[&cve]).await;
        if number != 6 {
            known_exploited(database, &cve).await;
        }
    }
    finding(database, web, "GHSA-1", OPEN, None).await;
    // Ignored without a justification: an accepted risk, the product is still affected.
    finding(database, web, "GHSA-2", ("ignored", None), None).await;
    let not_affected = ("ignored", Some("code_not_reachable"));
    finding(database, web, "GHSA-3", not_affected, None).await;
    finding(database, web, "GHSA-4", ("fixed", None), None).await;
    finding(database, old, "GHSA-5", OPEN, None).await;
    // Not known exploited.
    finding(database, web, "GHSA-6", OPEN, None).await;

    // Off by default: nothing is detected.
    assert!(reporting::detect(database, None).await.unwrap().is_empty());
    let enabled = reporting::is_enabled(database, &fixture.viewer, fixture.acme);
    assert!(!enabled.await.unwrap());

    let created = reporting::set_enabled(database, &fixture.owner, fixture.acme, true)
        .await
        .unwrap();
    assert_eq!(created.len(), 2);
    assert_eq!(
        candidates(database, web.project).await,
        ["CVE-2026-1001", "CVE-2026-1002"]
    );
    let enabled = reporting::is_enabled(database, &fixture.viewer, fixture.acme);
    assert!(enabled.await.unwrap());
    // One `detected` event each, without an actor.
    let events = reporting_events::Entity::find()
        .all(database)
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|event| event.kind == "detected" && event.actor_user_id.is_none())
    );

    // Detection is idempotent.
    assert!(reporting::detect(database, None).await.unwrap().is_empty());
}

#[tokio::test]
async fn aliases_of_one_vulnerability_make_one_candidate() {
    let fixture = fixture().await;
    let database = &fixture.database;
    vulnerability(database, "GHSA-1", &[CVE]).await;
    vulnerability(database, CVE, &["GHSA-1"]).await;
    known_exploited(database, CVE).await;
    finding(database, fixture.web, "GHSA-1", OPEN, None).await;
    finding(database, fixture.web, CVE, OPEN, Some("lodash-es")).await;
    let created = reporting::set_enabled(database, &fixture.owner, fixture.acme, true)
        .await
        .unwrap();
    assert_eq!(created.len(), 1);
    assert_eq!(candidates(database, fixture.web.project).await, [CVE]);
}

#[tokio::test]
async fn a_candidate_is_named_by_the_exploited_cve_not_by_the_first_alias() {
    let fixture = fixture().await;
    let database = &fixture.database;
    // Only the larger CVE is exploited; an advisory names both, another record only it.
    let exploited = "CVE-2026-0009";
    vulnerability(database, "GHSA-1", &[CVE, exploited]).await;
    vulnerability(database, "GHSA-2", &[exploited]).await;
    known_exploited(database, exploited).await;
    finding(database, fixture.web, "GHSA-1", OPEN, None).await;
    finding(database, fixture.web, "GHSA-2", OPEN, Some("lodash-es")).await;
    let created = reporting::set_enabled(database, &fixture.owner, fixture.acme, true)
        .await
        .unwrap();
    assert_eq!(created.len(), 1);
    assert_eq!(candidates(database, fixture.web.project).await, [exploited]);
}

#[tokio::test]
async fn a_candidate_stays_when_its_version_stops_being_active() {
    let fixture = fixture().await;
    let database = &fixture.database;
    vulnerability(database, "GHSA-1", &[CVE]).await;
    known_exploited(database, CVE).await;
    finding(database, fixture.web, "GHSA-1", OPEN, None).await;
    reporting::set_enabled(database, &fixture.owner, fixture.acme, true)
        .await
        .unwrap();
    project_versions::Entity::update_many()
        .col_expr(project_versions::Column::Active, false.into())
        .exec(database)
        .await
        .unwrap();
    assert!(reporting::detect(database, None).await.unwrap().is_empty());
    assert_eq!(candidates(database, fixture.web.project).await, [CVE]);
}

#[tokio::test]
async fn admins_configure_reporting_of_their_organization_only() {
    let fixture = fixture().await;
    let database = &fixture.database;
    let (acme, stranger) = (fixture.acme, &fixture.stranger);
    assert!(matches!(
        reporting::is_enabled(database, stranger, acme).await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        reporting::set_enabled(database, stranger, acme, true).await,
        Err(Error::NotFound)
    ));
    for actor in [&fixture.member, &fixture.viewer] {
        assert!(matches!(
            reporting::set_enabled(database, actor, acme, true).await,
            Err(Error::Forbidden)
        ));
    }
    // A token reads the setting of its own organization only.
    let token = tokens::create(database, stranger, fixture.globex, None, "CI")
        .await
        .unwrap();
    let token = tokens::authenticate(database, &token.secret)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        reporting::is_enabled(database, Reader::from(&token), acme).await,
        Err(Error::NotFound)
    ));
    let own = reporting::is_enabled(database, Reader::from(&token), fixture.globex);
    assert!(!own.await.unwrap());

    // Turning it on in Globex detects nothing in Acme.
    vulnerability(database, "GHSA-1", &[CVE]).await;
    known_exploited(database, CVE).await;
    finding(database, fixture.web, "GHSA-1", OPEN, None).await;
    let created = reporting::set_enabled(database, stranger, fixture.globex, true)
        .await
        .unwrap();
    assert!(created.is_empty());
    assert!(candidates(database, fixture.web.project).await.is_empty());
}

#[tokio::test]
async fn turning_reporting_off_stops_detection_and_keeps_candidates() {
    let fixture = fixture().await;
    let database = &fixture.database;
    vulnerability(database, "GHSA-1", &[CVE]).await;
    known_exploited(database, CVE).await;
    finding(database, fixture.web, "GHSA-1", OPEN, None).await;
    reporting::set_enabled(database, &fixture.owner, fixture.acme, true)
        .await
        .unwrap();
    reporting::set_enabled(database, &fixture.owner, fixture.acme, false)
        .await
        .unwrap();
    vulnerability(database, "GHSA-2", &["CVE-2026-2001"]).await;
    known_exploited(database, "CVE-2026-2001").await;
    finding(database, fixture.web, "GHSA-2", OPEN, Some("express")).await;
    assert!(reporting::detect(database, None).await.unwrap().is_empty());
    assert_eq!(candidates(database, fixture.web.project).await, [CVE]);
}
