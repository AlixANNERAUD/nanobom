//! Reporting candidates under the Cyber Resilience Act: detection, states, deadlines,
//! isolation between organizations and roles.

use chrono::{TimeDelta, Utc};
use nanobom_domain::{
    Error,
    access::{Actor, Reader, Role},
    exploitation::ExploitationSource,
    findings::Status,
    memberships, organizations, projects,
    reporting::{self, EventKind, State, Step},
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

    // Detection is idempotent, and writes no event for a candidate it did not create.
    assert!(reporting::detect(database, None).await.unwrap().is_empty());
    let events = reporting_events::Entity::find().all(database).await;
    assert_eq!(events.unwrap().len(), 2);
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
async fn each_exploited_cve_of_an_advisory_is_a_candidate_of_its_own() {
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
    let first = reporting_candidates::Entity::find().one(database).await;
    let first = first.unwrap().unwrap();

    // The smaller CVE of the advisory is listed later: a candidate of its own, and the first
    // keeps its identifier and its detection time.
    known_exploited(database, CVE).await;
    assert_eq!(reporting::detect(database, None).await.unwrap().len(), 1);
    assert_eq!(
        candidates(database, fixture.web.project).await,
        [CVE, exploited]
    );
    let kept = reporting_candidates::Entity::find_by_id(first.id)
        .one(database)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (kept.vulnerability_id, kept.detected_at),
        (first.vulnerability_id, first.detected_at)
    );
    // A finding belongs to every candidate whose CVE its record names.
    let viewer = &fixture.viewer;
    let detail = reporting::detail(database, viewer, first.id).await.unwrap();
    assert_eq!(detail.findings.len(), 2);
    let list = reporting::list(database, viewer, fixture.acme)
        .await
        .unwrap();
    let second = list
        .iter()
        .find(|candidate| candidate.vulnerability_id == CVE);
    let detail = reporting::detail(database, viewer, second.unwrap().id).await;
    assert_eq!(detail.unwrap().findings.len(), 1);
}

#[tokio::test]
async fn a_cve_that_the_euvd_lists_first_keeps_its_candidate_when_kev_lists_it() {
    let fixture = fixture().await;
    let database = &fixture.database;
    vulnerability(database, "GHSA-1", &[CVE]).await;
    exploitation::ActiveModel {
        cve_id: Set(CVE.to_owned()),
        euvd_exploited: Set(true),
        euvd_id: Set(Some("EUVD-2026-0001".to_owned())),
        ..Default::default()
    }
    .insert(database)
    .await
    .unwrap();
    finding(database, fixture.web, "GHSA-1", OPEN, None).await;
    let created = reporting::set_enabled(database, &fixture.owner, fixture.acme, true)
        .await
        .unwrap();
    assert_eq!(created.len(), 1);
    assert_eq!(candidates(database, fixture.web.project).await, [CVE]);

    let mut row: exploitation::ActiveModel = exploitation::Entity::find_by_id(CVE)
        .one(database)
        .await
        .unwrap()
        .unwrap()
        .into();
    row.known_exploited = Set(true);
    row.update(database).await.unwrap();
    assert!(reporting::detect(database, None).await.unwrap().is_empty());
    assert_eq!(candidates(database, fixture.web.project).await, [CVE]);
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

/// Acme with reporting on and one candidate for `CVE` in `web`, found through `GHSA-1`.
async fn with_candidate() -> (Fixture, i64) {
    let fixture = fixture().await;
    let database = &fixture.database;
    vulnerability(database, "GHSA-1", &[CVE]).await;
    known_exploited(database, CVE).await;
    finding(database, fixture.web, "GHSA-1", OPEN, None).await;
    let created = reporting::set_enabled(database, &fixture.owner, fixture.acme, true)
        .await
        .unwrap();
    (fixture, created[0])
}

#[tokio::test]
async fn a_candidate_shows_its_evidence_findings_and_provisional_deadlines() {
    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    let detail = reporting::detail(database, &fixture.viewer, id)
        .await
        .unwrap();
    assert!(!detail.can_manage);
    assert_eq!(detail.organization_slug, "acme");
    assert_eq!(detail.summary.as_deref(), Some("Summary of GHSA-1"));
    assert_eq!(detail.evidence.len(), 1);
    assert_eq!(detail.evidence[0].source, ExploitationSource::Kev);
    assert!(detail.evidence[0].ransomware);
    assert_eq!(detail.findings.len(), 1);
    assert_eq!(detail.findings[0].vulnerability_id, "GHSA-1");
    assert_eq!(detail.findings[0].status, Status::Open);
    let candidate = &detail.candidate;
    assert_eq!(candidate.state, State::Candidate);
    assert_eq!(candidate.project_slug, "web");
    let steps: Vec<Step> = candidate.deadlines.iter().map(|d| d.step).collect();
    assert_eq!(steps, Step::ALL);
    assert!(
        candidate
            .deadlines
            .iter()
            .all(|deadline| deadline.provisional)
    );
    let detected = candidate.detected_at;
    assert_eq!(
        candidate.deadlines[0].due_at,
        Some(detected + TimeDelta::hours(24))
    );
    assert_eq!(
        candidate.deadlines[1].due_at,
        Some(detected + TimeDelta::hours(72))
    );
    assert_eq!(candidate.deadlines[2].due_at, None);
    assert_eq!(candidate.next_deadline().unwrap().step, Step::EarlyWarning);
    assert!(!candidate.deadlines[0].is_overdue(Utc::now()));
    let later = Utc::now() + TimeDelta::hours(25);
    assert!(candidate.deadlines[0].is_overdue(later));
    assert_eq!(detail.events.len(), 1);
    assert_eq!(detail.events[0].kind, EventKind::Detected);

    // A fixed finding no longer affects the product; the candidate stays.
    findings::Entity::update_many()
        .col_expr(findings::Column::Status, "fixed".into())
        .exec(database)
        .await
        .unwrap();
    let detail = reporting::detail(database, &fixture.member, id)
        .await
        .unwrap();
    assert!(detail.can_manage);
    assert!(detail.findings.is_empty());
    assert_eq!(detail.evidence.len(), 1);
}

#[tokio::test]
async fn candidates_are_read_within_reach_only() {
    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    let stranger = &fixture.stranger;
    assert!(matches!(
        reporting::detail(database, stranger, id).await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        reporting::list(database, stranger, fixture.acme).await,
        Err(Error::NotFound)
    ));
    assert!(
        reporting::list(database, stranger, fixture.globex)
            .await
            .unwrap()
            .is_empty()
    );
    let listed = reporting::list(database, &fixture.viewer, fixture.acme)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, id);
    let owner = &fixture.owner;
    projects::create(database, owner, fixture.acme, "docs", "Docs")
        .await
        .unwrap();
    // A project token reads the candidates of its own project only.
    let scope = tokens::Scope::Read;
    let token =
        tokens::create_with_scope(database, owner, fixture.acme, Some("docs"), "docs", scope)
            .await
            .unwrap();
    let token = tokens::authenticate(database, &token.secret)
        .await
        .unwrap()
        .unwrap();
    let reader = Reader::from(&token);
    assert!(
        reporting::list(database, reader, fixture.acme)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        reporting::detail(database, reader, id).await,
        Err(Error::NotFound)
    ));
}
