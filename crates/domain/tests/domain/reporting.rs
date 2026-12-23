//! Reporting candidates under the Cyber Resilience Act: detection, states, deadlines,
//! isolation between organizations and roles.

use chrono::{DateTime, FixedOffset, SubsecRound, TimeDelta, Utc};
use nanobom_domain::{
    Error, Problem,
    access::{Actor, Reader, Role},
    email::Language,
    exploitation::ExploitationSource,
    findings::Status,
    memberships,
    notifications::{self, Delivery, PayloadReportingCandidate, ReportsDuePayload},
    organizations, projects,
    reporting::{self, EventKind, State, Step},
    testing, tokens,
    users::{self, NewUser},
};
use nanobom_entity::{
    exploitation, findings, project_versions, reporting_candidates, reporting_events,
    vulnerabilities,
};
use nanobom_osv::Severity;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder,
};

const CVE: &str = "CVE-2026-0001";

/// A time `delta` before now, in whole seconds: PostgreSQL keeps microseconds, so a time with
/// nanoseconds would not read back equal.
fn ago(delta: TimeDelta) -> DateTime<FixedOffset> {
    (Utc::now() - delta).trunc_subsecs(0).fixed_offset()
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

#[tokio::test]
async fn a_confirmed_candidate_counts_from_awareness_and_records_reports() {
    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    let member = &fixture.member;
    let aware_at = ago(TimeDelta::hours(30));
    reporting::confirm(database, member, id, Some(aware_at), Some("  "))
        .await
        .unwrap();
    let list = reporting::list(database, &fixture.viewer, fixture.acme)
        .await
        .unwrap();
    let candidate = &list[0];
    assert_eq!(candidate.state, State::Confirmed);
    assert_eq!(candidate.aware_at, Some(aware_at));
    assert!(
        candidate
            .deadlines
            .iter()
            .all(|deadline| !deadline.provisional)
    );
    assert_eq!(
        candidate.deadlines[0].due_at,
        Some(aware_at + TimeDelta::hours(24))
    );
    assert!(candidate.deadlines[0].is_overdue(Utc::now()));

    let sent_at = ago(TimeDelta::hours(1));
    let early = Step::EarlyWarning;
    reporting::record_report(database, member, id, early, sent_at, Some("EW-1"))
        .await
        .unwrap();
    let available_at = ago(TimeDelta::minutes(5));
    reporting::record_measure(database, member, id, available_at, None)
        .await
        .unwrap();
    let earlier = ago(TimeDelta::hours(40));
    reporting::change_awareness(database, member, id, earlier, "Found in an older ticket")
        .await
        .unwrap();
    let detail = reporting::detail(database, member, id).await.unwrap();
    let candidate = &detail.candidate;
    assert_eq!(candidate.aware_at, Some(earlier));
    assert_eq!(candidate.deadlines[0].sent_at, Some(sent_at));
    assert!(!candidate.deadlines[0].is_overdue(Utc::now()));
    assert_eq!(
        candidate.deadlines[2].due_at,
        Some(available_at + TimeDelta::days(14))
    );
    assert_eq!(candidate.next_deadline().unwrap().step, Step::Notification);
    let kinds: Vec<EventKind> = detail.events.iter().map(|event| event.kind).collect();
    assert_eq!(
        kinds,
        [
            EventKind::Detected,
            EventKind::Confirmed,
            EventKind::ReportRecorded,
            EventKind::MeasureRecorded,
            EventKind::AwarenessChanged,
        ]
    );
    let report = &detail.events[2];
    assert_eq!(report.step, Some(Step::EarlyWarning));
    assert_eq!(report.occurred_at, Some(sent_at));
    assert_eq!(report.reason.as_deref(), Some("EW-1"));
    assert_eq!(report.actor.as_deref(), Some("member"));
    assert_eq!(detail.events[1].reason, None);

    // Dismissed: no deadlines, the times and reports stay; reopened: undecided again, and the
    // clock still counts from the recorded awareness, also after a confirmation without a time.
    reporting::dismiss(database, member, id, "Not our code path")
        .await
        .unwrap();
    let detail = reporting::detail(database, member, id).await.unwrap();
    assert!(detail.candidate.deadlines.is_empty());
    assert!(detail.candidate.next_deadline().is_none());
    assert_eq!(detail.candidate.aware_at, Some(earlier));
    let refused = reporting::confirm(database, member, id, None, None).await;
    assert!(matches!(refused, Err(Error::Conflict(_))));
    reporting::reopen(database, member, id, "New evidence")
        .await
        .unwrap();
    let detail = reporting::detail(database, member, id).await.unwrap();
    assert_eq!(detail.candidate.state, State::Candidate);
    let early_warning = &detail.candidate.deadlines[0];
    assert!(!early_warning.provisional);
    assert_eq!(early_warning.due_at, Some(earlier + TimeDelta::hours(24)));
    assert_eq!(early_warning.sent_at, Some(sent_at));
    // The detection time is later than the recorded one: it moves the deadlines later.
    let detected_at = detail.candidate.detected_at;
    let result = reporting::confirm(database, member, id, Some(detected_at), None).await;
    assert!(matches!(
        result,
        Err(Error::Invalid(Problem::ReportingReasonRequired))
    ));
    reporting::confirm(database, member, id, None, None)
        .await
        .unwrap();
    let detail = reporting::detail(database, member, id).await.unwrap();
    assert_eq!(detail.candidate.aware_at, Some(earlier));
}

#[tokio::test]
async fn later_and_replaced_times_need_a_reason() {
    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    let member = &fixture.member;
    let mut row: reporting_candidates::ActiveModel = reporting_candidates::Entity::find_by_id(id)
        .one(database)
        .await
        .unwrap()
        .unwrap()
        .into();
    row.detected_at = Set(ago(TimeDelta::hours(3)));
    row.update(database).await.unwrap();
    let reason_required = |result: Result<(), Error>| {
        matches!(
            result,
            Err(Error::Invalid(Problem::ReportingReasonRequired))
        )
    };

    // Aware after detection: the deadlines would end later than nanobom's own.
    let later = ago(TimeDelta::hours(1));
    let result = reporting::confirm(database, member, id, Some(later), None).await;
    assert!(reason_required(result));
    reporting::confirm(database, member, id, Some(later), Some("Triage on call"))
        .await
        .unwrap();

    // A second report or measure time replaces the first, so it needs a note.
    let step = Step::EarlyWarning;
    let first = ago(TimeDelta::minutes(30));
    reporting::record_report(database, member, id, step, first, None)
        .await
        .unwrap();
    let second = ago(TimeDelta::minutes(20));
    let result = reporting::record_report(database, member, id, step, second, None).await;
    assert!(reason_required(result));
    reporting::record_report(database, member, id, step, second, Some("Resent, typo"))
        .await
        .unwrap();
    reporting::record_measure(database, member, id, first, None)
        .await
        .unwrap();
    let result = reporting::record_measure(database, member, id, second, None).await;
    assert!(reason_required(result));

    let detail = reporting::detail(database, member, id).await.unwrap();
    assert_eq!(detail.candidate.deadlines[0].sent_at, Some(second));
    let reports = detail
        .events
        .iter()
        .filter(|event| event.kind == EventKind::ReportRecorded)
        .count();
    assert_eq!(reports, 2, "the history keeps both times");
}

#[tokio::test]
async fn changes_respect_the_state_and_check_their_input() {
    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    let member = &fixture.member;
    let past = ago(TimeDelta::hours(1));
    let future = (Utc::now() + TimeDelta::hours(1)).fixed_offset();
    let conflict = |result: Result<(), Error>, expected: Problem| match result {
        Err(Error::Conflict(problem)) => assert_eq!(problem, expected),
        other => panic!("expected a conflict, got {other:?}"),
    };
    let invalid = |result: Result<(), Error>, expected: Problem| match result {
        Err(Error::Invalid(problem)) => assert_eq!(problem, expected),
        other => panic!("expected invalid input, got {other:?}"),
    };
    // Undecided: no awareness to change, no measure or report to record.
    conflict(
        reporting::change_awareness(database, member, id, past, "reason").await,
        Problem::OnlyConfirmedHasReports,
    );
    conflict(
        reporting::record_measure(database, member, id, past, None).await,
        Problem::OnlyConfirmedHasReports,
    );
    conflict(
        reporting::record_report(database, member, id, Step::Notification, past, None).await,
        Problem::OnlyConfirmedHasReports,
    );
    conflict(
        reporting::reopen(database, member, id, "reason").await,
        Problem::OnlyDismissedCanBeReopened,
    );
    invalid(
        reporting::confirm(database, member, id, Some(future), None).await,
        Problem::TimeInFuture,
    );
    invalid(
        reporting::dismiss(database, member, id, " ").await,
        Problem::ReportingReasonRequired,
    );
    let long = "x".repeat(reporting::MAXIMUM_REASON_LENGTH + 1);
    invalid(
        reporting::confirm(database, member, id, None, Some(&long)).await,
        Problem::ReasonTooLong {
            maximum: reporting::MAXIMUM_REASON_LENGTH,
        },
    );

    // Confirmed without a time: aware since detection.
    reporting::confirm(database, member, id, None, Some("Exploited in the wild"))
        .await
        .unwrap();
    let detail = reporting::detail(database, member, id).await.unwrap();
    assert_eq!(
        detail.candidate.aware_at,
        Some(detail.candidate.detected_at)
    );
    assert_eq!(
        detail.events[1].reason.as_deref(),
        Some("Exploited in the wild")
    );
    conflict(
        reporting::confirm(database, member, id, None, None).await,
        Problem::OnlyCandidateCanBeConfirmed,
    );
    invalid(
        reporting::change_awareness(database, member, id, past, "").await,
        Problem::ReportingReasonRequired,
    );
    invalid(
        reporting::record_report(database, member, id, Step::EarlyWarning, future, None).await,
        Problem::TimeInFuture,
    );
    reporting::dismiss(database, member, id, "reason")
        .await
        .unwrap();
    conflict(
        reporting::dismiss(database, member, id, "reason").await,
        Problem::AlreadyDismissed,
    );
}

#[tokio::test]
async fn members_change_candidates_of_their_organization_only() {
    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    assert!(matches!(
        reporting::confirm(database, &fixture.viewer, id, None, None).await,
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        reporting::confirm(database, &fixture.stranger, id, None, None).await,
        Err(Error::NotFound)
    ));
    reporting::confirm(database, &fixture.owner, id, None, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn drafts_fill_what_nanobom_knows_in_the_language_asked() {
    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    let member = &fixture.member;
    let detail = reporting::detail(database, member, id).await.unwrap();
    let drafts = reporting::drafts(&detail, Language::English);
    let steps: Vec<Step> = drafts.iter().map(|draft| draft.step).collect();
    assert_eq!(steps, Step::ALL);
    let early = &drafts[0];
    let value = |label: &str| {
        early
            .fields
            .iter()
            .find(|field| field.label == label)
            .unwrap_or_else(|| panic!("{label} is a field"))
            .value
            .clone()
    };
    assert_eq!(value("Product").as_deref(), Some("Web"));
    assert_eq!(
        value("Vulnerability").as_deref(),
        Some("CVE-2026-0001: Summary of GHSA-1")
    );
    // Undecided: no time of awareness yet.
    assert_eq!(value("Time of awareness"), None);
    assert_eq!(
        value("Evidence of active exploitation").as_deref(),
        Some("CISA Known Exploited Vulnerabilities catalog lists CVE-2026-0001 since 2026-12-01")
    );
    assert_eq!(
        value("Member States where the product is made available"),
        None
    );
    let text = early.text(reporting::to_complete(Language::English));
    assert!(text.starts_with("Product: Web\n"), "{text}");
    assert!(text.contains("Time of awareness: to complete"), "{text}");
    let notification = &drafts[1];
    let nature = notification.fields[3].value.as_deref().unwrap();
    assert!(
        nature.starts_with("Summary of GHSA-1. CISA Known"),
        "{nature}"
    );
    let components = &notification.fields[2];
    let components = components.value.as_deref().unwrap();
    assert!(
        components.starts_with("pkg:npm/lodash@1.0.0"),
        "{components}"
    );
    let final_report = &drafts[2];
    // A fact about ransomware use is a hint, not information about the actor.
    let actor = &final_report.fields[3];
    assert_eq!(actor.value, None);
    assert!(actor.hint.as_deref().unwrap().contains("ransomware"));
    // The security update is unknown until a measure is recorded.
    assert_eq!(final_report.fields[4].hint, None);
    let text = final_report.text("to complete");
    assert!(
        text.contains("malicious actor: to complete (CISA KEV says"),
        "{text}"
    );

    reporting::confirm(database, member, id, None, None)
        .await
        .unwrap();
    let available = (Utc::now() - TimeDelta::hours(1)).fixed_offset();
    reporting::record_measure(database, member, id, available, None)
        .await
        .unwrap();
    let detail = reporting::detail(database, member, id).await.unwrap();
    let drafts = reporting::drafts(&detail, Language::French);
    assert_eq!(drafts[0].fields[0].label, "Produit");
    assert!(drafts[0].fields[2].value.is_some());
    // The time of the measure helps, but the field asks what the update is.
    assert_eq!(drafts[2].fields[4].value, None);
    assert!(drafts[2].fields[4].hint.is_some());
    assert_eq!(reporting::to_complete(Language::French), "à compléter");
}

async fn webhook(
    database: &DatabaseConnection,
    actor: &Actor,
    organization: i64,
    format: notifications::Format,
) {
    notifications::set(
        database,
        actor,
        organization,
        &notifications::Webhook {
            url: "http://127.0.0.1:9/hook".into(),
            minimum_severity: Severity::Critical,
            enabled: true,
            exploited_only: false,
            format,
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn new_candidates_and_near_deadlines_are_announced_once() {
    let fixture = fixture().await;
    let database = &fixture.database;
    let url = nanobom_domain::Url::parse("https://nanobom.example.org/").unwrap();
    let json = notifications::Format::Json;
    webhook(database, &fixture.owner, fixture.acme, json).await;
    webhook(database, &fixture.stranger, fixture.globex, json).await;
    vulnerability(database, "GHSA-1", &[CVE]).await;
    known_exploited(database, CVE).await;
    finding(database, fixture.web, "GHSA-1", OPEN, None).await;
    let due = |detect: bool, now| {
        notifications::reports_due_deliveries(database, detect, now, &url, false)
    };
    // Reporting is off: nothing.
    assert!(due(true, Utc::now()).await.unwrap().is_empty());
    // Turned on without detecting at once: the detection after the next run announces it.
    let mut enabled: nanobom_entity::organizations::ActiveModel =
        nanobom_entity::organizations::Entity::find_by_id(fixture.acme)
            .one(database)
            .await
            .unwrap()
            .unwrap()
            .into();
    enabled.reporting_enabled = Set(true);
    enabled.update(database).await.unwrap();
    let deliveries = due(true, Utc::now()).await.unwrap();
    // The organization's webhook only, whatever its minimum severity.
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].organization_id, Some(fixture.acme));
    let payload = &deliveries[0].payload;
    assert_eq!(payload.event, "reports.due");
    assert_eq!(payload.organization.slug, "acme");
    assert_eq!(payload.candidates.len(), 1);
    let candidate = &payload.candidates[0];
    assert_eq!(candidate.reason, "candidate");
    assert_eq!(candidate.vulnerability_id, CVE);
    assert_eq!(candidate.project, "web");
    assert_eq!(candidate.due_at, None);
    assert!(
        candidate
            .url
            .starts_with("https://nanobom.example.org/organizations/acme/reporting/")
    );
    assert!(due(true, Utc::now()).await.unwrap().is_empty());

    // 19 hours later the early warning is due in 5 hours: reminded once, as provisional.
    let later = Utc::now() + TimeDelta::hours(19);
    let deliveries = due(false, later).await.unwrap();
    assert_eq!(deliveries.len(), 1);
    let reminded = &deliveries[0].payload.candidates;
    assert_eq!(reminded.len(), 1);
    assert_eq!(reminded[0].reason, "early_warning");
    assert!(reminded[0].provisional);
    assert!(reminded[0].due_at.is_some());
    assert!(due(false, later).await.unwrap().is_empty());
    // Three days later the notification is overdue; the final report has no deadline yet.
    let deliveries = due(false, later + TimeDelta::days(3)).await.unwrap();
    let reasons: Vec<&str> = deliveries[0]
        .payload
        .candidates
        .iter()
        .map(|candidate| candidate.reason.as_str())
        .collect();
    assert_eq!(reasons, ["notification"]);
    assert!(
        due(false, later + TimeDelta::days(30))
            .await
            .unwrap()
            .is_empty()
    );
}

/// Prepares the due messages in one transaction, and queues them from another connection before
/// the first one commits, as the delivery loop and the run worker can. Returns the reasons of the
/// first caller's messages and what the second one queued.
async fn race_for_due_messages(database: &DatabaseConnection) -> (Vec<String>, Vec<i64>) {
    let url = nanobom_domain::Url::parse("https://nanobom.example.org/").unwrap();
    let first = nanobom_domain::database::begin_write(database)
        .await
        .unwrap();
    let deliveries = notifications::reports_due_deliveries(&first, false, Utc::now(), &url, false)
        .await
        .unwrap();
    let other_connection = database.clone();
    let mut second = tokio::spawn(async move {
        notifications::queue_reports_due(&other_connection, false, &url, false).await
    });
    // On PostgreSQL, long enough for the second caller to read the candidates before the first
    // one commits; it then waits on the candidate. On SQLite, it waits for the database before it
    // reads, so only PostgreSQL tests the lock on the candidate.
    let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut second).await;
    assert!(early.is_err(), "the second caller waits for the first one");
    first.commit().await.unwrap();
    let reasons = deliveries
        .into_iter()
        .flat_map(|delivery| delivery.payload.candidates)
        .map(|candidate| candidate.reason)
        .collect();
    (reasons, second.await.unwrap().unwrap())
}

#[tokio::test]
async fn two_callers_at_once_send_each_due_message_once() {
    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    let json = notifications::Format::Json;
    webhook(database, &fixture.owner, fixture.acme, json).await;

    let (first, second) = race_for_due_messages(database).await;
    assert_eq!(first, ["candidate"]);
    assert!(second.is_empty(), "the candidate is announced once");

    // Detected 19 hours ago, the early warning is due in 5 hours.
    let candidate = reporting_candidates::Entity::find_by_id(id)
        .one(database)
        .await
        .unwrap()
        .unwrap();
    let mut candidate: reporting_candidates::ActiveModel = candidate.into();
    candidate.detected_at = Set(ago(TimeDelta::hours(19)));
    candidate.update(database).await.unwrap();
    let (first, second) = race_for_due_messages(database).await;
    assert_eq!(first, ["early_warning"]);
    assert!(second.is_empty(), "the report is reminded once");
}

#[tokio::test]
async fn sent_reports_and_dismissed_candidates_are_not_reminded() {
    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    let member = &fixture.member;
    let url = nanobom_domain::Url::parse("https://nanobom.example.org/").unwrap();
    let slack = notifications::Format::Slack;
    webhook(database, &fixture.owner, fixture.acme, slack).await;
    reporting::confirm(database, member, id, None, None)
        .await
        .unwrap();
    let sent = Utc::now().fixed_offset();
    reporting::record_report(database, member, id, Step::EarlyWarning, sent, None)
        .await
        .unwrap();
    let available = Utc::now().fixed_offset();
    reporting::record_measure(database, member, id, available, None)
        .await
        .unwrap();
    let later = Utc::now() + TimeDelta::days(13);
    let deliveries = notifications::reports_due_deliveries(database, false, later, &url, false)
        .await
        .unwrap();
    // Confirmed before any preparation: a person already saw it, so it is not announced.
    assert_eq!(reasons(&deliveries), ["notification", "final_report"]);
    assert!(!deliveries[0].payload.candidates[0].provisional);
    assert!(deliveries[0].payload.candidates[0].overdue);
    // Rendered for Slack when queued.
    let body = notifications::Payload::render(&deliveries[0].payload, notifications::Format::Slack);
    assert!(
        body.contains("vulnerability notification overdue since"),
        "{body}"
    );

    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    webhook(database, &fixture.owner, fixture.acme, slack).await;
    reporting::dismiss(database, &fixture.member, id, "Not exploitable here")
        .await
        .unwrap();
    let later = Utc::now() + TimeDelta::days(30);
    assert!(
        notifications::reports_due_deliveries(database, false, later, &url, false)
            .await
            .unwrap()
            .is_empty()
    );
}

fn reasons(deliveries: &[Delivery<ReportsDuePayload>]) -> Vec<&str> {
    let candidates = deliveries
        .iter()
        .flat_map(|delivery| &delivery.payload.candidates);
    candidates
        .map(|candidate| candidate.reason.as_str())
        .collect()
}

#[tokio::test]
async fn reminders_follow_the_lead_times_and_the_moved_deadlines() {
    let (fixture, id) = with_candidate().await;
    let database = &fixture.database;
    let member = &fixture.member;
    let url = nanobom_domain::Url::parse("https://nanobom.example.org/").unwrap();
    let due = |now| notifications::reports_due_deliveries(database, false, now, &url, false);
    let aware = ago(TimeDelta::hours(1));
    reporting::confirm(database, member, id, Some(aware), None)
        .await
        .unwrap();
    // Confirmed before its announcement: there is nothing to announce.
    let json = notifications::Format::Json;
    webhook(database, &fixture.owner, fixture.acme, json).await;
    assert!(due(Utc::now()).await.unwrap().is_empty());

    // The notification is due 72 hours after awareness, reminded 24 hours before.
    let notification = aware.to_utc() + TimeDelta::hours(48);
    let early = due(notification - TimeDelta::minutes(1)).await.unwrap();
    assert_eq!(reasons(&early), ["early_warning"]);
    assert_eq!(reasons(&due(notification).await.unwrap()), ["notification"]);
    // The final report is due 14 days after the measure, reminded 3 days before.
    let available = ago(TimeDelta::minutes(30));
    reporting::record_measure(database, member, id, available, None)
        .await
        .unwrap();
    let final_report = available.to_utc() + TimeDelta::days(11);
    assert!(
        due(final_report - TimeDelta::minutes(1))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(reasons(&due(final_report).await.unwrap()), ["final_report"]);

    // A later time of awareness moves both deadlines: they are reminded again.
    let later = ago(TimeDelta::minutes(10));
    reporting::change_awareness(database, member, id, later, "Triage started later")
        .await
        .unwrap();
    let moved = due(later.to_utc() + TimeDelta::hours(48)).await.unwrap();
    assert_eq!(reasons(&moved), ["early_warning", "notification"]);
}

#[tokio::test]
async fn candidates_found_when_reporting_is_turned_on_are_announced_once() {
    let url = nanobom_domain::Url::parse("https://nanobom.example.org/").unwrap();
    let json = notifications::Format::Json;

    // `with_candidate` turns reporting on, which finds the candidate outside a run.
    let (fixture, _) = with_candidate().await;
    let database = &fixture.database;
    let due = || notifications::reports_due_deliveries(database, false, Utc::now(), &url, false);
    webhook(database, &fixture.owner, fixture.acme, json).await;
    assert_eq!(reasons(&due().await.unwrap()), ["candidate"]);
    assert!(due().await.unwrap().is_empty());

    // Without a destination the announcement is marked, and a webhook added later gets none.
    let (fixture, _) = with_candidate().await;
    let database = &fixture.database;
    let due = || notifications::reports_due_deliveries(database, false, Utc::now(), &url, false);
    assert!(due().await.unwrap().is_empty());
    webhook(database, &fixture.owner, fixture.acme, json).await;
    assert!(due().await.unwrap().is_empty());
}

#[test]
fn reports_due_render_for_teams_and_email() {
    let candidate = |reason: &str| PayloadReportingCandidate {
        project: "web".to_owned(),
        vulnerability_id: CVE.to_owned(),
        state: "candidate".to_owned(),
        reason: reason.to_owned(),
        due_at: chrono::DateTime::parse_from_rfc3339("2026-12-01T08:30:00Z").ok(),
        provisional: true,
        overdue: true,
        url: "https://nanobom.example.org/organizations/acme/reporting/1".to_owned(),
    };
    let mut payload = ReportsDuePayload {
        event: "reports.due".to_owned(),
        organization: notifications::PayloadOrganization {
            slug: "acme".to_owned(),
            name: "Acme".to_owned(),
            url: "https://nanobom.example.org/organizations/acme".to_owned(),
        },
        candidates: vec![candidate("early_warning")],
    };
    let email = |payload: &ReportsDuePayload, language| {
        notifications::Payload::email(payload, language).unwrap()
    };
    let english = email(&payload, Language::English);
    assert_eq!(
        english.subject,
        "nanobom: 1 CRA report needs attention in Acme"
    );
    assert!(
        english
            .text
            .contains("early warning overdue since 2026-12-01 08:30 UTC"),
        "{}",
        english.text
    );
    payload.candidates.push(candidate("candidate"));
    let french = email(&payload, Language::French);
    assert_eq!(
        french.subject,
        "nanobom : 2 signalements CRA demandent votre attention dans Acme"
    );
    assert!(french.text.contains("alerte précoce en retard depuis le"));
    assert!(french.text.contains("nouveau candidat au signalement"));
    let teams = notifications::Payload::render(&payload, notifications::Format::Teams);
    assert!(
        // Two reasons of one candidate.
        teams.contains("Acme: 1 reporting candidate needs attention"),
        "{teams}"
    );
    assert!(teams.contains("early warning overdue since 2026-12-01 08:30 UTC (provisional"));
}
