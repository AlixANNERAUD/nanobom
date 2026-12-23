//! Reporting of actively exploited vulnerabilities under the EU Cyber Resilience Act
//! (Regulation (EU) 2024/2847, Article 14).
//!
//! A manufacturer must notify each actively exploited vulnerability in its product to the CSIRT
//! designated as coordinator and to ENISA, through the single reporting platform: an early
//! warning within 24 hours of becoming aware of it, a vulnerability notification within 72
//! hours, and a final report within 14 days after a corrective or mitigating measure is
//! available. nanobom finds the vulnerabilities that may
//! call for a report, keeps the time of awareness, shows the deadlines and records the reports
//! that a person sent. It never submits anything.
//!
//! # Candidates
//!
//! An organization turns reporting on ([`set_enabled`]); it is off by default. [`detect`] then
//! creates a **candidate** for each project and exploited CVE where both hold:
//!
//! - a source of exploitation data lists the CVE as exploited, per
//!   [`exploitation::actively_exploited`], the one function that decides it. Only CVEs count: a
//!   vulnerability without a CVE among its identifier and aliases never makes a candidate;
//! - a finding of a vulnerability with that CVE affects the product: the finding is open, or
//!   ignored without a justification (an accepted risk, not a statement that the product is not
//!   affected), in a version that `reportable_versions` returns: the active versions.
//!
//! A project is the product. A candidate is one exploited CVE, so a GHSA and a CVE record of
//! the same CVE, in several components and versions of a project, make one candidate. An
//! advisory that aliases two exploited CVEs makes two candidates, one report each, and a CVE
//! that a source lists later adds a candidate without renaming the others. A candidate is never
//! deleted while its project exists, even when its findings stop affecting the product.
//!
//! # States and deadlines
//!
//! A candidate is undecided ([`State::Candidate`]) until a member confirms that a report is due
//! ([`State::Confirmed`]), with the time of awareness, or dismisses it ([`State::Dismissed`]). The
//! deadlines ([`Deadline`]) count from the time of awareness once a person recorded it, also after
//! a dismissal and a reopening, and from the detection time before, marked as provisional: the
//! obligation may already run when nanobom flags the vulnerability. The final report's deadline is
//! unknown until a person records when a corrective or mitigating measure became available. A
//! dismissed candidate has no deadlines.
//!
//! The detection time is when nanobom found the candidate, never the earlier day a list added
//! the CVE ([`Evidence::since`]): that day says when the exploitation became known, not when
//! the manufacturer learned of it, and every candidate of the backlog found when reporting is
//! turned on would be overdue at once. The evidence shows the day, so that a person can set
//! an earlier time of awareness.

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, FixedOffset, TimeDelta, Utc};
use embedded_i18n::{Locale, t};
use nanobom_entity::{
    findings, organizations, project_versions, projects, reporting_candidates, reporting_events,
};
use sea_orm::{
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionSession, TransactionTrait, TryIntoModel,
    sea_query::{Expr, OnConflict, SelectStatement},
};
use serde::{Deserialize, Serialize};

use crate::{
    access::{Actor, Permission, Reader},
    email::Language,
    error::{Error, Result},
    exploitation::{self, Evidence, ExploitationSource, QUERY_CHUNK, vulnerability_facts},
    findings::{Justification, Status},
    problem::Problem,
};

/// Where a candidate stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Detected; nobody decided yet whether a report is due.
    Candidate,
    /// A person decided that a report is due.
    Confirmed,
    /// A person decided that no report is due.
    Dismissed,
}

impl State {
    /// The name stored in `reporting_candidates.state`.
    pub fn as_str(self) -> &'static str {
        match self {
            State::Candidate => "candidate",
            State::Confirmed => "confirmed",
            State::Dismissed => "dismissed",
        }
    }

    /// Reads a stored state; an unknown value reads as a candidate, which keeps it visible.
    pub fn parse(value: &str) -> Self {
        match value {
            "confirmed" => State::Confirmed,
            "dismissed" => State::Dismissed,
            _ => State::Candidate,
        }
    }
}

/// One of the three reports of Article 14(2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    EarlyWarning,
    Notification,
    FinalReport,
}

impl Step {
    /// The three steps, in the order they are due.
    pub const ALL: [Step; 3] = [Step::EarlyWarning, Step::Notification, Step::FinalReport];

    /// The name stored in `reporting_events.step` and used in forms and the API.
    pub fn as_str(self) -> &'static str {
        match self {
            Step::EarlyWarning => "early_warning",
            Step::Notification => "notification",
            Step::FinalReport => "final_report",
        }
    }

    /// Reads a step name, as [`Step::as_str`] writes it.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|step| step.as_str() == value)
    }
}

/// What happened to a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Detected,
    Confirmed,
    Dismissed,
    Reopened,
    AwarenessChanged,
    MeasureRecorded,
    ReportRecorded,
}

impl EventKind {
    /// The name stored in `reporting_events.kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Detected => "detected",
            EventKind::Confirmed => "confirmed",
            EventKind::Dismissed => "dismissed",
            EventKind::Reopened => "reopened",
            EventKind::AwarenessChanged => "awareness_changed",
            EventKind::MeasureRecorded => "measure_recorded",
            EventKind::ReportRecorded => "report_recorded",
        }
    }

    const ALL: [EventKind; 7] = [
        EventKind::Detected,
        EventKind::Confirmed,
        EventKind::Dismissed,
        EventKind::Reopened,
        EventKind::AwarenessChanged,
        EventKind::MeasureRecorded,
        EventKind::ReportRecorded,
    ];

    fn parse(value: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == value)
            .unwrap_or(EventKind::Detected)
    }
}

/// The versions whose findings can make a candidate, as a subquery of version identifiers. This
/// is the only place that decides it: the active versions, the only ones whose findings
/// nanobom keeps up to date. A version made inactive, by a person or by the limit of active
/// versions, makes no candidate. The support period is not checked: an active version out of
/// its support period still counts.
pub(crate) fn reportable_versions() -> SelectStatement {
    crate::versions::active_ids()
}

/// Whether a finding, in a reportable version, affects the product: open, or ignored without
/// a justification. A justification says the product is not affected; an ignore without one
/// is an accepted risk.
fn affects_product(status: Status, justification: Option<Justification>) -> bool {
    match status {
        Status::Open => true,
        Status::Ignored => justification.is_none(),
        Status::Fixed => false,
    }
}

/// A finding that affects a product.
struct Affecting {
    finding_id: i64,
    project_id: i64,
    version_id: Option<i64>,
    purl: String,
    vulnerability_id: String,
    status: Status,
    /// The finding's vulnerability identifier and its aliases.
    identifiers: Vec<String>,
}

/// The findings of the given projects that affect the product (see [`affects_product`]), in a
/// version that [`reportable_versions`] returns, whether or not they are exploited.
async fn affecting(database: &impl ConnectionTrait, project_ids: &[i64]) -> Result<Vec<Affecting>> {
    type Row = (
        i64,
        i64,
        Option<i64>,
        String,
        String,
        String,
        Option<String>,
    );
    let mut rows: Vec<Row> = Vec::new();
    for chunk in project_ids.chunks(QUERY_CHUNK) {
        rows.extend(
            findings::Entity::find()
                .filter(findings::Column::ProjectId.is_in(chunk.iter().copied()))
                .filter(findings::Column::VersionId.in_subquery(reportable_versions()))
                .filter(
                    findings::Column::Status
                        .is_in([Status::Open.as_str(), Status::Ignored.as_str()]),
                )
                .select_only()
                .columns([
                    findings::Column::Id,
                    findings::Column::ProjectId,
                    findings::Column::VersionId,
                    findings::Column::Purl,
                    findings::Column::VulnerabilityId,
                    findings::Column::Status,
                    findings::Column::IgnoreJustification,
                ])
                .order_by_asc(findings::Column::Id)
                .into_tuple()
                .all(database)
                .await?,
        );
    }
    rows.retain(|(.., status, justification)| {
        affects_product(
            Status::parse(status),
            Justification::from_column(justification.as_deref()),
        )
    });
    let facts = vulnerability_facts(
        database,
        rows.iter()
            .map(|(_, _, _, _, vulnerability, ..)| vulnerability.as_str()),
    )
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(finding_id, project_id, version_id, purl, vulnerability_id, status, _)| {
                let aliases = facts
                    .get(&vulnerability_id)
                    .map(|facts| facts.aliases.clone())
                    .unwrap_or_default();
                let mut identifiers = vec![vulnerability_id.clone()];
                identifiers.extend(aliases);
                Affecting {
                    finding_id,
                    project_id,
                    version_id,
                    purl,
                    vulnerability_id,
                    status: Status::parse(&status),
                    identifiers,
                }
            },
        )
        .collect())
}

/// Creates the candidates that are missing, in the organizations that track reporting
/// (`organization_id`: only that one), and returns the new candidates' identifiers. Each new
/// candidate gets a `detected` event in the same transaction (a savepoint inside the caller's).
///
/// Background work with no actor, for [`set_enabled`] and for the run worker after each
/// successful run, once the exploitation data is fresh. It authorizes nothing, so no request
/// handler may call it with an organization that the caller names.
///
/// Two detections at once may both find a candidate missing. The insert ignores a row that the
/// unique index already holds, and only the detection that inserted the row records its event,
/// so neither fails.
pub async fn detect(
    database: &(impl ConnectionTrait + TransactionTrait),
    organization_id: Option<i64>,
) -> Result<Vec<i64>> {
    let transaction = crate::database::begin_write(database).await?;
    let mut organizations =
        organizations::Entity::find().filter(organizations::Column::ReportingEnabled.eq(true));
    if let Some(organization_id) = organization_id {
        organizations = organizations.filter(organizations::Column::Id.eq(organization_id));
    }
    let organization_ids: Vec<i64> = organizations
        .select_only()
        .column(organizations::Column::Id)
        .into_tuple()
        .all(&transaction)
        .await?;
    let mut project_ids: Vec<i64> = Vec::new();
    for chunk in organization_ids.chunks(QUERY_CHUNK) {
        project_ids.extend(
            projects::Entity::find()
                .filter(projects::Column::OrganizationId.is_in(chunk.iter().copied()))
                .select_only()
                .column(projects::Column::Id)
                .into_tuple::<i64>()
                .all(&transaction)
                .await?,
        );
    }
    let rows = affecting(&transaction, &project_ids).await?;
    let keyed: Vec<(i64, Vec<String>)> = rows
        .iter()
        .map(|row| (row.finding_id, row.identifiers.clone()))
        .collect();
    let exploited = exploitation::actively_exploited(&transaction, &keyed).await?;
    // One candidate for each project and exploited CVE, whatever records name it.
    let wanted: BTreeSet<(i64, String)> = rows
        .iter()
        .filter_map(|row| Some((row.project_id, exploited.get(&row.finding_id)?)))
        .flat_map(|(project_id, evidence)| {
            evidence
                .iter()
                .map(move |evidence| (project_id, evidence.cve.clone()))
        })
        .collect();
    let now = Utc::now().fixed_offset();
    let mut created = Vec::new();
    for (project_id, vulnerability_id) in wanted {
        let inserted = reporting_candidates::Entity::insert(reporting_candidates::ActiveModel {
            project_id: Set(project_id),
            vulnerability_id: Set(vulnerability_id.clone()),
            state: Set(State::Candidate.as_str().to_owned()),
            detected_at: Set(now),
            ..Default::default()
        })
        .on_conflict(
            OnConflict::columns([
                reporting_candidates::Column::ProjectId,
                reporting_candidates::Column::VulnerabilityId,
            ])
            .do_nothing()
            .to_owned(),
        )
        .exec_without_returning(&transaction)
        .await?;
        if inserted == 0 {
            continue;
        }
        let candidate_id: i64 = reporting_candidates::Entity::find()
            .filter(reporting_candidates::Column::ProjectId.eq(project_id))
            .filter(reporting_candidates::Column::VulnerabilityId.eq(vulnerability_id))
            .select_only()
            .column(reporting_candidates::Column::Id)
            .into_tuple()
            .one(&transaction)
            .await?
            .ok_or(Error::NotFound)?;
        reporting_events::ActiveModel {
            candidate_id: Set(candidate_id),
            created_at: Set(now),
            kind: Set(EventKind::Detected.as_str().to_owned()),
            ..Default::default()
        }
        .insert(&transaction)
        .await?;
        created.push(candidate_id);
    }
    transaction.commit().await?;
    Ok(created)
}

/// Whether an organization tracks reporting candidates. Requires [`Permission::View`].
pub async fn is_enabled(
    database: &impl ConnectionTrait,
    reader: impl Into<Reader>,
    organization_id: i64,
) -> Result<bool> {
    reader
        .into()
        .authorize(database, organization_id, Permission::View)
        .await?;
    Ok(organizations::Entity::find_by_id(organization_id)
        .one(database)
        .await?
        .ok_or(Error::NotFound)?
        .reporting_enabled)
}

/// Turns reporting on or off for an organization. Requires [`Permission::ManageOrganization`].
/// Turning it on detects the organization's candidates at once and returns the new ones.
/// Turning it off stops detection; existing candidates stay readable.
pub async fn set_enabled(
    database: &(impl ConnectionTrait + TransactionTrait),
    actor: &Actor,
    organization_id: i64,
    enabled: bool,
) -> Result<Vec<i64>> {
    let transaction = crate::database::begin_write(database).await?;
    actor
        .authorize(
            &transaction,
            organization_id,
            Permission::ManageOrganization,
        )
        .await?;
    let organization = organizations::Entity::find_by_id(organization_id)
        .one(&transaction)
        .await?
        .ok_or(Error::NotFound)?;
    let mut active: organizations::ActiveModel = organization.into();
    active.reporting_enabled = Set(enabled);
    active.update(&transaction).await?;
    let created = if enabled {
        detect(&transaction, Some(organization_id)).await?
    } else {
        Vec::new()
    };
    transaction.commit().await?;
    Ok(created)
}

/// How long after the clock starts the early warning is due (Article 14(2)(a)).
pub const EARLY_WARNING_DELAY: TimeDelta = TimeDelta::hours(24);
/// How long after the clock starts the vulnerability notification is due (Article 14(2)(b)).
pub const NOTIFICATION_DELAY: TimeDelta = TimeDelta::hours(72);
/// How long after a corrective or mitigating measure is available the final report is due
/// (Article 14(2)(c)).
pub const FINAL_REPORT_DELAY: TimeDelta = TimeDelta::days(14);

/// When one report of a candidate is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deadline {
    pub step: Step,
    /// `None` for the final report until a person records when a measure became available.
    pub due_at: Option<DateTime<FixedOffset>>,
    /// The deadline counts from the detection time, because no time of awareness is recorded
    /// yet.
    pub provisional: bool,
    /// When a person recorded that the report was sent.
    pub sent_at: Option<DateTime<FixedOffset>>,
}

impl Deadline {
    /// Whether the report is still to send and its deadline has passed.
    pub fn is_overdue(&self, now: DateTime<Utc>) -> bool {
        self.sent_at.is_none() && self.due_at.is_some_and(|due_at| due_at <= now)
    }
}

/// The deadlines of a candidate, in the order of [`Step::ALL`]. A dismissed candidate has
/// none. The clock starts at the time of awareness once a person confirms, and at the
/// detection time before.
fn deadlines(candidate: &reporting_candidates::Model) -> Vec<Deadline> {
    let state = State::parse(&candidate.state);
    if state == State::Dismissed {
        return Vec::new();
    }
    // A recorded time of awareness stays the start after a dismissal and a reopening: the
    // obligation counts from awareness, whatever the state.
    let (start, provisional) = match candidate.aware_at {
        Some(aware_at) => (aware_at, false),
        None => (candidate.detected_at, true),
    };
    Step::ALL
        .into_iter()
        .map(|step| {
            let (due_at, sent_at) = match step {
                Step::EarlyWarning => (
                    Some(start + EARLY_WARNING_DELAY),
                    candidate.early_warning_sent_at,
                ),
                Step::Notification => (
                    Some(start + NOTIFICATION_DELAY),
                    candidate.notification_sent_at,
                ),
                Step::FinalReport => (
                    candidate
                        .measure_available_at
                        .map(|available| available + FINAL_REPORT_DELAY),
                    candidate.final_report_sent_at,
                ),
            };
            Deadline {
                step,
                due_at,
                provisional,
                sent_at,
            }
        })
        .collect()
}

/// A reporting candidate: one project (the product) and one vulnerability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub id: i64,
    pub project_id: i64,
    pub project_slug: String,
    pub project_name: String,
    /// The exploited CVE.
    pub vulnerability_id: String,
    pub state: State,
    pub detected_at: DateTime<FixedOffset>,
    /// When the manufacturer became aware of the vulnerability, set when a person confirms.
    pub aware_at: Option<DateTime<FixedOffset>>,
    /// When a corrective or mitigating measure became available.
    pub measure_available_at: Option<DateTime<FixedOffset>>,
    pub deadlines: Vec<Deadline>,
}

impl Candidate {
    fn new(model: reporting_candidates::Model, project: &projects::Model) -> Self {
        Self {
            deadlines: deadlines(&model),
            id: model.id,
            project_id: project.id,
            project_slug: project.slug.clone(),
            project_name: project.name.clone(),
            vulnerability_id: model.vulnerability_id,
            state: State::parse(&model.state),
            detected_at: model.detected_at,
            aware_at: model.aware_at,
            measure_available_at: model.measure_available_at,
        }
    }

    /// The earliest deadline whose report is not sent yet, if it is known.
    pub fn next_deadline(&self) -> Option<&Deadline> {
        self.deadlines
            .iter()
            .filter(|deadline| deadline.sent_at.is_none())
            .filter(|deadline| deadline.due_at.is_some())
            .min_by_key(|deadline| deadline.due_at)
    }
}

/// The reporting candidates of an organization: undecided first, then confirmed, then
/// dismissed; within a state, the nearest deadline first. Requires [`Permission::View`]; a
/// project token sees the candidates of its project only.
pub async fn list(
    database: &impl ConnectionTrait,
    reader: impl Into<Reader>,
    organization_id: i64,
) -> Result<Vec<Candidate>> {
    let reader = reader.into();
    reader
        .authorize(database, organization_id, Permission::View)
        .await?;
    let projects: HashMap<i64, projects::Model> = projects::Entity::find()
        .filter(projects::Column::OrganizationId.eq(organization_id))
        .all(database)
        .await?
        .into_iter()
        .filter(|project| reader.reaches_project(project.id))
        .map(|project| (project.id, project))
        .collect();
    let mut candidates = Vec::new();
    let project_ids: Vec<i64> = projects.keys().copied().collect();
    for chunk in project_ids.chunks(QUERY_CHUNK) {
        for model in reporting_candidates::Entity::find()
            .filter(reporting_candidates::Column::ProjectId.is_in(chunk.iter().copied()))
            .all(database)
            .await?
        {
            let project = &projects[&model.project_id];
            candidates.push(Candidate::new(model, project));
        }
    }
    let rank = |state: State| match state {
        State::Candidate => 0,
        State::Confirmed => 1,
        State::Dismissed => 2,
    };
    candidates.sort_by(|left, right| {
        rank(left.state)
            .cmp(&rank(right.state))
            // A known deadline sorts before an unknown one.
            .then_with(|| {
                let due = |candidate: &Candidate| {
                    candidate
                        .next_deadline()
                        .and_then(|deadline| deadline.due_at)
                        .map_or((1, None), |due_at| (0, Some(due_at)))
                };
                due(left).cmp(&due(right))
            })
            .then_with(|| left.project_slug.cmp(&right.project_slug))
            .then_with(|| left.vulnerability_id.cmp(&right.vulnerability_id))
    });
    Ok(candidates)
}

/// A finding that makes a candidate: it affects the product now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateFinding {
    pub finding_id: i64,
    pub version: String,
    pub purl: String,
    /// The identifier of the finding's own record, which may be an alias of the candidate's.
    pub vulnerability_id: String,
    pub status: Status,
}

/// One entry of a candidate's history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub created_at: DateTime<FixedOffset>,
    pub kind: EventKind,
    pub step: Option<Step>,
    /// The time the event sets: awareness, measure or report sent.
    pub occurred_at: Option<DateTime<FixedOffset>>,
    /// The member's username; `None` for detection, or when the user was deleted.
    pub actor: Option<String>,
    pub reason: Option<String>,
}

/// A candidate with what a person needs to decide and report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateDetail {
    pub candidate: Candidate,
    pub organization_id: i64,
    pub organization_slug: String,
    /// The summary of the vulnerability's record, if one is stored.
    pub summary: Option<String>,
    /// The highest CVSS base score among the records, if any has one.
    pub cvss_score: Option<f64>,
    /// Why the vulnerability counts as actively exploited; empty when no source lists it
    /// anymore.
    pub evidence: Vec<Evidence>,
    /// The findings of a record with the candidate's CVE that affect the product now, in an
    /// active version. Empty when every finding was fixed or justified, or its version made
    /// inactive, since detection; the candidate stays.
    pub findings: Vec<CandidateFinding>,
    /// The history, oldest first.
    pub events: Vec<Event>,
    /// The reader may change the candidate ([`Permission::ManageReporting`]).
    pub can_manage: bool,
}

/// A reporting candidate with its evidence, findings and history. Requires
/// [`Permission::View`].
pub async fn detail(
    database: &impl ConnectionTrait,
    reader: impl Into<Reader>,
    candidate_id: i64,
) -> Result<CandidateDetail> {
    let reader = reader.into();
    let model = reporting_candidates::Entity::find_by_id(candidate_id)
        .one(database)
        .await?
        .ok_or(Error::NotFound)?;
    let project =
        crate::projects::authorize(database, reader, model.project_id, Permission::View).await?;
    let role = reader
        .authorize(database, project.organization_id, Permission::View)
        .await?;
    let organization = organizations::Entity::find_by_id(project.organization_id)
        .one(database)
        .await?
        .ok_or(Error::NotFound)?;
    // The findings of this candidate: those of a record that names its CVE.
    let affecting: Vec<Affecting> = affecting(database, &[project.id])
        .await?
        .into_iter()
        .filter(|row| {
            row.identifiers
                .iter()
                .any(|identifier| identifier.eq_ignore_ascii_case(&model.vulnerability_id))
        })
        .collect();
    let identifiers = vec![model.vulnerability_id.clone()];
    let evidence = exploitation::actively_exploited(database, &[(model.id, identifiers)])
        .await?
        .remove(&model.id)
        .unwrap_or_default();
    let record_ids = std::iter::once(model.vulnerability_id.as_str())
        .chain(affecting.iter().map(|row| row.vulnerability_id.as_str()));
    let facts = vulnerability_facts(database, record_ids.clone()).await?;
    let summary = record_ids
        .clone()
        .filter_map(|id| facts.get(id))
        .find_map(|facts| facts.summary.clone());
    let cvss_score = record_ids
        .filter_map(|id| facts.get(id)?.cvss_score)
        .max_by(f64::total_cmp);
    let version_ids: BTreeSet<i64> = affecting.iter().filter_map(|row| row.version_id).collect();
    let versions: HashMap<i64, String> = project_versions::Entity::find()
        .filter(project_versions::Column::Id.is_in(version_ids))
        .all(database)
        .await?
        .into_iter()
        .map(|version| (version.id, version.name))
        .collect();
    let findings = affecting
        .into_iter()
        .map(|row| CandidateFinding {
            finding_id: row.finding_id,
            version: row
                .version_id
                .and_then(|id| versions.get(&id).cloned())
                .unwrap_or_default(),
            purl: row.purl,
            vulnerability_id: row.vulnerability_id,
            status: row.status,
        })
        .collect();
    let events = reporting_events::Entity::find()
        .filter(reporting_events::Column::CandidateId.eq(model.id))
        .order_by_asc(reporting_events::Column::CreatedAt)
        .order_by_asc(reporting_events::Column::Id)
        .all(database)
        .await?;
    let names = crate::findings::usernames(
        database,
        events.iter().filter_map(|event| event.actor_user_id),
    )
    .await?;
    let events = events
        .into_iter()
        .map(|event| Event {
            created_at: event.created_at,
            kind: EventKind::parse(&event.kind),
            step: event.step.as_deref().and_then(Step::parse),
            occurred_at: event.occurred_at,
            actor: event
                .actor_user_id
                .and_then(|user| names.get(&user).cloned()),
            reason: event.reason,
        })
        .collect();
    Ok(CandidateDetail {
        candidate: Candidate::new(model, &project),
        organization_id: organization.id,
        organization_slug: organization.slug,
        summary,
        cvss_score,
        evidence,
        findings,
        events,
        can_manage: role.allows(Permission::ManageReporting),
    })
}

/// What an event records besides its kind and author.
#[derive(Default)]
struct Change {
    step: Option<Step>,
    occurred_at: Option<DateTime<FixedOffset>>,
    reason: Option<String>,
}

/// Appends an event to a candidate's history.
async fn record(
    database: &impl ConnectionTrait,
    candidate_id: i64,
    kind: EventKind,
    actor: &Actor,
    change: Change,
) -> Result<()> {
    reporting_events::ActiveModel {
        candidate_id: Set(candidate_id),
        created_at: Set(Utc::now().fixed_offset()),
        kind: Set(kind.as_str().to_owned()),
        step: Set(change.step.map(|step| step.as_str().to_owned())),
        occurred_at: Set(change.occurred_at),
        actor_user_id: Set(Some(actor.user_id)),
        reason: Set(change.reason),
        ..Default::default()
    }
    .insert(database)
    .await?;
    Ok(())
}

/// The longest reason, in characters, as for ignored findings.
pub const MAXIMUM_REASON_LENGTH: usize = crate::findings::MAXIMUM_REASON_LENGTH;

/// Checks an optional reason and returns it trimmed, `None` when blank.
fn optional_reason(reason: Option<&str>) -> Result<Option<String>> {
    let Some(reason) = reason.map(str::trim).filter(|reason| !reason.is_empty()) else {
        return Ok(None);
    };
    if reason.chars().count() > MAXIMUM_REASON_LENGTH {
        return Err(Error::invalid(Problem::ReasonTooLong {
            maximum: MAXIMUM_REASON_LENGTH,
        }));
    }
    Ok(Some(reason.to_owned()))
}

/// Checks a mandatory reason and returns it trimmed.
fn required_reason(reason: &str) -> Result<String> {
    optional_reason(Some(reason))?.ok_or_else(|| Error::invalid(Problem::ReportingReasonRequired))
}

/// Refuses a time in the future: each time a person enters (awareness, measure, report sent)
/// has already happened. Returns it in UTC, because timestamps are compared as text on SQLite.
fn past(time: DateTime<FixedOffset>) -> Result<DateTime<FixedOffset>> {
    if time > Utc::now() {
        return Err(Error::invalid(Problem::TimeInFuture));
    }
    Ok(time.to_utc().fixed_offset())
}

/// Locks a candidate, then reads it. Call it in a write transaction.
///
/// It first writes the row unchanged. On PostgreSQL this locks the row until the transaction
/// ends, so two changes of one candidate run one after the other and the second reads what the
/// first wrote: no lost update, no event or message for a state that no longer applies. On
/// SQLite the write transaction already holds the database lock.
async fn locked(
    database: &impl ConnectionTrait,
    candidate_id: i64,
) -> Result<Option<reporting_candidates::Model>> {
    reporting_candidates::Entity::update_many()
        .col_expr(
            reporting_candidates::Column::State,
            Expr::col(reporting_candidates::Column::State),
        )
        .filter(reporting_candidates::Column::Id.eq(candidate_id))
        .exec(database)
        .await?;
    Ok(reporting_candidates::Entity::find_by_id(candidate_id)
        .one(database)
        .await?)
}

/// Loads a candidate for a change, [`locked`], and checks [`Permission::ManageReporting`] in
/// its project's organization. Call it in a write transaction.
async fn managed(
    database: &impl ConnectionTrait,
    actor: &Actor,
    candidate_id: i64,
) -> Result<reporting_candidates::Model> {
    let candidate = locked(database, candidate_id)
        .await?
        .ok_or(Error::NotFound)?;
    crate::projects::authorize(
        database,
        actor,
        candidate.project_id,
        Permission::ManageReporting,
    )
    .await?;
    Ok(candidate)
}

/// Loads a confirmed candidate for a change, in a write transaction.
async fn confirmed(
    database: &impl ConnectionTrait,
    actor: &Actor,
    candidate_id: i64,
) -> Result<reporting_candidates::Model> {
    let candidate = managed(database, actor, candidate_id).await?;
    if State::parse(&candidate.state) != State::Confirmed {
        return Err(Error::conflict(Problem::OnlyConfirmedHasReports));
    }
    Ok(candidate)
}

/// Clears the reminder mark of each report whose deadline the change in `active` moves later,
/// so that the new deadline gets a reminder of its own.
fn remind_moved_deadlines(
    before: &reporting_candidates::Model,
    active: &mut reporting_candidates::ActiveModel,
) -> Result<()> {
    let after = active.clone().try_into_model()?;
    for (old, new) in deadlines(before).into_iter().zip(deadlines(&after)) {
        if new.due_at > old.due_at {
            match new.step {
                Step::EarlyWarning => active.early_warning_reminded_at = Set(None),
                Step::Notification => active.notification_reminded_at = Set(None),
                Step::FinalReport => active.final_report_reminded_at = Set(None),
            }
        }
    }
    Ok(())
}

/// Confirms that a report is due and sets the time of awareness: `aware_at`, or when `None` the
/// time recorded before a dismissal, or the detection time. The time must not be in the future;
/// it may be before detection, when the manufacturer knew earlier. A time that moves the deadlines
/// later, after the time recorded before or else after detection, needs a reason. Requires
/// [`Permission::ManageReporting`]; only an undecided candidate can be confirmed
/// ([`Problem::OnlyCandidateCanBeConfirmed`]).
pub async fn confirm(
    database: &(impl ConnectionTrait + TransactionTrait),
    actor: &Actor,
    candidate_id: i64,
    aware_at: Option<DateTime<FixedOffset>>,
    reason: Option<&str>,
) -> Result<()> {
    let reason = optional_reason(reason)?;
    let aware_at = aware_at.map(past).transpose()?;
    let transaction = crate::database::begin_write(database).await?;
    let candidate = managed(&transaction, actor, candidate_id).await?;
    if State::parse(&candidate.state) != State::Candidate {
        return Err(Error::conflict(Problem::OnlyCandidateCanBeConfirmed));
    }
    let current = candidate.aware_at.unwrap_or(candidate.detected_at);
    let aware_at = aware_at.unwrap_or(current);
    if aware_at > current && reason.is_none() {
        return Err(Error::invalid(Problem::ReportingReasonRequired));
    }
    let before = candidate.clone();
    let mut active: reporting_candidates::ActiveModel = candidate.into();
    active.state = Set(State::Confirmed.as_str().to_owned());
    active.aware_at = Set(Some(aware_at));
    remind_moved_deadlines(&before, &mut active)?;
    active.update(&transaction).await?;
    let change = Change {
        occurred_at: Some(aware_at),
        reason,
        ..Change::default()
    };
    record(
        &transaction,
        candidate_id,
        EventKind::Confirmed,
        actor,
        change,
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Decides that no report is due, with a mandatory reason. Works on an undecided or a confirmed
/// candidate; the times and reports already recorded stay. Requires
/// [`Permission::ManageReporting`].
pub async fn dismiss(
    database: &(impl ConnectionTrait + TransactionTrait),
    actor: &Actor,
    candidate_id: i64,
    reason: &str,
) -> Result<()> {
    let reason = required_reason(reason)?;
    let transaction = crate::database::begin_write(database).await?;
    let candidate = managed(&transaction, actor, candidate_id).await?;
    if State::parse(&candidate.state) == State::Dismissed {
        return Err(Error::conflict(Problem::AlreadyDismissed));
    }
    let mut active: reporting_candidates::ActiveModel = candidate.into();
    active.state = Set(State::Dismissed.as_str().to_owned());
    active.update(&transaction).await?;
    let change = Change {
        reason: Some(reason),
        ..Change::default()
    };
    record(
        &transaction,
        candidate_id,
        EventKind::Dismissed,
        actor,
        change,
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Returns a dismissed candidate to undecided, with a mandatory reason. A time of awareness
/// recorded before stays, and the deadlines count from it. Requires
/// [`Permission::ManageReporting`].
pub async fn reopen(
    database: &(impl ConnectionTrait + TransactionTrait),
    actor: &Actor,
    candidate_id: i64,
    reason: &str,
) -> Result<()> {
    let reason = required_reason(reason)?;
    let transaction = crate::database::begin_write(database).await?;
    let candidate = managed(&transaction, actor, candidate_id).await?;
    if State::parse(&candidate.state) != State::Dismissed {
        return Err(Error::conflict(Problem::OnlyDismissedCanBeReopened));
    }
    let mut active: reporting_candidates::ActiveModel = candidate.into();
    active.state = Set(State::Candidate.as_str().to_owned());
    active.update(&transaction).await?;
    let change = Change {
        reason: Some(reason),
        ..Change::default()
    };
    record(
        &transaction,
        candidate_id,
        EventKind::Reopened,
        actor,
        change,
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Changes the time of awareness of a confirmed candidate, with a mandatory reason: the
/// deadlines move with it and the history keeps the earlier time. Requires
/// [`Permission::ManageReporting`].
pub async fn change_awareness(
    database: &(impl ConnectionTrait + TransactionTrait),
    actor: &Actor,
    candidate_id: i64,
    aware_at: DateTime<FixedOffset>,
    reason: &str,
) -> Result<()> {
    let reason = required_reason(reason)?;
    let aware_at = past(aware_at)?;
    let transaction = crate::database::begin_write(database).await?;
    let candidate = confirmed(&transaction, actor, candidate_id).await?;
    let before = candidate.clone();
    let mut active: reporting_candidates::ActiveModel = candidate.into();
    active.aware_at = Set(Some(aware_at));
    remind_moved_deadlines(&before, &mut active)?;
    active.update(&transaction).await?;
    let change = Change {
        occurred_at: Some(aware_at),
        reason: Some(reason),
        ..Change::default()
    };
    let kind = EventKind::AwarenessChanged;
    record(&transaction, candidate_id, kind, actor, change).await?;
    transaction.commit().await?;
    Ok(())
}

/// Records when a corrective or mitigating measure became available, which starts the final
/// report's deadline. Recording it again replaces the time, with a mandatory note. Requires
/// [`Permission::ManageReporting`] on a confirmed candidate.
pub async fn record_measure(
    database: &(impl ConnectionTrait + TransactionTrait),
    actor: &Actor,
    candidate_id: i64,
    available_at: DateTime<FixedOffset>,
    note: Option<&str>,
) -> Result<()> {
    let note = optional_reason(note)?;
    let available_at = past(available_at)?;
    let transaction = crate::database::begin_write(database).await?;
    let candidate = confirmed(&transaction, actor, candidate_id).await?;
    if candidate.measure_available_at.is_some() && note.is_none() {
        return Err(Error::invalid(Problem::ReportingReasonRequired));
    }
    let before = candidate.clone();
    let mut active: reporting_candidates::ActiveModel = candidate.into();
    active.measure_available_at = Set(Some(available_at));
    remind_moved_deadlines(&before, &mut active)?;
    active.update(&transaction).await?;
    let change = Change {
        occurred_at: Some(available_at),
        reason: note,
        ..Change::default()
    };
    let kind = EventKind::MeasureRecorded;
    record(&transaction, candidate_id, kind, actor, change).await?;
    transaction.commit().await?;
    Ok(())
}

/// Records that a person sent a report on the single reporting platform, with an optional note
/// (for example the platform's reference). Recording a step again replaces the time, with a
/// mandatory note. Requires [`Permission::ManageReporting`] on a confirmed candidate.
pub async fn record_report(
    database: &(impl ConnectionTrait + TransactionTrait),
    actor: &Actor,
    candidate_id: i64,
    step: Step,
    sent_at: DateTime<FixedOffset>,
    note: Option<&str>,
) -> Result<()> {
    let note = optional_reason(note)?;
    let sent_at = past(sent_at)?;
    let transaction = crate::database::begin_write(database).await?;
    let candidate = confirmed(&transaction, actor, candidate_id).await?;
    let recorded = match step {
        Step::EarlyWarning => candidate.early_warning_sent_at,
        Step::Notification => candidate.notification_sent_at,
        Step::FinalReport => candidate.final_report_sent_at,
    };
    if recorded.is_some() && note.is_none() {
        return Err(Error::invalid(Problem::ReportingReasonRequired));
    }
    let mut active: reporting_candidates::ActiveModel = candidate.into();
    match step {
        Step::EarlyWarning => active.early_warning_sent_at = Set(Some(sent_at)),
        Step::Notification => active.notification_sent_at = Set(Some(sent_at)),
        Step::FinalReport => active.final_report_sent_at = Set(Some(sent_at)),
    }
    active.update(&transaction).await?;
    let change = Change {
        step: Some(step),
        occurred_at: Some(sent_at),
        reason: note,
    };
    let kind = EventKind::ReportRecorded;
    record(&transaction, candidate_id, kind, actor, change).await?;
    transaction.commit().await?;
    Ok(())
}

/// Why a candidate is in a `reports.due` document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Detection created it.
    Candidate,
    /// The deadline of this report is near or passed, and the report is not recorded as sent.
    Due(Step),
}

impl Reason {
    /// The name used in documents: `candidate`, or the step's name.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Candidate => "candidate",
            Reason::Due(step) => step.as_str(),
        }
    }
}

/// How long before a deadline its reminder is sent: 6 hours for the early warning, 24 hours for
/// the notification and three days for the final report.
pub fn reminder_lead(step: Step) -> TimeDelta {
    match step {
        Step::EarlyWarning => TimeDelta::hours(6),
        Step::Notification => TimeDelta::hours(24),
        Step::FinalReport => TimeDelta::days(3),
    }
}

/// A candidate to announce or remind, with the organization it belongs to.
#[derive(Debug, Clone)]
pub(crate) struct Reminder {
    pub organization_id: i64,
    pub candidate: Candidate,
    pub reason: Reason,
}

/// The candidates of organizations that track reporting that match `condition`, with their
/// project.
async fn tracked(
    database: &impl ConnectionTrait,
    condition: Condition,
) -> Result<Vec<(reporting_candidates::Model, projects::Model)>> {
    let query = reporting_candidates::Entity::find()
        .find_also_related(projects::Entity)
        .filter(
            projects::Column::OrganizationId.in_subquery(
                sea_orm::sea_query::Query::select()
                    .column(organizations::Column::Id)
                    .from(organizations::Entity)
                    .and_where(organizations::Column::ReportingEnabled.eq(true))
                    .to_owned(),
            ),
        )
        .filter(condition)
        .order_by_asc(reporting_candidates::Column::Id);
    Ok(query
        .all(database)
        .await?
        .into_iter()
        .filter_map(|(candidate, project)| Some((candidate, project?)))
        .collect())
}

/// The undecided candidates that no `reports.due` message announced yet, as reminders of
/// reason [`Reason::Candidate`], marked as announced at `now`. This also announces the
/// candidates that turning reporting on created outside a run. Call it in the transaction that
/// queues the messages.
pub(crate) async fn announcements(
    database: &impl ConnectionTrait,
    now: DateTime<Utc>,
) -> Result<Vec<Reminder>> {
    let unannounced = Condition::all()
        .add(reporting_candidates::Column::AnnouncedAt.is_null())
        .add(reporting_candidates::Column::State.eq(State::Candidate.as_str()));
    let mut reminders = Vec::new();
    for (model, project) in tracked(database, unannounced).await? {
        // Read again under the lock: another transaction may have announced it, or a member
        // decided on it, since the query.
        let Some(model) = locked(database, model.id).await? else {
            continue;
        };
        if model.announced_at.is_some() || State::parse(&model.state) != State::Candidate {
            continue;
        }
        let mut active: reporting_candidates::ActiveModel = model.into();
        active.announced_at = Set(Some(now.fixed_offset()));
        let model = active.update(database).await?;
        reminders.push(Reminder {
            organization_id: project.organization_id,
            candidate: Candidate::new(model, &project),
            reason: Reason::Candidate,
        });
    }
    Ok(reminders)
}

/// The reports of a candidate to remind at `now`: the deadline is less than [`reminder_lead`]
/// away or passed, and the report is neither reminded nor recorded as sent.
fn steps_to_remind(model: &reporting_candidates::Model, now: DateTime<Utc>) -> Vec<Step> {
    if State::parse(&model.state) == State::Dismissed {
        return Vec::new();
    }
    let reminded = [
        model.early_warning_reminded_at,
        model.notification_reminded_at,
        model.final_report_reminded_at,
    ];
    deadlines(model)
        .into_iter()
        .zip(reminded)
        .filter(|(deadline, reminded)| {
            reminded.is_none()
                && deadline.sent_at.is_none()
                && deadline
                    .due_at
                    .is_some_and(|due_at| due_at - reminder_lead(deadline.step) <= now)
        })
        .map(|(deadline, _)| deadline.step)
        .collect()
}

/// The reports whose deadline is less than [`reminder_lead`] away, or passed, at `now`, in the
/// organizations that track reporting, and marks them reminded: each report of a candidate is
/// reminded once. A report recorded as sent, a dismissed candidate and an unknown final report
/// deadline are not reminded. Call it in the transaction that queues the reminders.
pub(crate) async fn due_reminders(
    database: &impl ConnectionTrait,
    now: DateTime<Utc>,
) -> Result<Vec<Reminder>> {
    let mut reminders = Vec::new();
    let undismissed =
        Condition::all().add(reporting_candidates::Column::State.ne(State::Dismissed.as_str()));
    for (model, project) in tracked(database, undismissed).await? {
        if steps_to_remind(&model, now).is_empty() {
            continue;
        }
        // Read again under the lock: a change since the query may have moved the deadline, and
        // marking the old one would lose the reminder of the new one.
        let Some(model) = locked(database, model.id).await? else {
            continue;
        };
        let steps = steps_to_remind(&model, now);
        if steps.is_empty() {
            continue;
        }
        let mut active: reporting_candidates::ActiveModel = model.into();
        let reminded_at = Some(now.fixed_offset());
        for step in &steps {
            match step {
                Step::EarlyWarning => active.early_warning_reminded_at = Set(reminded_at),
                Step::Notification => active.notification_reminded_at = Set(reminded_at),
                Step::FinalReport => active.final_report_reminded_at = Set(reminded_at),
            }
        }
        let candidate = Candidate::new(active.update(database).await?, &project);
        for step in steps {
            reminders.push(Reminder {
                organization_id: project.organization_id,
                candidate: candidate.clone(),
                reason: Reason::Due(step),
            });
        }
    }
    Ok(reminders)
}

/// One field of a pre-filled report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftField {
    /// What the field asks, in the draft's language.
    pub label: String,
    /// What nanobom knows; `None` when a person has to complete it.
    pub value: Option<String>,
    /// A fact that helps to complete a field without answering it, for example the time a
    /// measure became available where the field asks what the measure is.
    pub hint: Option<String>,
}

/// The text of one report, to copy into the single reporting platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Draft {
    pub step: Step,
    pub fields: Vec<DraftField>,
}

impl Draft {
    /// The draft as plain text, one `label: value` line per field, with `to_complete` in
    /// place of an unknown value, followed by its hint in parentheses.
    pub fn text(&self, to_complete: &str) -> String {
        self.fields
            .iter()
            .map(|field| match (&field.value, &field.hint) {
                (Some(value), _) => format!("{}: {value}", field.label),
                (None, Some(hint)) => format!("{}: {to_complete} ({hint})", field.label),
                (None, None) => format!("{}: {to_complete}", field.label),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// What the person writes where a draft has no value, in a language.
pub fn to_complete(language: Language) -> &'static str {
    t!("reporting.to_complete", locale = language.locale())
}

/// The pre-filled text of the three reports of a candidate, in a language. Each field of
/// Article 14(2) gets what nanobom knows, or `None`. A field that nanobom can only help with
/// (the measure, the severity and impact, the malicious actor) stays `None`, with the fact as
/// its hint. Computed when read, so it follows the latest data; nanobom never submits it.
pub fn drafts(detail: &CandidateDetail, language: Language) -> Vec<Draft> {
    let locale = language.locale();
    let candidate = &detail.candidate;
    let field = |key: &str, value: Option<String>| DraftField {
        label: label(key, locale),
        value,
        hint: None,
    };
    let to_complete = |key: &str, hint: Option<String>| DraftField {
        label: label(key, locale),
        value: None,
        hint,
    };
    let product = Some(candidate.project_name.clone());
    let vulnerability = Some(match &detail.summary {
        Some(summary) => format!("{}: {}", candidate.vulnerability_id, summary),
        None => candidate.vulnerability_id.clone(),
    });
    let aware_at = candidate.aware_at.map(crate::chat::utc);
    let evidence = (!detail.evidence.is_empty()).then(|| {
        detail
            .evidence
            .iter()
            .map(|evidence| {
                let source = match evidence.source {
                    ExploitationSource::Kev => t!("reporting.sources.kev", locale = locale),
                    ExploitationSource::Euvd => t!("reporting.sources.euvd", locale = locale),
                };
                match evidence.since {
                    Some(since) => t!(
                        "reporting.evidence_since",
                        source = source,
                        identifier = evidence.identifier,
                        since = since,
                        locale = locale
                    )
                    .to_string(),
                    None => format!("{source}: {}", evidence.identifier),
                }
            })
            .collect::<Vec<_>>()
            .join("; ")
    });
    // The general nature of the vulnerability and of its exploitation: the record's summary and
    // the evidence.
    let nature = [detail.summary.clone(), evidence.clone()]
        .into_iter()
        .flatten()
        .reduce(|summary, evidence| format!("{summary}. {evidence}"));
    let components = (!detail.findings.is_empty()).then(|| {
        detail
            .findings
            .iter()
            .map(|finding| match finding.version.as_str() {
                "" => finding.purl.clone(),
                version => format!("{} ({version})", finding.purl),
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ")
    });
    let measure = candidate.measure_available_at.map(|available| {
        t!(
            "reporting.measure_available",
            time = crate::chat::utc(available),
            locale = locale
        )
        .to_string()
    });
    let severity = detail.cvss_score.map(|score| {
        t!(
            "reporting.cvss",
            score = format!("{score:.1}"),
            locale = locale
        )
        .to_string()
    });
    let actor = detail
        .evidence
        .iter()
        .any(|evidence| evidence.ransomware)
        .then(|| t!("reporting.ransomware", locale = locale).to_owned());
    Step::ALL
        .into_iter()
        .map(|step| {
            let fields = match step {
                Step::EarlyWarning => vec![
                    field("product", product.clone()),
                    field("vulnerability", vulnerability.clone()),
                    field("aware_at", aware_at.clone()),
                    field("evidence", evidence.clone()),
                    field("member_states", None),
                ],
                Step::Notification => vec![
                    field("product", product.clone()),
                    field("vulnerability", vulnerability.clone()),
                    field("components", components.clone()),
                    field("nature", nature.clone()),
                    to_complete("measures_taken", measure.clone()),
                    field("user_measures", None),
                    field("sensitivity", None),
                ],
                Step::FinalReport => vec![
                    field("product", product.clone()),
                    field("description", vulnerability.clone()),
                    to_complete("severity", severity.clone()),
                    to_complete("malicious_actor", actor.clone()),
                    to_complete("security_update", measure.clone()),
                ],
            };
            Draft { step, fields }
        })
        .collect()
}

fn label(key: &str, locale: Locale) -> String {
    match key {
        "product" => t!("reporting.fields.product", locale = locale),
        "vulnerability" => t!("reporting.fields.vulnerability", locale = locale),
        "aware_at" => t!("reporting.fields.aware_at", locale = locale),
        "evidence" => t!("reporting.fields.evidence", locale = locale),
        "member_states" => t!("reporting.fields.member_states", locale = locale),
        "components" => t!("reporting.fields.components", locale = locale),
        "nature" => t!("reporting.fields.nature", locale = locale),
        "measures_taken" => t!("reporting.fields.measures_taken", locale = locale),
        "user_measures" => t!("reporting.fields.user_measures", locale = locale),
        "sensitivity" => t!("reporting.fields.sensitivity", locale = locale),
        "description" => t!("reporting.fields.description", locale = locale),
        "severity" => t!("reporting.fields.severity", locale = locale),
        "malicious_actor" => t!("reporting.fields.malicious_actor", locale = locale),
        _ => t!("reporting.fields.security_update", locale = locale),
    }
    .to_owned()
}
