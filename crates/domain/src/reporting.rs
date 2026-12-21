//! Reporting of actively exploited vulnerabilities under the EU Cyber Resilience Act
//! (Regulation (EU) 2024/2847, Article 14).
//!
//! A manufacturer must notify each actively exploited vulnerability in its product through
//! ENISA's single reporting platform: an early warning within 24 hours of becoming aware of it,
//! a vulnerability notification within 72 hours, and a final report within 14 days after a
//! corrective or mitigating measure is available. nanobom finds the vulnerabilities that may
//! call for a report, keeps the time of awareness, shows the deadlines and records the reports
//! that a person sent. It never submits anything.
//!
//! # Candidates
//!
//! An organization turns reporting on ([`set_enabled`]); it is off by default. [`detect`] then
//! creates a **candidate** for each project and vulnerability where both hold:
//!
//! - the vulnerability is actively exploited, per [`exploitation::actively_exploited`], the one
//!   function that decides it;
//! - a finding of it affects the product: the finding is open, or ignored without a
//!   justification (an accepted risk, not a statement that the product is not affected), in a
//!   version that `reportable_versions` returns: today the active versions.
//!
//! A project is the product. A vulnerability is named by its canonical identifier
//! ([`canonical_identifier`]), so a GHSA and a CVE record of the same vulnerability, in several
//! components and versions of a project, make one candidate. A candidate is never deleted while
//! its project exists.

use std::collections::BTreeSet;

use chrono::{DateTime, FixedOffset, Utc};
use nanobom_entity::{findings, organizations, projects, reporting_candidates, reporting_events};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
    QuerySelect, TransactionSession, TransactionTrait, sea_query::SelectStatement,
};
use serde::{Deserialize, Serialize};

use crate::{
    access::{Actor, Permission, Reader},
    error::{Error, Result},
    exploitation::{self, QUERY_CHUNK, vulnerability_facts},
    findings::{Justification, Status},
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
}

/// The identifier a candidate is named by: the smallest CVE among the vulnerability's
/// identifier and aliases, or its own identifier when it has no CVE. Records of several
/// databases about one vulnerability (GHSA, RUSTSEC, OSV's CVE records) share it.
pub fn canonical_identifier(vulnerability_id: &str, aliases: &[String]) -> String {
    exploitation::cve_ids(vulnerability_id, aliases)
        .into_iter()
        .next()
        .unwrap_or_else(|| vulnerability_id.to_owned())
}

/// The versions whose findings can make a candidate, as a subquery of version identifiers. This
/// is the only place that decides it: today the active versions.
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

/// Creates the candidates that are missing, in the organizations that track reporting
/// (`organization_id`: only that one), and returns the new candidates' identifiers. Background
/// work with no actor: called after each successful run, once the exploitation data is fresh,
/// and when an organization turns reporting on.
///
/// Each new candidate gets a `detected` event, in the caller's transaction if any. Two
/// detections at once may both try to create a candidate; the unique index refuses the second,
/// which fails, and the next detection finds the candidate already there.
pub async fn detect(
    database: &impl ConnectionTrait,
    organization_id: Option<i64>,
) -> Result<Vec<i64>> {
    let mut organizations =
        organizations::Entity::find().filter(organizations::Column::ReportingEnabled.eq(true));
    if let Some(organization_id) = organization_id {
        organizations = organizations.filter(organizations::Column::Id.eq(organization_id));
    }
    let organization_ids: Vec<i64> = organizations
        .select_only()
        .column(organizations::Column::Id)
        .into_tuple()
        .all(database)
        .await?;
    if organization_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut project_ids: Vec<i64> = Vec::new();
    for chunk in organization_ids.chunks(QUERY_CHUNK) {
        project_ids.extend(
            projects::Entity::find()
                .filter(projects::Column::OrganizationId.is_in(chunk.iter().copied()))
                .select_only()
                .column(projects::Column::Id)
                .into_tuple::<i64>()
                .all(database)
                .await?,
        );
    }
    let mut rows: Vec<(i64, i64, String, String, Option<String>)> = Vec::new();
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
                    findings::Column::VulnerabilityId,
                    findings::Column::Status,
                    findings::Column::IgnoreJustification,
                ])
                .into_tuple()
                .all(database)
                .await?,
        );
    }
    rows.retain(|(_, _, _, status, justification)| {
        affects_product(
            Status::parse(status),
            Justification::from_column(justification.as_deref()),
        )
    });
    let facts = vulnerability_facts(
        database,
        rows.iter()
            .map(|(_, _, vulnerability, _, _)| vulnerability.as_str()),
    )
    .await?;
    let aliases_of = |vulnerability: &str| -> Vec<String> {
        facts
            .get(vulnerability)
            .map(|facts| facts.aliases.clone())
            .unwrap_or_default()
    };
    let keyed: Vec<(i64, Vec<String>)> = rows
        .iter()
        .map(|(id, _, vulnerability, _, _)| {
            let mut identifiers = vec![vulnerability.clone()];
            identifiers.extend(aliases_of(vulnerability));
            (*id, identifiers)
        })
        .collect();
    let exploited = exploitation::actively_exploited(database, &keyed).await?;
    let wanted: BTreeSet<(i64, String)> = rows
        .iter()
        .filter(|(id, ..)| exploited.contains_key(id))
        .map(|(_, project_id, vulnerability, _, _)| {
            (
                *project_id,
                canonical_identifier(vulnerability, &aliases_of(vulnerability)),
            )
        })
        .collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let wanted_projects: Vec<i64> = wanted
        .iter()
        .map(|(project_id, _)| *project_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut existing: BTreeSet<(i64, String)> = BTreeSet::new();
    for chunk in wanted_projects.chunks(QUERY_CHUNK) {
        existing.extend(
            reporting_candidates::Entity::find()
                .filter(reporting_candidates::Column::ProjectId.is_in(chunk.iter().copied()))
                .select_only()
                .columns([
                    reporting_candidates::Column::ProjectId,
                    reporting_candidates::Column::VulnerabilityId,
                ])
                .into_tuple::<(i64, String)>()
                .all(database)
                .await?,
        );
    }
    let now = Utc::now().fixed_offset();
    let mut created = Vec::new();
    for (project_id, vulnerability_id) in wanted.difference(&existing) {
        let candidate = reporting_candidates::ActiveModel {
            project_id: Set(*project_id),
            vulnerability_id: Set(vulnerability_id.clone()),
            state: Set(State::Candidate.as_str().to_owned()),
            detected_at: Set(now),
            ..Default::default()
        }
        .insert(database)
        .await?;
        record(
            database,
            candidate.id,
            EventKind::Detected,
            None,
            None,
            None,
            None,
        )
        .await?;
        created.push(candidate.id);
    }
    Ok(created)
}

async fn record(
    database: &impl ConnectionTrait,
    candidate_id: i64,
    kind: EventKind,
    actor: Option<&Actor>,
    step: Option<Step>,
    occurred_at: Option<DateTime<FixedOffset>>,
    reason: Option<String>,
) -> Result<()> {
    reporting_events::ActiveModel {
        candidate_id: Set(candidate_id),
        created_at: Set(Utc::now().fixed_offset()),
        kind: Set(kind.as_str().to_owned()),
        step: Set(step.map(|step| step.as_str().to_owned())),
        occurred_at: Set(occurred_at),
        actor_user_id: Set(actor.map(|actor| actor.user_id)),
        reason: Set(reason),
        ..Default::default()
    }
    .insert(database)
    .await?;
    Ok(())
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
