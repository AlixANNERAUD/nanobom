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

use std::collections::BTreeSet;

use chrono::Utc;
use nanobom_entity::{findings, organizations, projects, reporting_candidates, reporting_events};
use sea_orm::{
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionSession, TransactionTrait,
    sea_query::{OnConflict, SelectStatement},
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
}

impl State {
    /// The name stored in `reporting_candidates.state`.
    pub fn as_str(self) -> &'static str {
        match self {
            State::Candidate => "candidate",
        }
    }
}

/// What happened to a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Detected,
}

impl EventKind {
    /// The name stored in `reporting_events.kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Detected => "detected",
        }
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
    /// The finding's vulnerability identifier and its aliases.
    identifiers: Vec<String>,
}

/// The findings of the given projects that affect the product (see [`affects_product`]), in a
/// version that [`reportable_versions`] returns, whether or not they are exploited.
async fn affecting(database: &impl ConnectionTrait, project_ids: &[i64]) -> Result<Vec<Affecting>> {
    type Row = (i64, i64, String, String, Option<String>);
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
    rows.retain(|(_, _, _, status, justification)| {
        affects_product(
            Status::parse(status),
            Justification::from_column(justification.as_deref()),
        )
    });
    let facts = vulnerability_facts(
        database,
        rows.iter()
            .map(|(_, _, vulnerability, ..)| vulnerability.as_str()),
    )
    .await?;
    Ok(rows
        .into_iter()
        .map(|(finding_id, project_id, vulnerability_id, ..)| {
            let aliases = facts
                .get(&vulnerability_id)
                .map(|facts| facts.aliases.clone())
                .unwrap_or_default();
            let mut identifiers = vec![vulnerability_id];
            identifiers.extend(aliases);
            Affecting {
                finding_id,
                project_id,
                identifiers,
            }
        })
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
                .map(move |evidence| (project_id, evidence.identifier.clone()))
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
