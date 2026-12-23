//! The CSAF provider of the instance (section 7 of the CSAF 2.0 specification): the public CSAF
//! documents ([`crate::csaf`]) of the projects listed in it, for the tools and aggregators that
//! collect advisories at `/.well-known/csaf/`.
//!
//! A project is listed when those who manage it turn its public page on and then list it
//! ([`crate::public_pages::set_csaf_listed`]): the page is reachable only with its key, while the
//! provider lets anyone enumerate the documents. Only **active** versions are listed: an
//! inactive version is no longer evaluated, and members made it inactive to stop following it.
//! A version that turns inactive leaves the provider: its document is no longer listed or
//! served, and its last state stays only in the copies that tools and aggregators made.
//!
//! The provider distributes only documents under the namespace of its own publisher: the
//! projects of an organization with another one ([`crate::csaf_publisher`]) are never in it,
//! listed or not.
//!
//! Nothing here takes an actor: everything the provider serves is public by the decision of a
//! project's managers, and a document that is not listed is [`Error::NotFound`], whatever the
//! reason.
//!
//! The provider stores nothing: each request derives the documents from the findings, as
//! [`crate::csaf::export`] does. A listing ([`entries`]) reads only the revision history of each
//! listed version, never its OSV records, but its cost still grows with the listed versions and
//! their findings; only [`document`] builds a document.

use chrono::{DateTime, Datelike};
use nanobom_entity::{project_public_pages, project_versions, projects};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Select};
use serde::{Deserialize, Serialize};

use crate::{
    csaf::{self, Audience, Document, DocumentPublisher, Publisher},
    csaf_publisher,
    error::{Error, Result},
};

/// The CSAF version of the provider metadata.
pub const METADATA_VERSION: &str = "2.0";

/// A document in the provider, at `{year}/{file_name}` in the TLP:WHITE folder, as the listings
/// name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderEntry {
    /// The year of the document's initial release: section 7.1.11 puts each document in the
    /// folder of that year.
    pub year: i32,
    pub file_name: String,
    /// The `current_release_date` of the document.
    pub current_release_date: String,
}

impl ProviderEntry {
    /// The path of the document in the TLP:WHITE folder, as `index.txt` and `changes.csv` list it.
    pub fn path(&self) -> String {
        format!("{}/{}", self.year, self.file_name)
    }
}

/// `provider-metadata.json`. Field names follow the provider metadata JSON schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderMetadata {
    pub canonical_url: String,
    pub distributions: Vec<Distribution>,
    pub last_updated: String,
    #[serde(rename = "list_on_CSAF_aggregators")]
    pub list_on_csaf_aggregators: bool,
    pub metadata_version: String,
    #[serde(rename = "mirror_on_CSAF_aggregators")]
    pub mirror_on_csaf_aggregators: bool,
    pub publisher: DocumentPublisher,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Distribution {
    pub directory_url: String,
}

/// What the provider metadata asks of CSAF aggregators. Both are off by default: listing and
/// mirroring spread the documents beyond the instance, which the operator decides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Aggregators {
    /// `list_on_CSAF_aggregators`: aggregators may list the provider.
    pub list: bool,
    /// `mirror_on_CSAF_aggregators`: aggregators may mirror its documents.
    pub mirror: bool,
}

/// The listed projects that the provider of this publisher may distribute.
pub(crate) fn pages(publisher: &Publisher) -> Select<project_public_pages::Entity> {
    project_public_pages::Entity::find()
        .filter(project_public_pages::Column::CsafListed.eq(true))
        .filter(
            project_public_pages::Column::ProjectId
                .in_subquery(csaf_publisher::distributed_projects(publisher)),
        )
}

/// Whether any project is listed: the provider exists only then.
pub async fn active(database: &impl ConnectionTrait, publisher: &Publisher) -> Result<bool> {
    Ok(pages(publisher).one(database).await?.is_some())
}

/// The documents of the active versions of every listed project, by project then version.
pub async fn entries(
    database: &impl ConnectionTrait,
    publisher: &Publisher,
) -> Result<Vec<ProviderEntry>> {
    let listed: Vec<i64> = pages(publisher)
        .order_by_asc(project_public_pages::Column::ProjectId)
        .all(database)
        .await?
        .into_iter()
        .map(|page| page.project_id)
        .collect();
    let mut entries = Vec::new();
    for project_id in listed {
        let versions = project_versions::Entity::find()
            .filter(project_versions::Column::ProjectId.eq(project_id))
            .filter(project_versions::Column::Active.eq(true))
            .order_by_asc(project_versions::Column::Id)
            .all(database)
            .await?;
        for version in versions {
            let (initial, current) = csaf::release_dates(database, &version).await?;
            entries.push(ProviderEntry {
                year: year(&initial),
                file_name: csaf::file_name(&csaf::tracking_id(project_id, version.id)),
                current_release_date: current,
            });
        }
    }
    Ok(entries)
}

/// [`Error::NotFound`] unless `file_name` is the document of an active version of a listed
/// project. A copy of a document must pass this check each time it is served: a project that
/// leaves the provider then leaves it at once.
pub async fn check(
    database: &impl ConnectionTrait,
    publisher: &Publisher,
    file_name: &str,
) -> Result<()> {
    listed(database, publisher, file_name).await.map(drop)
}

/// The project and version whose document is `file_name`, per [`check`].
async fn listed(
    database: &impl ConnectionTrait,
    publisher: &Publisher,
    file_name: &str,
) -> Result<(projects::Model, project_versions::Model)> {
    let (project_id, version_id) = identifiers(file_name).ok_or(Error::NotFound)?;
    // `nanobom-01-2.json` or `nanobom-+1-2.json` parse too: only the name the listings give is
    // served, checked before anything is built.
    if csaf::file_name(&csaf::tracking_id(project_id, version_id)) != file_name {
        return Err(Error::NotFound);
    }
    pages(publisher)
        .filter(project_public_pages::Column::ProjectId.eq(project_id))
        .one(database)
        .await?
        .ok_or(Error::NotFound)?;
    let project = projects::Entity::find_by_id(project_id)
        .one(database)
        .await?
        .ok_or(Error::NotFound)?;
    let version = project_versions::Entity::find_by_id(version_id)
        .filter(project_versions::Column::ProjectId.eq(project_id))
        .filter(project_versions::Column::Active.eq(true))
        .one(database)
        .await?
        .ok_or(Error::NotFound)?;
    Ok((project, version))
}

/// The document at `{year}/{file_name}` in the TLP:WHITE folder; [`Error::NotFound`] unless its
/// project is listed, its version is active, and both parts of the path are its own.
pub async fn document(
    database: &impl ConnectionTrait,
    publisher: &Publisher,
    year: i32,
    file_name: &str,
) -> Result<Document> {
    let (project, version) = listed(database, publisher, file_name).await?;
    let document =
        csaf::version_document(database, &project, &version, Audience::Public, publisher).await?;
    // The organization may have changed its publisher after the check: the provider must not
    // give the document, nor a cache keep it.
    if document.document.publisher.namespace != publisher.namespace
        || self::year(&document.document.tracking.initial_release_date) != year
    {
        return Err(Error::NotFound);
    }
    Ok(document)
}

/// The project and version identifiers of a file name made by [`csaf::file_name`] from
/// [`csaf::tracking_id`].
fn identifiers(file_name: &str) -> Option<(i64, i64)> {
    let (project, version) = file_name
        .strip_prefix("nanobom-")?
        .strip_suffix(".json")?
        .split_once('-')?;
    Some((project.parse().ok()?, version.parse().ok()?))
}

/// The year of a release date. The dates are RFC 3339, written by [`csaf`] itself.
fn year(date: &str) -> i32 {
    DateTime::parse_from_rfc3339(date)
        .expect("CSAF release dates are RFC 3339")
        .year()
}

/// The provider metadata of the provider whose root folder, `/.well-known/csaf/` of the public
/// URL, is `root` (ending with a slash), listing `entries`.
pub fn metadata(
    root: &str,
    publisher: &Publisher,
    aggregators: Aggregators,
    entries: &[ProviderEntry],
) -> ProviderMetadata {
    ProviderMetadata {
        canonical_url: format!("{root}provider-metadata.json"),
        distributions: vec![Distribution {
            directory_url: format!("{root}white/"),
        }],
        last_updated: last_updated(entries),
        list_on_csaf_aggregators: aggregators.list,
        metadata_version: METADATA_VERSION.to_owned(),
        mirror_on_csaf_aggregators: aggregators.mirror,
        publisher: csaf::document_publisher(publisher),
        role: "csaf_provider".to_owned(),
    }
}

/// The latest current release date of the documents, or the Unix epoch when there are none (the
/// listed projects have no active version), since the field is required. It can go backwards when
/// a document leaves the provider. The dates are all UTC in the same format, so the greatest
/// text is the latest date.
fn last_updated(entries: &[ProviderEntry]) -> String {
    entries
        .iter()
        .map(|entry| entry.current_release_date.as_str())
        .max()
        .unwrap_or("1970-01-01T00:00:00Z")
        .to_owned()
}
