//! The audit archive of a project version: one ZIP file that holds what a manufacturer shows
//! to an auditor or a market surveillance authority for that version.
//!
//! | Entry | Content |
//! | --- | --- |
//! | `manifest.json` | The project, the version, the time of the export, and the name, size and SHA-256 digest of every other entry; for each SBOM document also the upload it came with, the upload token that sent it and, if the retention removed the content, when |
//! | `sbom/<time>-<upload>.<extension>` | An SBOM document, exactly as received ([`crate::documents`]) |
//! | `vex.cdx.json` | The findings of the version as a CycloneDX VEX document ([`crate::vex`]) |
//! | `report.html` | The vulnerability report of the version ([`crate::report`]) |
//! | `finding-history.json` | Every finding of the version with its events: who changed it, when and why |
//!
//! [`collect`] reads and authorizes everything that depends on the database. [`Archive`] turns
//! that and the rendered report into the bytes of the ZIP file, one chunk at a time, so that a
//! server can stream it. The report is rendered by the caller: it is HTML built by the
//! interface, which this crate does not know.
//!
//! # Which documents
//!
//! A version has one document for each upload, and CI may upload at every build. [`Selection`]
//! decides what the archive holds: every document, or the newest one only. The manifest lists
//! each upload considered, and says when its document is not in the archive: the upload had
//! none, or the retention removed it. The size and the digest of a removed document stay in the
//! manifest.
//!
//! # Memory
//!
//! Nanobom does not hold all the documents at once. The generated entries are built in memory,
//! as large as the report is, and so are the manifest and the list of entries still to send,
//! which grow with the number of uploads. SBOM documents are read from the database one at a
//! time, compressed, and copied into the archive without being inflated
//! ([`ZipWriter::add_gzip`]). The size limits of [`crate::zip`] apply.
//!
//! # Consistency and integrity
//!
//! [`collect`] and [`Archive::next_chunk`] do not share a transaction: the archive is not a
//! snapshot. A document that the retention removes between the two fails the export, and the
//! caller must abort the response ([`Archive::next_chunk`]). A finding that changes meanwhile
//! shows in the VEX document and not in the history, or the other way round.
//!
//! The manifest is not signed. The SHA-256 digests in it prove that the entries are what the
//! manifest says, not who made the archive. A reader who needs that records the digest of the
//! ZIP file or signs it.

use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, FixedOffset, Utc};
use nanobom_entity::{finding_events, sbom_documents, sbom_uploads};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    documents::{self, Summary},
    error::Result,
    findings::{self, Event, EventKind, Justification, Status},
    problem::Problem,
    zip::ZipWriter,
};

/// Findings whose events one query reads, to stay under the limit of bound parameters.
const FINDINGS_PER_QUERY: usize = 500;

/// The version of the format of `manifest.json`. A change that removes or renames a field
/// raises it.
pub const MANIFEST_FORMAT_VERSION: u32 = 1;

/// Which SBOM documents of a version an archive holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// The document of every upload to the version.
    All,
    /// The document of the latest upload to the version.
    Latest,
}

impl Selection {
    /// `all` or `latest`, as the `documents` parameter of the export spells them.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "all" => Some(Self::All),
            "latest" => Some(Self::Latest),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Latest => "latest",
        }
    }
}

/// An upload of the version, with what is kept of its document.
#[derive(Debug, Clone)]
struct ArchivedUpload {
    upload: sbom_uploads::Model,
    /// The name of the upload token that sent the upload; `None` once the token is deleted.
    token: Option<String>,
    document: Option<Summary>,
}

/// What the database says about a version, once the reader is authorized.
pub struct Collected {
    pub organization_slug: String,
    pub project_slug: String,
    pub project_name: String,
    /// Empty for the unnamed version.
    pub version: String,
    selection: Selection,
    /// The uploads considered, oldest first.
    uploads: Vec<ArchivedUpload>,
    vex: crate::vex::Document,
    history: Vec<FindingHistory>,
}

/// A finding of the version with its events, as the finding page shows them.
#[derive(Debug, Serialize)]
struct FindingHistory {
    finding: i64,
    vulnerability: String,
    purl: String,
    status: Status,
    first_seen_at: DateTime<FixedOffset>,
    last_seen_at: DateTime<FixedOffset>,
    fixed_at: Option<DateTime<FixedOffset>>,
    /// Oldest first.
    events: Vec<EventEntry>,
}

#[derive(Debug, Serialize)]
struct EventEntry {
    at: DateTime<FixedOffset>,
    kind: EventKind,
    /// The username of the member who made the change.
    actor: Option<String>,
    /// The name of the upload token that imported the change from a VEX document.
    token: Option<String>,
    reason: Option<String>,
    justification: Option<Justification>,
    run: Option<i64>,
}

impl From<Event> for EventEntry {
    fn from(event: Event) -> Self {
        Self {
            at: event.created_at,
            kind: event.kind,
            actor: event.actor,
            token: event.token,
            reason: event.reason,
            justification: event.justification,
            run: event.run_id,
        }
    }
}

/// Reads what the archive of a project version needs from the database. `version` is the
/// version's name, `None` for the latest. Requires [`crate::access::Permission::View`]; a
/// missing organization, project or version, or one outside a token's reach, is
/// [`crate::Error::NotFound`].
pub async fn collect(
    database: &impl ConnectionTrait,
    reader: impl Into<crate::access::Reader>,
    organization_slug: &str,
    project_slug: &str,
    version: Option<&str>,
    selection: Selection,
) -> Result<Collected> {
    let reader = reader.into();
    let organization = crate::organizations::find(database, reader, organization_slug).await?;
    let project = crate::projects::find(database, reader, organization.id, project_slug).await?;
    let version = crate::versions::select(database, project.id, version).await?;

    let mut uploads = sbom_uploads::Entity::find()
        .filter(sbom_uploads::Column::VersionId.eq(version.id))
        .order_by_asc(sbom_uploads::Column::UploadedAt)
        .order_by_asc(sbom_uploads::Column::Id)
        .all(database)
        .await?;
    if selection == Selection::Latest {
        uploads = uploads.pop().into_iter().collect();
    }
    let ids: Vec<i64> = uploads.iter().map(|upload| upload.id).collect();
    let mut summaries = documents::summaries(database, reader, project.id, &ids).await?;
    let tokens = findings::token_names(
        database,
        uploads.iter().filter_map(|upload| upload.upload_token_id),
    )
    .await?;
    let uploads = uploads
        .into_iter()
        .map(|upload| ArchivedUpload {
            document: summaries.remove(&upload.id),
            token: upload
                .upload_token_id
                .and_then(|id| tokens.get(&id).cloned()),
            upload,
        })
        .collect();

    let vex = crate::vex::version_document(
        database,
        project.clone(),
        &version,
        crate::vex::Audience::Members {
            organization_slug: &organization.slug,
        },
    )
    .await?;
    let history = history(database, project.clone(), &version).await?;
    Ok(Collected {
        organization_slug: organization.slug,
        project_slug: project.slug,
        project_name: project.name,
        version: version.name,
        selection,
        uploads,
        vex,
        history,
    })
}

/// The findings of a version with their events, by vulnerability then package URL.
async fn history(
    database: &impl ConnectionTrait,
    project: nanobom_entity::projects::Model,
    version: &nanobom_entity::project_versions::Model,
) -> Result<Vec<FindingHistory>> {
    let mut found =
        findings::version_findings(database, project, version, &findings::Filter::default())
            .await?;
    found.sort_by(|left, right| {
        (&left.vulnerability_id, &left.purl, left.id).cmp(&(
            &right.vulnerability_id,
            &right.purl,
            right.id,
        ))
    });
    let mut events: HashMap<i64, Vec<finding_events::Model>> = HashMap::new();
    for chunk in found.chunks(FINDINGS_PER_QUERY) {
        let rows = finding_events::Entity::find()
            .filter(finding_events::Column::FindingId.is_in(chunk.iter().map(|finding| finding.id)))
            .order_by_asc(finding_events::Column::CreatedAt)
            .order_by_asc(finding_events::Column::Id)
            .all(database)
            .await?;
        for row in rows {
            events.entry(row.finding_id).or_default().push(row);
        }
    }
    let members = findings::usernames(
        database,
        events
            .values()
            .flatten()
            .filter_map(|event| event.actor_user_id),
    )
    .await?;
    let tokens = findings::token_names(
        database,
        events
            .values()
            .flatten()
            .filter_map(|event| event.upload_token_id),
    )
    .await?;
    Ok(found
        .into_iter()
        .map(|finding| FindingHistory {
            events: events
                .remove(&finding.id)
                .unwrap_or_default()
                .into_iter()
                .map(|event| {
                    Event {
                        created_at: event.created_at,
                        kind: EventKind::parse(&event.kind),
                        actor: event.actor_user_id.and_then(|id| members.get(&id).cloned()),
                        token: event
                            .upload_token_id
                            .and_then(|id| tokens.get(&id).cloned()),
                        justification: Justification::from_column(event.justification.as_deref()),
                        reason: event.reason,
                        run_id: event.run_id,
                    }
                    .into()
                })
                .collect(),
            finding: finding.id,
            vulnerability: finding.vulnerability_id,
            purl: finding.purl,
            status: finding.status,
            first_seen_at: finding.first_seen_at,
            last_seen_at: finding.last_seen_at,
            fixed_at: finding.fixed_at,
        })
        .collect())
}

#[derive(Serialize)]
struct Manifest<'a> {
    format: &'static str,
    format_version: u32,
    generated_at: DateTime<FixedOffset>,
    nanobom_version: &'static str,
    organization: &'a str,
    project: ManifestProject<'a>,
    /// Empty for the unnamed version.
    version: &'a str,
    /// Which documents the archive was asked to hold: `all` or `latest`.
    documents: &'static str,
    /// The generated entries.
    files: Vec<ManifestFile>,
    /// The uploads considered, oldest first.
    sbom: Vec<ManifestUpload>,
}

#[derive(Serialize)]
struct ManifestProject<'a> {
    slug: &'a str,
    name: &'a str,
}

#[derive(Serialize)]
struct ManifestFile {
    name: &'static str,
    size: u64,
    sha256: String,
}

#[derive(Serialize)]
struct ManifestUpload {
    upload: i64,
    uploaded_at: DateTime<FixedOffset>,
    specification_version: String,
    serial_number: Option<String>,
    source_commit: Option<String>,
    image_tag: Option<String>,
    /// The name of the upload token that sent the upload, `null` once the token is deleted.
    uploaded_by_token: Option<String>,
    /// `null` when the upload has no document.
    media_type: Option<String>,
    size: Option<u64>,
    sha256: Option<String>,
    /// When the retention removed the content of the document; `null` if it did not.
    removed_at: Option<DateTime<FixedOffset>>,
    /// The entry that holds the document; `null` when it is not in the archive.
    file: Option<String>,
    /// Why the document is not in the archive: `no_document` (the upload was made before
    /// documents were kept) or `removed` (the retention removed it).
    omitted: Option<&'static str>,
}

enum Pending {
    Bytes {
        name: String,
        content: Vec<u8>,
    },
    Document {
        name: String,
        upload: i64,
        /// The size once inflated.
        size: u64,
        /// The size of the compressed content, which is what the archive holds.
        stored: u64,
    },
}

/// The bytes of an audit archive, produced one chunk at a time by [`Archive::next_chunk`].
pub struct Archive {
    writer: Option<ZipWriter>,
    pending: VecDeque<Pending>,
}

impl Archive {
    /// Lays the archive out. `report` is the rendered `report.html`; `generated_at` is the
    /// time of the export. It fails with [`Problem::AuditArchiveTooManyFiles`] or
    /// [`Problem::AuditArchiveTooLarge`] ([`crate::Error::Invalid`]) when the archive would
    /// exceed what [`crate::zip`] holds, before any byte is produced: the caller can answer
    /// with an error instead of a response that fails midway.
    pub fn new(collected: Collected, report: Vec<u8>, generated_at: DateTime<Utc>) -> Result<Self> {
        let generated = [
            ("vex.cdx.json", json(&collected.vex)),
            ("report.html", report),
            ("finding-history.json", json(&collected.history)),
        ];
        let files = generated
            .iter()
            .map(|(name, content)| ManifestFile {
                name,
                size: content.len() as u64,
                sha256: crate::tokens::hexadecimal(&Sha256::digest(content)),
            })
            .collect();
        let mut documents = Vec::new();
        let uploads = collected
            .uploads
            .iter()
            .map(|archived| {
                let upload = &archived.upload;
                let included = archived
                    .document
                    .as_ref()
                    .filter(|summary| summary.available());
                let file = included.map(|summary| {
                    let name = format!(
                        "sbom/{}-{}.{}",
                        upload
                            .uploaded_at
                            .with_timezone(&Utc)
                            .format("%Y%m%dT%H%M%SZ"),
                        upload.id,
                        extension(&summary.media_type),
                    );
                    documents.push(Pending::Document {
                        name: name.clone(),
                        upload: upload.id,
                        size: summary.size,
                        stored: summary.stored_size.unwrap_or_default(),
                    });
                    name
                });
                ManifestUpload {
                    upload: upload.id,
                    uploaded_at: upload.uploaded_at,
                    specification_version: upload.specification_version.clone(),
                    serial_number: upload.serial_number.clone(),
                    source_commit: upload.source_commit.clone(),
                    image_tag: upload.image_tag.clone(),
                    uploaded_by_token: archived.token.clone(),
                    media_type: archived
                        .document
                        .as_ref()
                        .map(|summary| summary.media_type.clone()),
                    size: archived.document.as_ref().map(|summary| summary.size),
                    sha256: archived
                        .document
                        .as_ref()
                        .map(|summary| summary.digest.clone()),
                    removed_at: archived
                        .document
                        .as_ref()
                        .and_then(|summary| summary.removed_at),
                    omitted: match &archived.document {
                        None => Some("no_document"),
                        Some(summary) if !summary.available() => Some("removed"),
                        Some(_) => None,
                    },
                    file,
                }
            })
            .collect();
        let manifest = Manifest {
            format: "nanobom-audit-archive",
            format_version: MANIFEST_FORMAT_VERSION,
            generated_at: generated_at.fixed_offset(),
            nanobom_version: env!("CARGO_PKG_VERSION"),
            organization: &collected.organization_slug,
            project: ManifestProject {
                slug: &collected.project_slug,
                name: &collected.project_name,
            },
            version: &collected.version,
            documents: collected.selection.as_str(),
            files,
            sbom: uploads,
        };
        let manifest = json(&manifest);
        check_fits(
            std::iter::once(("manifest.json", deflate_bound(manifest.len())))
                .chain(
                    generated
                        .iter()
                        .map(|(name, content)| (*name, deflate_bound(content.len()))),
                )
                .chain(documents.iter().filter_map(|pending| match pending {
                    Pending::Document { name, stored, .. } => Some((name.as_str(), *stored)),
                    Pending::Bytes { .. } => None,
                })),
        )?;
        let mut pending = VecDeque::new();
        pending.push_back(Pending::Bytes {
            name: "manifest.json".to_owned(),
            content: manifest,
        });
        pending.extend(documents);
        pending.extend(generated.into_iter().map(|(name, content)| Pending::Bytes {
            name: name.to_owned(),
            content,
        }));
        Ok(Self {
            writer: Some(ZipWriter::new(generated_at)),
            pending,
        })
    }

    /// The next bytes of the archive, `None` once it is complete. An error means the archive
    /// cannot be completed (a document removed since [`collect`], or a limit of ZIP): the bytes
    /// already sent are not a valid archive and the caller must abort the response.
    pub async fn next_chunk(
        &mut self,
        database: &impl ConnectionTrait,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let Some(writer) = self.writer.as_mut() else {
            return Ok(None);
        };
        match self.pending.pop_front() {
            Some(Pending::Bytes { name, content }) => writer.add(&name, &content).map(Some),
            Some(Pending::Document {
                name, upload, size, ..
            }) => {
                let row = sbom_documents::Entity::find_by_id(upload)
                    .one(database)
                    .await
                    .map_err(std::io::Error::other)?;
                let compressed = row.and_then(|row| row.content).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("the document of upload {upload} was removed meanwhile"),
                    )
                })?;
                writer.add_gzip(&name, &compressed, size).map(Some)
            }
            None => {
                let writer = self.writer.take().expect("checked above");
                writer.finish().map(Some)
            }
        }
    }
}

/// An upper bound of the size of `length` bytes compressed with deflate: the stream stores a
/// block that does not compress, at a cost of a few bytes for each block.
fn deflate_bound(length: usize) -> u64 {
    length as u64 + length as u64 / 1000 + 64
}

/// Whether entries `(name, bytes of content in the archive)` fit in a ZIP archive without ZIP64,
/// counting the headers and the end record. The sizes are upper bounds, so a refusal can come a
/// little before the real limit, and [`ZipWriter`] still checks the real sizes.
fn check_fits<'a>(entries: impl Iterator<Item = (&'a str, u64)>) -> Result<()> {
    /// The end record of the central directory.
    const END_RECORD: u64 = 22;
    let mut count = 0_usize;
    let mut bytes = END_RECORD;
    for (name, content) in entries {
        count += 1;
        bytes = bytes
            .saturating_add(content)
            .saturating_add(crate::zip::entry_overhead(name));
    }
    if count > crate::zip::MAXIMUM_ENTRIES {
        return Err(crate::Error::invalid(Problem::AuditArchiveTooManyFiles {
            maximum: crate::zip::MAXIMUM_ENTRIES,
        }));
    }
    if bytes > crate::zip::MAXIMUM_BYTES {
        return Err(crate::Error::invalid(Problem::AuditArchiveTooLarge));
    }
    Ok(())
}

fn extension(media_type: &str) -> &'static str {
    if media_type == documents::SPDX_MEDIA_TYPE {
        "spdx.json"
    } else {
        "cdx.json"
    }
}

fn json(value: &impl Serialize) -> Vec<u8> {
    // The values are plain structures with text keys: serializing them cannot fail.
    serde_json::to_vec_pretty(value).expect("serialize to memory")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, zip};

    const GIBIBYTE: u64 = 1 << 30;

    fn problem(result: Result<()>) -> Problem {
        match result {
            Err(Error::Invalid(problem)) => problem,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_archive_within_the_limits_fits() {
        let entries = (0..zip::MAXIMUM_ENTRIES).map(|_| ("a", 10));
        assert!(check_fits(entries).is_ok());
        assert!(check_fits([("a", 3 * GIBIBYTE)].into_iter()).is_ok());
    }

    #[test]
    fn too_many_entries_are_refused() {
        let entries = (0..=zip::MAXIMUM_ENTRIES).map(|_| ("a", 10));
        assert!(matches!(
            problem(check_fits(entries)),
            Problem::AuditArchiveTooManyFiles { maximum } if maximum == zip::MAXIMUM_ENTRIES
        ));
    }

    #[test]
    fn too_many_bytes_are_refused_even_when_each_entry_fits() {
        // Two entries of 2 GiB: each is within the limit of an entry, their sum is not.
        let entries = [("a", 2 * GIBIBYTE), ("b", 2 * GIBIBYTE)];
        assert!(matches!(
            problem(check_fits(entries.into_iter())),
            Problem::AuditArchiveTooLarge
        ));
    }

    #[test]
    fn the_bound_of_deflate_exceeds_incompressible_data() {
        assert!(deflate_bound(0) >= 8);
        assert!(deflate_bound(1_000_000) > 1_000_000);
    }
}
