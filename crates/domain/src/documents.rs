//! The SBOM documents of uploads, kept as received.
//!
//! The EU Cyber Resilience Act makes the SBOM part of the technical documentation of a product,
//! which its manufacturer keeps for years and hands to market surveillance authorities. The
//! components parsed from an upload are not that document: [`crate::inventory::parse`] builds a
//! [`StoredDocument`] from the exact bytes it receives, and [`crate::inventory::ingest`] stores it
//! with the upload (table `sbom_documents`, one row per upload).
//!
//! A document is kept compressed with gzip, with its media type, its size and the SHA-256
//! digest of the bytes received. The digest proves what was received, and it stays after the
//! retention removes the content.
//!
//! [`of_upload`] and [`latest_of_version`] read a document back, with the authorization of the
//! project's other data ([`crate::access::Permission::View`]); a document that is not kept is
//! [`Error::NotFound`], like a document of another organization. Uploads made before nanobom
//! kept documents have none.
//!
//! # Memory
//!
//! Reading a document loads its compressed content, which is between one fifth and one tenth of
//! the document for JSON, and [`DocumentReader`] inflates it a chunk at a time: the memory used
//! does not grow with the inflated size.

use std::io::{Cursor, Read, Write};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use nanobom_entity::{sbom_documents, sbom_uploads};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
    QueryOrder,
};
use sha2::{Digest, Sha256};

use crate::{
    access::Reader,
    error::{Error, Result},
};

/// The media type of a CycloneDX JSON document.
pub const CYCLONEDX_MEDIA_TYPE: &str = "application/vnd.cyclonedx+json";
/// The media type of an SPDX JSON document.
pub const SPDX_MEDIA_TYPE: &str = "application/spdx+json";

/// A document ready to be stored with its upload.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredDocument {
    pub media_type: &'static str,
    /// The size of the document as received, in bytes.
    pub size: u64,
    /// The SHA-256 digest of the document as received, in lower-case hexadecimal.
    pub digest: String,
    /// The document compressed with gzip.
    pub(crate) compressed: Vec<u8>,
}

// The content is omitted: a debug print of an upload must not dump megabytes.
impl std::fmt::Debug for StoredDocument {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredDocument")
            .field("media_type", &self.media_type)
            .field("size", &self.size)
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

impl StoredDocument {
    /// Compresses `bytes` and computes their digest. It runs on whatever thread calls it: the
    /// server calls it on the blocking pool, with the parsing.
    pub fn new(bytes: &[u8], media_type: &'static str) -> Self {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        // Writing to a vector cannot fail.
        encoder.write_all(bytes).expect("write to memory");
        let compressed = encoder.finish().expect("write to memory");
        Self {
            media_type,
            size: bytes.len() as u64,
            digest: crate::tokens::hexadecimal(&Sha256::digest(bytes)),
            compressed,
        }
    }
}

/// Stores `document` with the upload `upload_id`.
pub(crate) async fn insert(
    database: &impl ConnectionTrait,
    upload_id: i64,
    document: StoredDocument,
) -> Result<()> {
    sbom_documents::ActiveModel {
        upload_id: Set(upload_id),
        media_type: Set(document.media_type.to_owned()),
        size: Set(i64::try_from(document.size).unwrap_or(i64::MAX)),
        digest: Set(document.digest),
        content: Set(Some(document.compressed)),
        removed_at: Set(None),
    }
    .insert(database)
    .await?;
    Ok(())
}

/// A stored document with the upload it came with.
#[derive(Debug, Clone)]
pub struct Document {
    pub upload: sbom_uploads::Model,
    /// The slug of the organization, as stored (not as the caller typed it).
    pub organization_slug: String,
    /// The slug of the project, as stored.
    pub project_slug: String,
    /// The project version the upload went to; empty for the unnamed version.
    pub version: String,
    pub media_type: String,
    /// The size of the document as received, in bytes.
    pub size: u64,
    /// The SHA-256 digest of the document as received, in lower-case hexadecimal.
    pub digest: String,
    compressed: Vec<u8>,
}

impl Document {
    /// The file extension that goes with the media type, without the dot.
    pub fn extension(&self) -> &'static str {
        if self.media_type == SPDX_MEDIA_TYPE {
            "spdx.json"
        } else {
            "cdx.json"
        }
    }

    /// Reads the document as received. The compressed content moves into the reader, without a
    /// copy: a second call reads an empty document, so call it once, after the other fields.
    pub fn take_reader(&mut self) -> DocumentReader {
        DocumentReader(GzDecoder::new(Cursor::new(std::mem::take(
            &mut self.compressed,
        ))))
    }
}

/// The bytes of a document as received, inflated as they are read.
pub struct DocumentReader(GzDecoder<Cursor<Vec<u8>>>);

impl Read for DocumentReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

/// The document of one upload of a project, found by the slugs of its organization and project.
/// Requires the permission to view the project. An upload of another project, an upload
/// without a document and a document the retention removed are all [`Error::NotFound`].
pub async fn of_upload(
    database: &impl ConnectionTrait,
    reader: impl Into<Reader>,
    organization_slug: &str,
    project_slug: &str,
    upload_id: i64,
) -> Result<Document> {
    let (organization, project) =
        find_project(database, reader.into(), organization_slug, project_slug).await?;
    let upload = sbom_uploads::Entity::find_by_id(upload_id)
        .one(database)
        .await?
        .filter(|upload| upload.project_id == project.id)
        .ok_or(Error::NotFound)?;
    load(database, upload, organization, project).await
}

/// The document of the latest upload of a project version, `None` for the project's latest
/// version. Requires the permission to view the project. When that upload has no document, the
/// result is [`Error::NotFound`]: the document of an older upload would not describe the
/// components of the version.
pub async fn latest_of_version(
    database: &impl ConnectionTrait,
    reader: impl Into<Reader>,
    organization_slug: &str,
    project_slug: &str,
    version: Option<&str>,
) -> Result<Document> {
    let (organization, project) =
        find_project(database, reader.into(), organization_slug, project_slug).await?;
    let version = crate::versions::select(database, project.id, version).await?;
    let upload = sbom_uploads::Entity::find()
        .filter(sbom_uploads::Column::VersionId.eq(version.id))
        .order_by_desc(sbom_uploads::Column::UploadedAt)
        .order_by_desc(sbom_uploads::Column::Id)
        .one(database)
        .await?
        .ok_or(Error::NotFound)?;
    load(database, upload, organization, project).await
}

/// The organization and the project, for a reader who may view it: a missing organization, project, or one outside a
/// token's reach, is [`Error::NotFound`].
async fn find_project(
    database: &impl ConnectionTrait,
    reader: Reader,
    organization_slug: &str,
    project_slug: &str,
) -> Result<(
    crate::organizations::Organization,
    nanobom_entity::projects::Model,
)> {
    let organization = crate::organizations::find(database, reader, organization_slug).await?;
    let project = crate::projects::find(database, reader, organization.id, project_slug).await?;
    Ok((organization, project))
}

async fn load(
    database: &impl ConnectionTrait,
    upload: sbom_uploads::Model,
    organization: crate::organizations::Organization,
    project: nanobom_entity::projects::Model,
) -> Result<Document> {
    let row = sbom_documents::Entity::find_by_id(upload.id)
        .one(database)
        .await?
        .ok_or(Error::NotFound)?;
    let compressed = row.content.ok_or(Error::NotFound)?;
    let version = match upload.version_id {
        Some(id) => nanobom_entity::project_versions::Entity::find_by_id(id)
            .one(database)
            .await?
            .map(|version| version.name)
            .unwrap_or_default(),
        None => String::new(),
    };
    Ok(Document {
        upload,
        organization_slug: organization.slug,
        project_slug: project.slug,
        version,
        media_type: row.media_type,
        size: u64::try_from(row.size).unwrap_or_default(),
        digest: row.digest,
        compressed,
    })
}
