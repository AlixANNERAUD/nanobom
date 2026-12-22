//! The uploaded SBOM documents (see `nanobom_domain::documents`): one row per upload, in a table
//! of its own.
//!
//! The document goes in a separate table, not in a column of `sbom_uploads`, so that listing
//! uploads never reads documents, and so that the retention can clear `content` while the media
//! type, size and digest stay: they prove what was received after the document is gone.
//!
//! `content` is the document as received, compressed with gzip. It is nullable for the
//! retention. Uploads made before this migration have no row: their document was never kept.

use sea_orm_migration::{prelude::*, schema::*};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum SbomUploads {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum SbomDocuments {
    Table,
    UploadId,
    MediaType,
    Size,
    Digest,
    Content,
    RemovedAt,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(SbomDocuments::Table)
                    .col(big_integer(SbomDocuments::UploadId).primary_key())
                    .col(string(SbomDocuments::MediaType))
                    .col(big_integer(SbomDocuments::Size))
                    .col(string(SbomDocuments::Digest))
                    .col(blob_null(SbomDocuments::Content))
                    .col(timestamp_with_time_zone_null(SbomDocuments::RemovedAt))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_sbom_documents_upload")
                            .from(SbomDocuments::Table, SbomDocuments::UploadId)
                            .to(SbomUploads::Table, SbomUploads::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(SbomDocuments::Table).to_owned())
            .await
    }
}
