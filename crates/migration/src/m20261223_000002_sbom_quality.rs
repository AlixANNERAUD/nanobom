//! The result of checking an upload against the data elements that public guidance expects of an
//! SBOM (see `nanobom_domain::quality`): the counts of each check, as JSON text. `NULL` for the
//! uploads stored before this migration, which nobody checked.
//!
//! The index serves the read of the latest result of every version of a project: for each
//! version, one upload is taken in the order of `uploaded_at` and `id`, which the last two
//! columns of the index give without a sort, whatever the number of uploads of the version.

use sea_orm_migration::{prelude::*, schema::*};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum SbomUploads {
    Table,
    Quality,
    ProjectId,
    VersionId,
    UploadedAt,
    Id,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SbomUploads::Table)
                    .add_column(text_null(SbomUploads::Quality))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("index_sbom_uploads_project_version_uploaded")
                    .table(SbomUploads::Table)
                    .col(SbomUploads::ProjectId)
                    .col(SbomUploads::VersionId)
                    .col(SbomUploads::UploadedAt)
                    .col(SbomUploads::Id)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_index(
                Index::drop()
                    .name("index_sbom_uploads_project_version_uploaded")
                    .table(SbomUploads::Table)
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(SbomUploads::Table)
                    .drop_column(SbomUploads::Quality)
                    .to_owned(),
            )
            .await
    }
}
