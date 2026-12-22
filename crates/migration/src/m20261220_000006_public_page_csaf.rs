//! The listing of a project in the CSAF provider of the instance (see
//! `nanobom_domain::csaf_provider`).
//!
//! A column of `project_public_pages` rather than a table: a project is listed only while its
//! public page is on, so turning the page off, which deletes the row, also removes the listing.
//! It is a second decision, off by default: a public page is reachable only with its key, while
//! the provider makes the project's documents enumerable by anyone.

use sea_orm_migration::{prelude::*, schema::*};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum ProjectPublicPages {
    Table,
    CsafListed,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(ProjectPublicPages::Table)
                    .add_column(boolean(ProjectPublicPages::CsafListed).default(false))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(ProjectPublicPages::Table)
                    .drop_column(ProjectPublicPages::CsafListed)
                    .to_owned(),
            )
            .await
    }
}
