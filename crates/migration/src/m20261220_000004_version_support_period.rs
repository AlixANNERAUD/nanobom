//! The support period of a project version: the last day it is supported, and which advance
//! notice was last sent for that day.
//!
//! Both columns are nullable and have no default, so every existing version starts without a
//! declared end of support and without a notice sent. `support_ends_on` is a date, not a
//! timestamp: manufacturers declare the end of support as a day (the Cyber Resilience Act asks
//! for the month and year at least). `support_notice_days` is the smallest advance notice step,
//! in days, already announced for the current date. It is reset when the date changes, so a
//! new date is announced again.

use sea_orm_migration::{prelude::*, schema::*};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum ProjectVersions {
    Table,
    SupportEndsOn,
    SupportNoticeDays,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // One column per statement: SQLite cannot add several in one `ALTER TABLE`.
        manager
            .alter_table(
                Table::alter()
                    .table(ProjectVersions::Table)
                    .add_column(date_null(ProjectVersions::SupportEndsOn))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(ProjectVersions::Table)
                    .add_column(big_integer_null(ProjectVersions::SupportNoticeDays))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(ProjectVersions::Table)
                    .drop_column(ProjectVersions::SupportNoticeDays)
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(ProjectVersions::Table)
                    .drop_column(ProjectVersions::SupportEndsOn)
                    .to_owned(),
            )
            .await
    }
}
