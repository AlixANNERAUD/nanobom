//! Reporting of actively exploited vulnerabilities under the EU Cyber Resilience Act (see
//! `nanobom_domain::reporting`).
//!
//! - `organizations.reporting_enabled`: the organization tracks reporting candidates. It is off
//!   by default, so an upgrade does not start reminders for organizations that are not
//!   manufacturers.
//! - `reporting_candidates`: one row per project and vulnerability (its canonical identifier),
//!   with the times that the deadlines come from, the time each report was sent and the time
//!   each reminder was queued. A row is never deleted while its project exists.
//! - `reporting_events`: the history of each candidate, with who did what and why.

use sea_orm_migration::{prelude::*, schema::*};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Organizations {
    Table,
    ReportingEnabled,
}

#[derive(DeriveIden)]
enum Projects {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum ReportingCandidates {
    Table,
    Id,
    ProjectId,
    VulnerabilityId,
    State,
    DetectedAt,
    AwareAt,
    MeasureAvailableAt,
    EarlyWarningSentAt,
    NotificationSentAt,
    FinalReportSentAt,
    EarlyWarningRemindedAt,
    NotificationRemindedAt,
    FinalReportRemindedAt,
    AnnouncedAt,
}

#[derive(DeriveIden)]
enum ReportingEvents {
    Table,
    Id,
    CandidateId,
    CreatedAt,
    Kind,
    Step,
    OccurredAt,
    ActorUserId,
    Reason,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Organizations::Table)
                    .add_column(boolean(Organizations::ReportingEnabled).default(false))
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(ReportingCandidates::Table)
                    .col(big_pk_auto(ReportingCandidates::Id))
                    .col(big_integer(ReportingCandidates::ProjectId))
                    .col(string(ReportingCandidates::VulnerabilityId))
                    .col(string(ReportingCandidates::State))
                    .col(timestamp_with_time_zone(ReportingCandidates::DetectedAt))
                    .col(timestamp_with_time_zone_null(ReportingCandidates::AwareAt))
                    .col(timestamp_with_time_zone_null(
                        ReportingCandidates::MeasureAvailableAt,
                    ))
                    .col(timestamp_with_time_zone_null(
                        ReportingCandidates::EarlyWarningSentAt,
                    ))
                    .col(timestamp_with_time_zone_null(
                        ReportingCandidates::NotificationSentAt,
                    ))
                    .col(timestamp_with_time_zone_null(
                        ReportingCandidates::FinalReportSentAt,
                    ))
                    .col(timestamp_with_time_zone_null(
                        ReportingCandidates::EarlyWarningRemindedAt,
                    ))
                    .col(timestamp_with_time_zone_null(
                        ReportingCandidates::NotificationRemindedAt,
                    ))
                    .col(timestamp_with_time_zone_null(
                        ReportingCandidates::FinalReportRemindedAt,
                    ))
                    .col(timestamp_with_time_zone_null(
                        ReportingCandidates::AnnouncedAt,
                    ))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_reporting_candidates_project")
                            .from(ReportingCandidates::Table, ReportingCandidates::ProjectId)
                            .to(Projects::Table, Projects::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("index_reporting_candidates_project_vulnerability")
                    .table(ReportingCandidates::Table)
                    .col(ReportingCandidates::ProjectId)
                    .col(ReportingCandidates::VulnerabilityId)
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(ReportingEvents::Table)
                    .col(big_pk_auto(ReportingEvents::Id))
                    .col(big_integer(ReportingEvents::CandidateId))
                    .col(timestamp_with_time_zone(ReportingEvents::CreatedAt))
                    .col(string(ReportingEvents::Kind))
                    .col(string_null(ReportingEvents::Step))
                    .col(timestamp_with_time_zone_null(ReportingEvents::OccurredAt))
                    .col(big_integer_null(ReportingEvents::ActorUserId))
                    .col(text_null(ReportingEvents::Reason))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_reporting_events_candidate")
                            .from(ReportingEvents::Table, ReportingEvents::CandidateId)
                            .to(ReportingCandidates::Table, ReportingCandidates::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_reporting_events_actor")
                            .from(ReportingEvents::Table, ReportingEvents::ActorUserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::SetNull),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("index_reporting_events_candidate")
                    .table(ReportingEvents::Table)
                    .col(ReportingEvents::CandidateId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(ReportingEvents::Table).to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table(ReportingCandidates::Table).to_owned())
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Organizations::Table)
                    .drop_column(Organizations::ReportingEnabled)
                    .to_owned(),
            )
            .await
    }
}
