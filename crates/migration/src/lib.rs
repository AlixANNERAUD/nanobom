//! Database migrations of nanobom, written with SeaORM's schema builder so they run on every
//! database SeaORM supports. They are embedded in the binary and applied at startup.
//!
//! To change the schema, add a migration rather than editing one that was released: databases
//! that already applied it would never see the change. Name it `mYYYYMMDD_NNNNNN_purpose`,
//! append it to [`Migrator::migrations`], then run `mise run entities` to regenerate the
//! `nanobom-entity` crate from the migrated schema (entities are never edited by hand).
//!
//! SQLite can only add one column per `ALTER TABLE` and cannot add foreign keys to an existing
//! table, so migrations alter tables one column at a time and new relations get new tables.

pub use sea_orm_migration::prelude::*;

mod m20261107_000001_initial_schema;
mod m20261108_000001_prioritization;
mod m20261108_000002_webhook_deliveries;
mod m20261108_000003_component_dependencies;
mod m20261108_000004_dependency_graph_partial;
mod m20261108_000005_webhook_format;
mod m20261108_000006_vex;
mod m20261108_000007_token_scope;
mod m20261109_000001_component_license;
mod m20261109_000002_license_policy;
mod m20261109_000003_email_notifications;
mod m20261109_000004_project_versions;
mod m20261111_000001_project_badges;
mod m20261111_000002_project_tokens;
mod m20261114_000001_project_public_pages;
mod m20261220_000001_sbom_documents;
mod m20261220_000003_euvd_exploitation;
mod m20261220_000004_version_support_period;
mod m20261220_000006_public_page_csaf;
mod m20261223_000001_reporting;
mod m20261223_000002_sbom_quality;
mod m20261224_000001_organization_csaf_publisher;

/// Every migration of nanobom, in the order they apply; used by
/// `nanobom_domain::database::migrate` and by the `migrate` command.
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261107_000001_initial_schema::Migration),
            Box::new(m20261108_000001_prioritization::Migration),
            Box::new(m20261108_000002_webhook_deliveries::Migration),
            Box::new(m20261108_000003_component_dependencies::Migration),
            Box::new(m20261108_000004_dependency_graph_partial::Migration),
            Box::new(m20261108_000005_webhook_format::Migration),
            Box::new(m20261108_000006_vex::Migration),
            Box::new(m20261108_000007_token_scope::Migration),
            Box::new(m20261109_000001_component_license::Migration),
            Box::new(m20261109_000002_license_policy::Migration),
            Box::new(m20261109_000003_email_notifications::Migration),
            Box::new(m20261109_000004_project_versions::Migration),
            Box::new(m20261111_000001_project_badges::Migration),
            Box::new(m20261111_000002_project_tokens::Migration),
            Box::new(m20261114_000001_project_public_pages::Migration),
            Box::new(m20261220_000001_sbom_documents::Migration),
            Box::new(m20261220_000003_euvd_exploitation::Migration),
            Box::new(m20261220_000004_version_support_period::Migration),
            Box::new(m20261220_000006_public_page_csaf::Migration),
            Box::new(m20261223_000001_reporting::Migration),
            Box::new(m20261223_000002_sbom_quality::Migration),
            Box::new(m20261224_000001_organization_csaf_publisher::Migration),
        ]
    }
}
