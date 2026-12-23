//! The publisher that an organization gives to its CSAF documents ([`crate::csaf`]), in place of
//! the publisher of the instance.
//!
//! An instance can hold the products of several companies, and a CSAF document names the company
//! that speaks. Those who manage an organization choose its publisher, as they choose its name:
//! nanobom does not check that they own the namespace.
//!
//! The CSAF provider ([`crate::csaf_provider`]) is different: it belongs to the instance, and a
//! CSAF publisher distributes only documents of its own (section 7.2.1 of the specification). It
//! serves an organization only while the namespace of the organization is the one of the
//! instance. So a manager cannot make the instance distribute documents under another name, and
//! [`set`] removes the projects of the organization from the provider when the namespace becomes
//! a different one.

use nanobom_entity::{organizations, project_public_pages, projects};
use sea_orm::{
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect,
    TransactionSession, TransactionTrait,
    sea_query::{Expr, Query, SelectStatement},
};

use crate::{
    access::{Actor, Permission},
    csaf::Publisher,
    error::{Error, Result},
    names,
    problem::{Field, Problem},
};

/// Maximum length of a namespace, in bytes.
pub const MAXIMUM_NAMESPACE_LENGTH: usize = 500;

/// The publisher that an organization chose; `None` when it uses the one of the instance.
/// Requires [`Permission::View`].
pub async fn find(
    database: &impl ConnectionTrait,
    actor: &Actor,
    organization_id: i64,
) -> Result<Option<Publisher>> {
    actor
        .authorize(database, organization_id, Permission::View)
        .await?;
    chosen(database, organization_id).await
}

/// Sets the publisher of an organization, or returns to the one of the instance with `None`.
/// Requires [`Permission::ManageOrganization`]. When the namespace differs from the one of
/// `instance`, the projects of the organization leave the CSAF provider, and the result is how
/// many left. They do not come back by themselves: listing a project is a decision of its own.
pub async fn set(
    database: &(impl ConnectionTrait + TransactionTrait),
    actor: &Actor,
    organization_id: i64,
    publisher: Option<&Publisher>,
    instance: &Publisher,
) -> Result<u64> {
    let transaction = crate::database::begin_write(database).await?;
    actor
        .authorize(
            &transaction,
            organization_id,
            Permission::ManageOrganization,
        )
        .await?;
    let publisher = publisher.map(validated).transpose()?;
    let organization = organizations::Entity::find_by_id(organization_id)
        .one(&transaction)
        .await?
        .ok_or(Error::NotFound)?;
    let slug = organization.slug.clone();
    let differs = publisher
        .as_ref()
        .is_some_and(|publisher| publisher.namespace != instance.namespace);
    let (name, namespace) = publisher
        .map(|publisher| (publisher.name, publisher.namespace))
        .unzip();
    let mut active: organizations::ActiveModel = organization.into();
    active.csaf_publisher_name = Set(name);
    active.csaf_publisher_namespace = Set(namespace);
    active.update(&transaction).await?;
    let removed = if differs {
        let own = Query::select()
            .column(projects::Column::Id)
            .from(projects::Entity)
            .and_where(projects::Column::OrganizationId.eq(organization_id))
            .to_owned();
        project_public_pages::Entity::update_many()
            .col_expr(project_public_pages::Column::CsafListed, Expr::value(false))
            .filter(project_public_pages::Column::CsafListed.eq(true))
            .filter(project_public_pages::Column::ProjectId.in_subquery(own))
            .exec(&transaction)
            .await?
            .rows_affected
    } else {
        0
    };
    transaction.commit().await?;
    tracing::info!(
        organization = %slug,
        user = actor.user_id,
        removed,
        "CSAF publisher changed"
    );
    Ok(removed)
}

/// The publisher of the documents of an organization.
pub(crate) async fn effective(
    database: &impl ConnectionTrait,
    organization_id: i64,
    instance: &Publisher,
) -> Result<Publisher> {
    Ok(chosen(database, organization_id)
        .await?
        .unwrap_or_else(|| instance.clone()))
}

/// Refuses to list a project of an organization whose namespace is not the one of `instance`.
/// Call it in the transaction that lists the project: the lock on the organization makes a
/// concurrent [`set`] wait, so that it removes the new listing, or makes this wait for it. On
/// SQLite the write transaction already holds the database lock.
pub(crate) async fn authorize_listing(
    transaction: &impl ConnectionTrait,
    organization_id: i64,
    instance: &Publisher,
) -> Result<()> {
    let organization = organizations::Entity::find_by_id(organization_id)
        .lock_shared()
        .one(transaction)
        .await?
        .ok_or(Error::NotFound)?;
    match publisher_of(organization) {
        Some(publisher) if publisher.namespace != instance.namespace => {
            Err(Error::conflict(Problem::OtherCsafPublisher {
                namespace: instance.namespace.clone(),
            }))
        }
        _ => Ok(()),
    }
}

async fn chosen(
    database: &impl ConnectionTrait,
    organization_id: i64,
) -> Result<Option<Publisher>> {
    organizations::Entity::find_by_id(organization_id)
        .one(database)
        .await?
        .map(publisher_of)
        .ok_or(Error::NotFound)
}

fn publisher_of(organization: organizations::Model) -> Option<Publisher> {
    organization
        .csaf_publisher_name
        .zip(organization.csaf_publisher_namespace)
        .map(|(name, namespace)| Publisher { name, namespace })
}

/// The identifiers of the projects whose documents the provider of `instance` may distribute:
/// those of the organizations without a publisher, or with the namespace of the instance.
pub(crate) fn distributed_projects(instance: &Publisher) -> SelectStatement {
    let organizations = Query::select()
        .column(organizations::Column::Id)
        .from(organizations::Entity)
        .cond_where(
            Condition::any()
                .add(organizations::Column::CsafPublisherNamespace.is_null())
                .add(organizations::Column::CsafPublisherNamespace.eq(instance.namespace.as_str())),
        )
        .to_owned();
    Query::select()
        .column(projects::Column::Id)
        .from(projects::Entity)
        .and_where(projects::Column::OrganizationId.in_subquery(organizations))
        .to_owned()
}

/// Checks a publisher and gives the namespace the form of the instance's: no trailing slash, so
/// that `https://example.com` and `https://example.com/` name the same publisher.
fn validated(publisher: &Publisher) -> Result<Publisher> {
    let name = names::display_name(Field::CsafPublisherName, &publisher.name)?;
    let invalid = || Error::invalid(Problem::InvalidCsafNamespace);
    let url = crate::Url::parse(publisher.namespace.trim()).map_err(|_| invalid())?;
    let namespace = url.as_str().trim_end_matches('/').to_owned();
    // A password in the URL would be published.
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || namespace.len() > MAXIMUM_NAMESPACE_LENGTH
    {
        return Err(invalid());
    }
    Ok(Publisher { name, namespace })
}
