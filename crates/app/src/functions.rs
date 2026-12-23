//! Server functions: page data, and the actions behind the interface's forms.
//!
//! Actions are sent by plain HTML forms, so the interface works without JavaScript: each
//! action redirects back to the page it came from with a `notice` or `error` message.
//!
//! Each function is served at `/api/{endpoint}` and follows the same shape: [`actor`] (which
//! sends anonymous visitors to the sign-in page), then domain calls with that actor, which do
//! every permission check. Page loaders (`load_*`) return a [`crate::model`] type and turn domain
//! errors into an error status with [`failure`]. Actions return `Ok(())` even when the domain
//! refused: the outcome travels in the redirect ([`finish`], [`back`]), so the browser always
//! lands on a page. Cross-site posts are refused before they get here, by the server's CSRF
//! middleware.
//!
//! A few choices are not visible from the signatures:
//!
//! - a new upload token's secret goes through the session (`NEW_TOKEN`), never through a URL,
//!   and is shown once by the next settings page; a project's own token is the exception, loaded
//!   with the project page for those who manage tokens;
//! - deleting an organization or a project requires typing its slug, checked here before the
//!   domain is called;
//! - starting a run only queues it, after [`nanobom_domain::evaluation::authorize`]: the page
//!   comes back at once and shows the run when it is recorded.

use leptos::prelude::*;

#[cfg(feature = "ssr")]
use crate::components::format_time;
use crate::model::*;
#[cfg(feature = "ssr")]
use crate::server::{actor, back, context, failure, finish, redirect_with};

// ----- Pages -----

#[server(endpoint = "current_user")]
pub async fn load_current_user() -> Result<Option<CurrentUser>, ServerFnError> {
    use nanobom_domain::{organizations, users};
    let context = context()?;
    let Some(user) = crate::server::session().await?.user else {
        return Ok(None);
    };
    let Some(model) = users::find_by_id(&context.database, user.id)
        .await
        .map_err(failure)?
        .filter(|user| !user.is_disabled)
    else {
        return Ok(None);
    };
    let actor = nanobom_domain::access::Actor::from_user(&model);
    let organizations = organizations::list(&context.database, &actor)
        .await
        .map_err(failure)?;
    Ok(Some(CurrentUser {
        username: model.username,
        display_name: model.display_name,
        is_instance_administrator: model.is_instance_administrator,
        organizations: organizations
            .into_iter()
            .map(crate::server::organization)
            .collect(),
    }))
}

#[server(endpoint = "sign_in_options")]
pub async fn load_sign_in_options() -> Result<SignInOptions, ServerFnError> {
    let context = context()?;
    let signed_in = crate::server::session().await?.user.is_some();
    Ok(SignInOptions {
        local_accounts: context.settings.local_accounts,
        openid_button: context.settings.openid_button.clone(),
        signed_in,
    })
}

#[server(endpoint = "load_organizations")]
pub async fn load_organizations() -> Result<Vec<Organization>, ServerFnError> {
    let actor = actor().await?;
    let context = context()?;
    Ok(
        nanobom_domain::organizations::list(&context.database, &actor)
            .await
            .map_err(failure)?
            .into_iter()
            .map(crate::server::organization)
            .collect(),
    )
}

#[server(endpoint = "organization_page")]
pub async fn load_organization(organization: String) -> Result<OrganizationData, ServerFnError> {
    use nanobom_domain::{evaluation, findings, organizations};
    let actor = actor().await?;
    let database = &context()?.database;
    let found = organizations::find(database, &actor, &organization)
        .await
        .map_err(failure)?;
    let projects = findings::overview(
        database,
        &actor,
        found.id,
        context()?.settings.stale_after_days,
    )
    .await
    .map_err(failure)?;
    let runs = evaluation::recent_runs(database, &actor, found.id, 5)
        .await
        .map_err(failure)?;
    let licenses = nanobom_domain::licenses::counts_by_project(database, &actor, found.id)
        .await
        .map_err(failure)?
        .unwrap_or_default();
    Ok(OrganizationData {
        organization: crate::server::organization(found),
        projects: projects
            .into_iter()
            .map(|project| ProjectRow {
                slug: project.slug,
                name: project.name,
                last_upload_at: project.last_upload_at,
                open: crate::server::counts(project.open),
                ignored: project.ignored,
                known_exploited: project.known_exploited,
                stale: project.stale,
                licenses: licenses
                    .get(&project.id)
                    .copied()
                    .map(crate::server::license_counts)
                    .unwrap_or_default(),
            })
            .collect(),
        runs: runs.into_iter().map(run).collect(),
    })
}

#[cfg(feature = "ssr")]
fn run(run: nanobom_domain::evaluation::RunSummary) -> Run {
    Run {
        id: run.id,
        trigger: run.trigger,
        scope: run.scope,
        status: run.status,
        started_at: run.started_at,
        finished_at: run.finished_at,
        error: run.error,
        new_findings: run.new_findings,
        fixed_findings: run.fixed_findings,
    }
}

#[server(endpoint = "project_page")]
pub async fn load_project(
    organization: String,
    project: String,
    filter: FindingFilter,
) -> Result<ProjectData, ServerFnError> {
    use nanobom_domain::{
        documents::Summary, findings, inventory, organizations, projects, versions,
    };
    /// The uploads the history of the page lists.
    const SHOWN_UPLOADS: u64 = 10;
    use std::collections::HashMap;
    let actor = actor().await?;
    let database = &context()?.database;
    let found = organizations::find(database, &actor, &organization)
        .await
        .map_err(failure)?;
    let model = projects::find(database, &actor, found.id, &project)
        .await
        .map_err(failure)?;
    let domain_filter = findings::Filter {
        severities: filter
            .severity
            .as_deref()
            .and_then(Severity::parse)
            .map(|severity| vec![crate::server::domain_severity(severity)])
            .unwrap_or_default(),
        statuses: match filter.status.as_deref() {
            Some("all") => Vec::new(),
            Some(value) => value.parse().map(|status| vec![status]).unwrap_or_default(),
            None => vec![findings::Status::Open, findings::Status::Ignored],
        },
        ecosystem: filter.ecosystem.filter(|ecosystem| !ecosystem.is_empty()),
        exploited_only: filter.exploited,
    };
    let version = filter.version.as_deref();
    let list = findings::list_in_version(database, &actor, model.id, version, &domain_filter)
        .await
        .map_err(failure)?;
    let ecosystems = findings::ecosystems_in_version(database, &actor, model.id, version)
        .await
        .map_err(failure)?;
    let summary = findings::open_summary_in_version(database, &actor, model.id, version)
        .await
        .map_err(failure)?;
    let summaries = versions::list(database, &actor, model.id)
        .await
        .map_err(failure)?;
    let selected = match version {
        Some(name) => summaries.iter().find(|summary| summary.name == name),
        None => summaries.iter().find(|summary| summary.latest),
    }
    .ok_or_else(|| failure(nanobom_domain::Error::NotFound))?;
    let selected_id = selected.id;
    let selected_version = version_option(selected);
    let names: HashMap<i64, String> = summaries
        .iter()
        .map(|summary| (summary.id, summary.name.clone()))
        .collect();
    // Only the uploads the page shows are read: the history of a project that uploads at every
    // build is long. The latest upload of the version shown replaced its components, so its count
    // is theirs; it may be older than the uploads shown.
    let page = inventory::uploads_page(database, &actor, model.id, SHOWN_UPLOADS, 0)
        .await
        .map_err(failure)?;
    let latest = inventory::latest_upload(database, &actor, model.id, selected_id)
        .await
        .map_err(failure)?;
    let has_latest = latest.is_some();
    let documents = nanobom_domain::documents::summaries(
        database,
        &actor,
        model.id,
        &page
            .uploads
            .iter()
            .map(|upload| upload.id)
            .chain(latest.as_ref().map(|upload| upload.id))
            .collect::<Vec<_>>(),
    )
    .await
    .map_err(failure)?;
    // The latest upload of the version goes last, to be taken apart below.
    let mut entries: Vec<UploadEntry> = page
        .uploads
        .into_iter()
        .chain(latest)
        .map(|upload| UploadEntry {
            id: upload.id,
            document: documents.get(&upload.id).is_some_and(Summary::available),
            upload: Upload {
                version: upload
                    .version_id
                    .and_then(|id| names.get(&id).cloned())
                    .unwrap_or_default(),
                uploaded_at: upload.uploaded_at,
                specification_version: upload.specification_version,
                source_commit: upload.source_commit,
                image_tag: upload.image_tag,
                component_count: upload.component_count,
                components_without_purl: upload.components_without_purl,
                quality: nanobom_domain::quality::Report::from_stored(upload.quality.as_deref())
                    .map(|report| crate::server::quality_scores(&report.assess())),
            },
        })
        .collect();
    let version_entry = if has_latest { entries.pop() } else { None };
    let uploads = entries;
    let version_document = version_entry.as_ref().is_some_and(|entry| entry.document);
    let version_upload = version_entry.map(|entry| entry.upload);
    let component_count = version_upload.as_ref().map_or(0, |upload| {
        usize::try_from(upload.component_count).unwrap_or_default()
    });
    let stale = nanobom_domain::staleness::is_stale(
        model.created_at,
        model.last_upload_at,
        chrono::Utc::now().fixed_offset(),
        context()?.settings.stale_after_days,
    );
    let violations = nanobom_domain::licenses::violations_in_version(
        database,
        &actor,
        model.id,
        version,
        0,
        LicenseViolations::LISTED,
    )
    .await
    .map_err(failure)?;
    let licenses = violations.active.then(|| LicenseViolations {
        counts: crate::server::license_counts(violations.counts),
        items: violations
            .items
            .into_iter()
            .map(|violation| LicenseViolation {
                purl: violation.purl,
                name: violation.name,
                version: violation.version,
                license: violation.license,
                verdict: crate::server::license_action(violation.verdict),
                licenses: violation.licenses,
            })
            .collect(),
    });
    let organization = crate::server::organization(found);
    let public_page = if organization.role.can_manage() {
        let settings = context()?.settings;
        match nanobom_domain::public_pages::key(database, &actor, model.id)
            .await
            .map_err(failure)?
        {
            Some(key) => Some(ProjectPublicPage {
                url: public_page_url(&settings.public_url, &key),
                csaf_listed: nanobom_domain::public_pages::csaf_listed(
                    database,
                    &actor,
                    model.id,
                    &settings.csaf_publisher,
                )
                .await
                .map_err(failure)?,
            }),
            None => None,
        }
    } else {
        None
    };
    let badge = if organization.role.can_manage() {
        let public_url = context()?.settings.public_url;
        // Visitors of a README cannot open the project page: the badge links to the public page
        // when there is one.
        let target = match &public_page {
            Some(page) => page.url.clone(),
            None => nanobom_domain::notifications::link(
                &public_url,
                &format!(
                    "organizations/{}/projects/{}",
                    organization.slug, model.slug
                ),
            ),
        };
        nanobom_domain::badges::key(database, &actor, model.id)
            .await
            .map_err(failure)?
            .map(|key| project_badge(&public_url, &key, &target, public_page.is_some()))
    } else {
        None
    };
    let upload_token = if organization.role.can_manage() {
        let public_url = context()?.settings.public_url;
        // A project created by an older server during a rolling upgrade has no token until the
        // next start issues it: the page shows without the section rather than failing.
        match nanobom_domain::tokens::project_token(database, &actor, model.id).await {
            Ok(token) => Some(token),
            Err(nanobom_domain::Error::NotFound) => None,
            Err(error) => return Err(failure(error)),
        }
        .map(|token| project_upload_token(&public_url, &organization.slug, &model.slug, token))
    } else {
        None
    };
    Ok(ProjectData {
        last_upload_at: model.last_upload_at,
        created_at: model.created_at,
        stale,
        organization,
        slug: model.slug,
        name: model.name,
        findings: list.into_iter().map(crate::server::finding).collect(),
        ecosystems,
        uploads,
        versions: summaries.iter().map(version_option).collect(),
        version: selected_version,
        version_upload,
        version_document,
        component_count,
        licenses,
        counts: crate::server::counts(summary.counts),
        known_exploited: summary.known_exploited,
        badge,
        public_page,
        upload_token,
    })
}

/// A page of the components of a project version.
#[server(endpoint = "components_page")]
pub async fn load_components(
    organization: String,
    project: String,
    query: ComponentsQuery,
) -> Result<ComponentsData, ServerFnError> {
    use nanobom_domain::{
        inventory::{self, ComponentFilter},
        organizations, projects, versions,
    };
    let actor = actor().await?;
    let database = &context()?.database;
    let found = organizations::find(database, &actor, &organization)
        .await
        .map_err(failure)?;
    let model = projects::find(database, &actor, found.id, &project)
        .await
        .map_err(failure)?;
    let filter = match ComponentsShown::parse(query.show.as_deref()) {
        ComponentsShown::All => ComponentFilter::All,
        ComponentsShown::WithOpenFindings => ComponentFilter::WithOpenFindings,
        ComponentsShown::WithoutLicense => ComponentFilter::WithoutLicense,
    };
    let listed = inventory::list_components(
        database,
        &actor,
        model.id,
        query.version.as_deref(),
        &inventory::ComponentQuery {
            name: query.name.unwrap_or_default(),
            filter,
            page: query.page,
            per_page: inventory::COMPONENTS_PER_PAGE,
        },
    )
    .await
    .map_err(failure)?;
    let summaries = versions::list(database, &actor, model.id)
        .await
        .map_err(failure)?;
    let version = summaries
        .iter()
        .find(|summary| summary.id == listed.version.id)
        .map(version_option)
        .ok_or_else(|| failure(nanobom_domain::Error::NotFound))?;
    Ok(ComponentsData {
        organization: crate::server::organization(found),
        slug: model.slug,
        name: model.name,
        versions: summaries.iter().map(version_option).collect(),
        version,
        has_next: listed.has_next(),
        dependencies_partial: listed.version.dependencies_partial,
        matching: listed.matching,
        total: listed.total,
        without_purl: listed.without_purl,
        uploaded: listed.uploaded,
        quality: listed.quality.as_ref().map(crate::server::quality_data),
        page: listed.page,
        per_page: listed.per_page,
        components: listed
            .components
            .into_iter()
            .map(crate::server::listed_component)
            .collect(),
    })
}

/// A project's upload token with ready-to-paste uploads: a GitHub Actions step and a `curl`
/// command, both under the public URL and reading the token from `NANOBOM_TOKEN`, so the
/// snippets themselves hold no secret.
#[cfg(feature = "ssr")]
fn project_upload_token(
    public_url: &nanobom_domain::Url,
    organization: &str,
    project: &str,
    token: nanobom_domain::tokens::CreatedToken,
) -> ProjectUploadToken {
    use nanobom_domain::notifications::link;
    let base = public_url.as_str().trim_end_matches('/');
    let github_actions = format!(
        "- uses: AlixANNERAUD/nanobom-action@v1\n  with:\n    url: {base}\n    \
         token: ${{{{ secrets.NANOBOM_TOKEN }}}}\n    organization: '{organization}'\n    \
         project: '{project}'\n"
    );
    let endpoint = link(
        public_url,
        &format!("api/organizations/{organization}/projects/{project}/sbom"),
    );
    let curl = format!(
        "curl --fail-with-body --request PUT \\\n  \
         --header \"Authorization: Bearer $NANOBOM_TOKEN\" \\\n  \
         --data-binary @sbom.json \\\n  \
         {endpoint}\n"
    );
    ProjectUploadToken {
        secret: token.secret,
        last_used_at: token.token.last_used_at,
        github_actions,
        curl,
    }
}

/// The badge of a project as its settings show it: the image on this server, and Markdown that
/// links the image to `target`, both under the public URL.
#[cfg(feature = "ssr")]
fn project_badge(
    public_url: &nanobom_domain::Url,
    key: &str,
    target: &str,
    links_to_public_page: bool,
) -> ProjectBadge {
    let image_path = format!("badges/{key}.svg");
    let image = nanobom_domain::notifications::link(public_url, &image_path);
    ProjectBadge {
        image_path: format!("/{image_path}"),
        markdown: format!("[![vulnerabilities]({image})]({target})"),
        links_to_public_page,
    }
}

/// The address of the public page with this key, under the public URL.
#[cfg(feature = "ssr")]
fn public_page_url(public_url: &nanobom_domain::Url, key: &str) -> String {
    nanobom_domain::notifications::link(public_url, &format!("public/{key}"))
}

#[cfg(feature = "ssr")]
fn version_option(summary: &nanobom_domain::versions::VersionSummary) -> VersionOption {
    VersionOption {
        name: summary.name.clone(),
        latest: summary.latest,
        active: summary.active,
        last_upload_at: summary.last_upload_at,
        support_ends_on: summary.support_ends_on,
        supported: summary.supported,
        support_ended: summary
            .support_ends_on
            .is_some_and(|date| date < chrono::Utc::now().date_naive()),
        open: crate::server::counts(summary.open),
    }
}

/// The vulnerability report of a project version (`None`: the latest).
#[server(endpoint = "report_page")]
pub async fn load_report(
    organization: String,
    project: String,
    version: Option<String>,
) -> Result<ReportData, ServerFnError> {
    let actor = actor().await?;
    let context = context()?;
    let report = nanobom_domain::report::build(
        &context.database,
        &actor,
        &organization,
        &project,
        version.as_deref(),
        context.settings.stale_after_days,
    )
    .await
    .map_err(failure)?;
    Ok(crate::server::report(report, &context.settings.public_url))
}

#[server(endpoint = "finding_page")]
pub async fn load_finding(finding: i64) -> Result<FindingData, ServerFnError> {
    use nanobom_domain::findings;
    let actor = actor().await?;
    let database = &context()?.database;
    let detail = findings::detail(database, &actor, finding)
        .await
        .map_err(failure)?;
    Ok(FindingData {
        organization_slug: detail.organization_slug,
        project_slug: detail.finding.project_slug.clone(),
        can_triage: detail.can_triage,
        details_html: detail
            .details
            .map(|details| crate::markdown::render(&details))
            .filter(|html| !html.trim().is_empty()),
        published: detail.published,
        modified: detail.modified,
        cvss_version: detail.cvss_version,
        cvss_vector: detail.cvss_vector,
        fixed_versions: detail.fixed_versions,
        references: detail
            .references
            .into_iter()
            .map(|reference| Reference {
                kind: reference.kind,
                url: reference.url,
            })
            .collect(),
        ignored_by: detail.ignored_by,
        ignored_by_token: detail.ignored_by_token,
        affected_components: detail
            .affected_components
            .into_iter()
            .map(|component| AffectedComponent {
                finding_id: component.finding_id,
                organization_slug: component.organization_slug,
                project_slug: component.project_slug,
                version: component.version,
                purl: component.purl,
                status: crate::server::status(component.status),
            })
            .collect(),
        versions: detail
            .versions
            .into_iter()
            .map(|version| {
                use nanobom_domain::findings::{Status as Domain, VersionStatus};
                VersionFinding {
                    name: version.version,
                    latest: version.latest,
                    active: version.active,
                    current: version.current,
                    status: match version.status {
                        VersionStatus::Open => Some(crate::server::status(Domain::Open)),
                        VersionStatus::Ignored => Some(crate::server::status(Domain::Ignored)),
                        VersionStatus::Fixed => Some(crate::server::status(Domain::Fixed)),
                        VersionStatus::NotAffected => None,
                    },
                    finding_id: version.finding_id,
                }
            })
            .collect(),
        events: detail
            .events
            .into_iter()
            .map(|event| FindingEvent {
                created_at: event.created_at,
                kind: event.kind.as_str().to_owned(),
                actor: event.actor,
                token: event.token,
                reason: event.reason,
                justification: event
                    .justification
                    .map(|justification| justification.as_str().to_owned()),
            })
            .collect(),
        dependency_paths: detail
            .dependency_paths
            .map(|paths| crate::model::DependencyPaths {
                paths: paths
                    .paths
                    .into_iter()
                    .map(|path| {
                        path.into_iter()
                            .map(crate::server::dependency_component)
                            .collect()
                    })
                    .collect(),
                more: paths.more,
                partial: paths.partial,
            }),
        finding: crate::server::finding(detail.finding),
    })
}

#[server(endpoint = "search_components")]
pub async fn search_components(
    query: String,
    license: String,
    inactive: bool,
) -> Result<Vec<ComponentMatch>, ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    Ok(
        nanobom_domain::inventory::search_versions(database, &actor, &query, &license, inactive)
            .await
            .map_err(failure)?
            .matches
            .into_iter()
            .map(|component| ComponentMatch {
                organization_slug: component.organization_slug,
                project_slug: component.project_slug,
                project_version: component.project_version,
                project_version_active: component.project_version_active,
                purl: component.purl,
                ecosystem: component.ecosystem,
                name: component.name,
                version: component.version,
                license: component.license,
            })
            .collect(),
    )
}

/// Session key of a token created by the previous request, shown once on the settings page.
#[cfg(feature = "ssr")]
const NEW_TOKEN: &str = "settings.new_token";

#[server(endpoint = "settings_page")]
pub async fn load_settings(organization: String) -> Result<SettingsData, ServerFnError> {
    use nanobom_domain::{
        access::Permission, memberships, notifications, organizations, projects, tokens,
    };
    let actor = actor().await?;
    let database = &context()?.database;
    let found = organizations::find(database, &actor, &organization)
        .await
        .map_err(failure)?;
    actor
        .authorize(database, found.id, Permission::ManageMembers)
        .await
        .map_err(failure)?;
    let members = memberships::list(database, &actor, found.id)
        .await
        .map_err(failure)?;
    let tokens = tokens::list(database, &actor, found.id)
        .await
        .map_err(failure)?;
    let projects = projects::list(database, &actor, found.id)
        .await
        .map_err(failure)?;
    let webhook = notifications::get(database, &actor, found.id)
        .await
        .map_err(failure)?;
    let email = nanobom_domain::email::get(database, &actor, found.id)
        .await
        .map_err(failure)?;
    let deliveries = nanobom_domain::deliveries::recent(database, &actor, found.id, 10)
        .await
        .map_err(failure)?;
    let policy = nanobom_domain::licenses::policy(database, &actor, found.id)
        .await
        .map_err(failure)?;
    let rules = |action: nanobom_domain::licenses::Action| -> Vec<String> {
        policy
            .rules
            .iter()
            .filter(|rule| rule.action == action)
            .map(|rule| rule.license.clone())
            .collect()
    };
    let license_policy = LicensePolicy {
        unlisted: crate::server::license_action(policy.unlisted),
        unknown: crate::server::license_action(policy.unknown),
        allowed: rules(nanobom_domain::licenses::Action::Allow),
        warned: rules(nanobom_domain::licenses::Action::Warn),
        forbidden: rules(nanobom_domain::licenses::Action::Forbid),
    };
    let csaf_publisher = nanobom_domain::csaf_publisher::find(database, &actor, found.id)
        .await
        .map_err(failure)?;
    let publisher = |publisher: nanobom_domain::csaf::Publisher| CsafPublisher {
        name: publisher.name,
        namespace: publisher.namespace,
    };
    let session = crate::server::session().await?.session;
    let new_token: Option<String> = session.remove(NEW_TOKEN).await.ok().flatten();
    Ok(SettingsData {
        current_user_id: actor.user_id,
        organization: crate::server::organization(found),
        members: members
            .into_iter()
            .map(|member| Member {
                user_id: member.user_id,
                username: member.username,
                display_name: member.display_name,
                email: member.email,
                role: crate::server::role(member.role),
                manual_role: member.manual_role.map(crate::server::role),
                synchronized_role: member.synchronized_role.map(crate::server::role),
            })
            .collect(),
        tokens: tokens
            .into_iter()
            .map(|token| UploadToken {
                id: token.id,
                name: token.name,
                prefix: token.prefix,
                project_slug: token.project_slug,
                read_only: token.scope == tokens::Scope::Read,
                created_at: token.created_at,
                last_used_at: token.last_used_at,
                revoked: token.revoked_at.is_some(),
                project_token: token.project_token,
            })
            .collect(),
        projects: projects.into_iter().map(|project| project.slug).collect(),
        webhook: webhook.map(|webhook| Webhook {
            url: webhook.url,
            minimum_severity: crate::server::severity(webhook.minimum_severity),
            enabled: webhook.enabled,
            exploited_only: webhook.exploited_only,
            format: webhook.format.as_str().to_owned(),
        }),
        email: email.map(|email| EmailSettings {
            recipients: email.recipients,
            language: email.language.as_str().to_owned(),
            minimum_severity: crate::server::severity(email.minimum_severity),
            exploited_only: email.exploited_only,
        }),
        email_available: context()?.mailer.is_some(),
        csaf_publisher: csaf_publisher.map(publisher),
        instance_csaf_publisher: publisher(context()?.settings.csaf_publisher),
        deliveries: deliveries
            .into_iter()
            .map(|delivery| WebhookDelivery {
                id: delivery.id,
                recipient: delivery.recipient,
                event: delivery.event,
                state: crate::server::delivery_state(delivery.state),
                attempts: delivery.attempts,
                created_at: delivery.created_at,
                last_attempt_at: delivery.last_attempt_at,
                last_status: delivery.last_status,
                next_attempt_at: delivery.next_attempt_at,
            })
            .collect(),
        license_policy,
        new_token,
    })
}

#[server(endpoint = "about_page")]
pub async fn load_about() -> Result<AboutData, ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let osv_read_at = nanobom_domain::evaluation::last_success(database, &actor)
        .await
        .map_err(failure)?;
    let checked = nanobom_domain::exploitation::last_checked(database)
        .await
        .map_err(failure)?;
    Ok(AboutData {
        osv_read_at,
        kev_checked_at: checked.kev,
        euvd_checked_at: checked.euvd,
        epss_checked_at: checked.epss,
    })
}

#[server(endpoint = "administration_page")]
pub async fn load_administration() -> Result<AdministrationData, ServerFnError> {
    use nanobom_domain::{organizations, users};
    let actor = actor().await?;
    let context = context()?;
    let database = &context.database;
    let users = users::list(database, &actor).await.map_err(failure)?;
    let organizations = organizations::list(database, &actor)
        .await
        .map_err(failure)?;
    Ok(AdministrationData {
        current_user_id: actor.user_id,
        users: users
            .into_iter()
            .map(|user| UserRow {
                id: user.id,
                username: user.username,
                display_name: user.display_name,
                email: user.email,
                is_instance_administrator: user.is_instance_administrator,
                is_disabled: user.is_disabled,
                has_password: user.password_hash.is_some(),
                last_login_at: user.last_login_at,
            })
            .collect(),
        organizations: organizations
            .into_iter()
            .map(crate::server::organization)
            .collect(),
        local_accounts: context.settings.local_accounts,
        password_minimum_length: context.settings.password_minimum_length,
    })
}

// ----- Actions -----

/// Remembers the interface's language for a year, then returns to the page.
#[server(endpoint = "set_language")]
pub async fn set_language(locale: String) -> Result<(), ServerFnError> {
    use axum::http::{HeaderValue, header};
    if let Some(locale) = crate::i18n::find(&locale)
        && let Some(response) = use_context::<leptos_axum::ResponseOptions>()
    {
        let cookie = format!(
            "{}={}; Path=/; Max-Age=31536000; SameSite=Lax",
            crate::i18n::COOKIE,
            crate::i18n::tag(locale)
        );
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            response.append_header(header::SET_COOKIE, value);
        }
    }
    crate::server::back_quietly("/");
    Ok(())
}

#[server(endpoint = "create_organization")]
pub async fn create_organization(slug: String, name: String) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    match nanobom_domain::organizations::create(database, &actor, &slug, &name).await {
        Ok(organization) => redirect_with(
            &format!("/organizations/{}", organization.slug),
            Ok(crate::t!("notices.organization_created")),
        ),
        Err(error) => back(Err(crate::server::message(error)), "/organizations"),
    }
    Ok(())
}

/// Creates a project, then lands on its upload token, which is what CI needs next.
#[server(endpoint = "create_project")]
pub async fn create_project(
    organization: String,
    slug: String,
    name: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        nanobom_domain::projects::create(database, &actor, id, &slug, &name).await
    }
    .await;
    match result {
        Ok(project) => redirect_with(
            &format!(
                "/organizations/{organization}/projects/{}#upload-token",
                project.slug
            ),
            Ok(crate::t!("notices.project_created")),
        ),
        Err(error) => back(
            Err(crate::server::message(error)),
            &format!("/organizations/{organization}"),
        ),
    }
    Ok(())
}

#[server(endpoint = "trigger_run")]
pub async fn trigger_run(
    organization: String,
    project: Option<String>,
) -> Result<(), ServerFnError> {
    use nanobom_domain::{
        evaluation::{self, Scope, Trigger},
        organizations, projects,
    };
    let actor = actor().await?;
    let context = context()?;
    let database = &context.database;
    let result = async {
        let found = organizations::find(database, &actor, &organization).await?;
        let scope = match project.as_deref().filter(|project| !project.is_empty()) {
            Some(project) => Scope::Project(
                projects::find(database, &actor, found.id, project)
                    .await?
                    .id,
            ),
            None => Scope::Organization(found.id),
        };
        evaluation::authorize(database, &actor, scope).await?;
        (context.request_run)(Trigger::Manual, scope, Some(actor.user_id));
        Ok(crate::t!("notices.run_started").to_owned())
    }
    .await;
    finish(result, &format!("/organizations/{organization}"));
    Ok(())
}

#[server(endpoint = "ignore_finding")]
pub async fn ignore_finding(
    finding: i64,
    reason: String,
    justification: Option<String>,
    expires_on: Option<String>,
) -> Result<(), ServerFnError> {
    use chrono::{NaiveDate, NaiveTime};
    let actor = actor().await?;
    let database = &context()?.database;
    let expires_at = match expires_on
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => match NaiveDate::parse_from_str(value, "%Y-%m-%d") {
            Ok(date) => Some(date.and_time(NaiveTime::MIN).and_utc().fixed_offset()),
            Err(_) => {
                back(Err(crate::t!("notices.invalid_expiry").to_owned()), "/");
                return Ok(());
            }
        },
        None => None,
    };
    let justification = match justification
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(nanobom_domain::findings::Justification::parse)
        .transpose()
    {
        Ok(justification) => justification,
        Err(error) => {
            finish(Err(error), &format!("/findings/{finding}"));
            return Ok(());
        }
    };
    let result = nanobom_domain::findings::ignore(
        database,
        &actor,
        finding,
        &reason,
        justification,
        expires_at,
    )
    .await
    .map(|()| crate::t!("notices.finding_ignored").to_owned());
    finish(result, &format!("/findings/{finding}"));
    Ok(())
}

#[server(endpoint = "restore_finding")]
pub async fn restore_finding(finding: i64) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = nanobom_domain::findings::restore(database, &actor, finding)
        .await
        .map(|()| crate::t!("notices.finding_restored").to_owned());
    finish(result, &format!("/findings/{finding}"));
    Ok(())
}

#[cfg(feature = "ssr")]
async fn organization_id(
    database: &sea_orm::DatabaseConnection,
    actor: &nanobom_domain::access::Actor,
    slug: &str,
) -> Result<i64, nanobom_domain::Error> {
    Ok(nanobom_domain::organizations::find(database, actor, slug)
        .await?
        .id)
}

#[cfg(feature = "ssr")]
fn parse_role(value: &str) -> Result<nanobom_domain::access::Role, nanobom_domain::Error> {
    nanobom_domain::access::Role::parse(value)
}

#[server(endpoint = "add_member")]
pub async fn add_member(
    organization: String,
    login: String,
    role: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        let member =
            nanobom_domain::memberships::add(database, &actor, id, &login, parse_role(&role)?)
                .await?;
        Ok(crate::tf!(
            "notices.member_added",
            username = member.username
        ))
    }
    .await;
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

#[server(endpoint = "set_member_role")]
pub async fn set_member_role(
    organization: String,
    user: i64,
    role: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        let member =
            nanobom_domain::memberships::set_role(database, &actor, id, user, parse_role(&role)?)
                .await?;
        Ok(crate::tf!(
            "notices.member_role",
            username = member.username,
            role = crate::server::role(member.role).label().to_lowercase()
        ))
    }
    .await;
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

#[server(endpoint = "remove_member")]
pub async fn remove_member(organization: String, user: i64) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        nanobom_domain::memberships::remove(database, &actor, id, user).await?;
        Ok(crate::t!("notices.member_removed").to_owned())
    }
    .await;
    if result.is_ok() && user == actor.user_id {
        redirect_with("/organizations", Ok(crate::t!("notices.left_organization")));
        return Ok(());
    }
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

#[server(endpoint = "create_token")]
pub async fn create_token(
    organization: String,
    name: String,
    project: Option<String>,
    scope: Option<String>,
) -> Result<(), ServerFnError> {
    use nanobom_domain::tokens::{self, Scope};
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        let project = project.as_deref().filter(|project| !project.is_empty());
        let scope = match scope.as_deref() {
            None | Some("") => Scope::Upload,
            Some(scope) => Scope::parse(scope)?,
        };
        tokens::create_with_scope(database, &actor, id, project, &name, scope).await
    }
    .await;
    match result {
        Ok(created) => {
            let session = crate::server::session().await?.session;
            session
                .insert(NEW_TOKEN, created.secret)
                .await
                .map_err(|error| ServerFnError::new(error.to_string()))?;
            back(
                Ok(crate::t!("notices.token_created")),
                &format!("/organizations/{organization}/settings"),
            );
        }
        Err(error) => back(
            Err(crate::server::message(error)),
            &format!("/organizations/{organization}/settings"),
        ),
    }
    Ok(())
}

#[server(endpoint = "revoke_token")]
pub async fn revoke_token(organization: String, token: i64) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = nanobom_domain::tokens::revoke(database, &actor, token)
        .await
        .map(|()| crate::t!("notices.token_revoked").to_owned());
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

#[server(endpoint = "save_webhook")]
pub async fn save_webhook(
    organization: String,
    url: String,
    minimum_severity: String,
    enabled: Option<String>,
    exploited_only: Option<String>,
    format: Option<String>,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        let severity = Severity::parse(&minimum_severity).ok_or(nanobom_domain::Error::invalid(
            nanobom_domain::Problem::UnknownSeverity,
        ))?;
        // A form that predates the setting does not send it: JSON, as before.
        let format = match format.as_deref() {
            None | Some("") => nanobom_domain::notifications::Format::Json,
            Some(name) => nanobom_domain::notifications::Format::parse(name).ok_or(
                nanobom_domain::Error::invalid(nanobom_domain::Problem::UnknownWebhookFormat),
            )?,
        };
        nanobom_domain::notifications::set(
            database,
            &actor,
            id,
            &nanobom_domain::notifications::Webhook {
                url,
                minimum_severity: crate::server::domain_severity(severity),
                enabled: enabled.is_some(),
                exploited_only: exploited_only.is_some(),
                format,
            },
        )
        .await?;
        Ok(crate::t!("notices.webhook_saved").to_owned())
    }
    .await;
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

#[server(endpoint = "delete_webhook")]
pub async fn delete_webhook(organization: String) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        nanobom_domain::notifications::delete(database, &actor, id).await?;
        Ok(crate::t!("notices.webhook_removed").to_owned())
    }
    .await;
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

/// Saves where the organization's notifications are emailed. Recipients are typed in one
/// field, separated by line breaks, commas or semicolons.
#[server(endpoint = "save_email")]
pub async fn save_email(
    organization: String,
    recipients: String,
    language: String,
    minimum_severity: String,
    exploited_only: Option<String>,
) -> Result<(), ServerFnError> {
    use nanobom_domain::email::{self, Language};
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        let severity = Severity::parse(&minimum_severity).ok_or(nanobom_domain::Error::invalid(
            nanobom_domain::Problem::UnknownSeverity,
        ))?;
        let language = Language::parse(&language).ok_or(nanobom_domain::Error::invalid(
            nanobom_domain::Problem::UnknownEmailLanguage,
        ))?;
        email::set(
            database,
            &actor,
            id,
            &email::EmailSettings {
                recipients: email::split_recipients(&recipients)
                    .map(str::to_owned)
                    .collect(),
                language,
                minimum_severity: crate::server::domain_severity(severity),
                exploited_only: exploited_only.is_some(),
            },
        )
        .await?;
        Ok(crate::t!("notices.email_saved").to_owned())
    }
    .await;
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

#[server(endpoint = "delete_email")]
pub async fn delete_email(organization: String) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        nanobom_domain::email::delete(database, &actor, id).await?;
        Ok(crate::t!("notices.email_removed").to_owned())
    }
    .await;
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

/// Sends a test email to the saved recipients at once; the page shows the SMTP server's reply
/// when it refuses.
#[server(endpoint = "send_test_email")]
pub async fn send_test_email(organization: String) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let context = context()?;
    let database = &context.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        nanobom_domain::email::send_test(
            database,
            &actor,
            id,
            context.mailer.as_ref(),
            &context.settings.public_url,
        )
        .await?;
        Ok(crate::t!("notices.test_email_sent").to_owned())
    }
    .await;
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

/// Replaces the license policy: the two defaults, and the rules typed in three lists (allowed,
/// warned, forbidden identifiers, separated by whitespace or commas).
#[server(endpoint = "save_license_policy")]
pub async fn save_license_policy(
    organization: String,
    unlisted: String,
    unknown: String,
    allowed: String,
    warned: String,
    forbidden: String,
) -> Result<(), ServerFnError> {
    use nanobom_domain::licenses::{self, Action, Policy, Rule};
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        let mut rules = Vec::new();
        for (list, action) in [
            (&allowed, Action::Allow),
            (&warned, Action::Warn),
            (&forbidden, Action::Forbid),
        ] {
            rules.extend(licenses::split_identifiers(list).map(|license| Rule {
                license: license.to_owned(),
                action,
            }));
        }
        licenses::set_policy(
            database,
            &actor,
            id,
            &Policy {
                unlisted: Action::parse(&unlisted)?,
                unknown: Action::parse(&unknown)?,
                rules,
            },
        )
        .await?;
        Ok(crate::t!("notices.license_policy_saved").to_owned())
    }
    .await;
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

/// Sets the publisher of the organization's CSAF documents; both fields empty return to the
/// publisher of the instance.
#[server(endpoint = "save_csaf_publisher")]
pub async fn save_csaf_publisher(
    organization: String,
    name: String,
    namespace: String,
) -> Result<(), ServerFnError> {
    use nanobom_domain::{csaf::Publisher, csaf_publisher};
    let actor = actor().await?;
    let context = context()?;
    let database = &context.database;
    let instance = &context.settings.csaf_publisher;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        let publisher = (!name.trim().is_empty() || !namespace.trim().is_empty())
            .then_some(Publisher { name, namespace });
        let removed =
            csaf_publisher::set(database, &actor, id, publisher.as_ref(), instance).await?;
        Ok(match (publisher, removed) {
            (None, _) => crate::t!("notices.csaf_publisher_removed").to_owned(),
            (Some(_), 0) => crate::t!("notices.csaf_publisher_saved").to_owned(),
            (Some(_), removed) => crate::tp!("notices.csaf_publisher_unlisted", removed),
        })
    }
    .await;
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

#[server(endpoint = "rename_organization")]
pub async fn rename_organization(organization: String, name: String) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        nanobom_domain::organizations::rename(database, &actor, id, &name).await?;
        Ok(crate::t!("notices.organization_renamed").to_owned())
    }
    .await;
    finish(result, &format!("/organizations/{organization}/settings"));
    Ok(())
}

#[server(endpoint = "delete_organization")]
pub async fn delete_organization(
    organization: String,
    confirmation: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    if confirmation.trim() != organization {
        back(
            Err(crate::t!("notices.confirm_organization").to_owned()),
            "/organizations",
        );
        return Ok(());
    }
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        nanobom_domain::organizations::delete(database, &actor, id).await
    }
    .await;
    match result {
        Ok(()) => redirect_with(
            "/organizations",
            Ok(crate::t!("notices.organization_deleted")),
        ),
        Err(error) => back(Err(crate::server::message(error)), "/organizations"),
    }
    Ok(())
}

#[server(endpoint = "delete_project")]
pub async fn delete_project(
    organization: String,
    project: String,
    confirmation: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    if confirmation.trim() != project {
        back(
            Err(crate::t!("notices.confirm_project").to_owned()),
            "/organizations",
        );
        return Ok(());
    }
    let result = async {
        let id = organization_id(database, &actor, &organization).await?;
        let found = nanobom_domain::projects::find(database, &actor, id, &project).await?;
        nanobom_domain::projects::delete(database, &actor, found.id).await
    }
    .await;
    match result {
        Ok(()) => redirect_with(
            &format!("/organizations/{organization}"),
            Ok(crate::t!("notices.project_deleted")),
        ),
        Err(error) => back(Err(crate::server::message(error)), "/organizations"),
    }
    Ok(())
}

/// Turns a project's badge on, or gives it a new address when `replace` is set; the old
/// address stops working.
#[server(endpoint = "enable_badge")]
pub async fn enable_badge(
    organization: String,
    project: String,
    replace: Option<String>,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = project_id(database, &actor, &organization, &project).await?;
        Ok(if replace.is_some() {
            nanobom_domain::badges::regenerate(database, &actor, id).await?;
            crate::t!("notices.badge_replaced")
        } else {
            nanobom_domain::badges::enable(database, &actor, id).await?;
            crate::t!("notices.badge_enabled")
        }
        .to_owned())
    }
    .await;
    finish(result, &version_page(&organization, &project));
    Ok(())
}

/// Turns a project's badge off: its address stops working.
#[server(endpoint = "disable_badge")]
pub async fn disable_badge(organization: String, project: String) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = project_id(database, &actor, &organization, &project).await?;
        nanobom_domain::badges::disable(database, &actor, id).await?;
        Ok(crate::t!("notices.badge_disabled").to_owned())
    }
    .await;
    finish(result, &version_page(&organization, &project));
    Ok(())
}

/// Turns a project's public page on, or gives it a new address when `replace` is set; the old
/// address stops working.
#[server(endpoint = "enable_public_page")]
pub async fn enable_public_page(
    organization: String,
    project: String,
    replace: Option<String>,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = project_id(database, &actor, &organization, &project).await?;
        Ok(if replace.is_some() {
            nanobom_domain::public_pages::regenerate(database, &actor, id).await?;
            crate::t!("notices.public_page_replaced")
        } else {
            nanobom_domain::public_pages::enable(database, &actor, id).await?;
            crate::t!("notices.public_page_enabled")
        }
        .to_owned())
    }
    .await;
    finish(result, &version_page(&organization, &project));
    Ok(())
}

/// Turns a project's public page off: its address stops working.
#[server(endpoint = "disable_public_page")]
pub async fn disable_public_page(
    organization: String,
    project: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = project_id(database, &actor, &organization, &project).await?;
        nanobom_domain::public_pages::disable(database, &actor, id).await?;
        Ok(crate::t!("notices.public_page_disabled").to_owned())
    }
    .await;
    finish(result, &version_page(&organization, &project));
    Ok(())
}

/// Lists a project in the CSAF provider of the instance, or removes it when `remove` is set.
#[server(endpoint = "list_in_csaf_provider")]
pub async fn list_in_csaf_provider(
    organization: String,
    project: String,
    remove: Option<String>,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let context = context()?;
    let database = &context.database;
    let instance = &context.settings.csaf_publisher;
    let result = async {
        let id = project_id(database, &actor, &organization, &project).await?;
        let listed = remove.is_none();
        nanobom_domain::public_pages::set_csaf_listed(database, &actor, id, listed, instance)
            .await?;
        Ok(if listed {
            crate::t!("notices.csaf_listed")
        } else {
            crate::t!("notices.csaf_unlisted")
        }
        .to_owned())
    }
    .await;
    finish(result, &version_page(&organization, &project));
    Ok(())
}

/// Replaces a project's upload token; the old value stops working at once.
#[server(endpoint = "renew_project_token")]
pub async fn renew_project_token(
    organization: String,
    project: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = project_id(database, &actor, &organization, &project).await?;
        nanobom_domain::tokens::renew_project_token(database, &actor, id).await?;
        Ok(crate::t!("notices.project_token_renewed").to_owned())
    }
    .await;
    finish(result, &version_page(&organization, &project));
    Ok(())
}

/// The project page of a version, where version actions return.
#[cfg(feature = "ssr")]
fn version_page(organization: &str, project: &str) -> String {
    format!("/organizations/{organization}/projects/{project}")
}

#[cfg(feature = "ssr")]
async fn project_id(
    database: &sea_orm::DatabaseConnection,
    actor: &nanobom_domain::access::Actor,
    organization: &str,
    project: &str,
) -> Result<i64, nanobom_domain::Error> {
    let id = organization_id(database, actor, organization).await?;
    Ok(nanobom_domain::projects::find(database, actor, id, project)
        .await?
        .id)
}

#[server(endpoint = "set_latest_version")]
pub async fn set_latest_version(
    organization: String,
    project: String,
    version: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = async {
        let id = project_id(database, &actor, &organization, &project).await?;
        nanobom_domain::versions::set_latest(database, &actor, id, &version).await?;
        Ok(crate::t!("notices.version_latest").to_owned())
    }
    .await;
    finish(result, &version_page(&organization, &project));
    Ok(())
}

/// Makes a version inactive or active again; a version made active is checked at once, as
/// runs skipped it while it was inactive.
#[server(endpoint = "set_version_active")]
pub async fn set_version_active(
    organization: String,
    project: String,
    version: String,
    active: bool,
) -> Result<(), ServerFnError> {
    use nanobom_domain::evaluation::{self, Scope, Trigger};
    let actor = actor().await?;
    let context = context()?;
    let database = &context.database;
    let result = async {
        let id = project_id(database, &actor, &organization, &project).await?;
        nanobom_domain::versions::set_active(database, &actor, id, &version, active).await?;
        if !active {
            return Ok(crate::t!("notices.version_inactive").to_owned());
        }
        let scope = Scope::Project(id);
        if evaluation::authorize(database, &actor, scope).await.is_ok() {
            (context.request_run)(Trigger::Manual, scope, Some(actor.user_id));
        }
        Ok(crate::t!("notices.version_active").to_owned())
    }
    .await;
    finish(result, &version_page(&organization, &project));
    Ok(())
}

/// Sets the last supported day of a version, or clears it when the field is empty. Returns to
/// the page of that version.
#[server(endpoint = "set_support_end")]
pub async fn set_support_end(
    organization: String,
    project: String,
    version: String,
    support_ends_on: Option<String>,
) -> Result<(), ServerFnError> {
    use chrono::NaiveDate;
    let actor = actor().await?;
    let database = &context()?.database;
    let page = format!(
        "{}?{}",
        version_page(&organization, &project),
        crate::pages::findings::version_query(&version)
    );
    let date = match support_ends_on
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => match NaiveDate::parse_from_str(value, "%Y-%m-%d") {
            Ok(date) => Some(date),
            Err(_) => {
                back(
                    Err(crate::t!("notices.invalid_support_end").to_owned()),
                    &page,
                );
                return Ok(());
            }
        },
        None => None,
    };
    let result = async {
        let id = project_id(database, &actor, &organization, &project).await?;
        nanobom_domain::versions::set_support_end(database, &actor, id, &version, date).await?;
        Ok(if date.is_some() {
            crate::t!("notices.support_end_saved")
        } else {
            crate::t!("notices.support_end_cleared")
        }
        .to_owned())
    }
    .await;
    finish(result, &page);
    Ok(())
}

/// Deletes a version once the form's confirmation box is ticked. Returns to the project's
/// latest version, as the page the form came from shows the deleted one.
#[server(endpoint = "delete_version")]
pub async fn delete_version(
    organization: String,
    project: String,
    version: String,
    confirm: Option<String>,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let page = version_page(&organization, &project);
    if confirm.is_none() {
        redirect_with(&page, Err(crate::t!("notices.confirm_version").to_owned()));
        return Ok(());
    }
    let result = async {
        let id = project_id(database, &actor, &organization, &project).await?;
        nanobom_domain::versions::delete(database, &actor, id, &version).await
    }
    .await;
    match result {
        Ok(()) => redirect_with(&page, Ok(crate::t!("notices.version_deleted"))),
        Err(error) => redirect_with(&page, Err(crate::server::message(error))),
    }
    Ok(())
}

#[server(endpoint = "create_user")]
pub async fn create_user(
    username: String,
    email: Option<String>,
    password: String,
    administrator: Option<String>,
) -> Result<(), ServerFnError> {
    use nanobom_domain::{
        passwords::{self, PasswordPolicy},
        users::{self, NewUser},
    };
    let actor = actor().await?;
    let context = context()?;
    let result = async {
        PasswordPolicy {
            minimum_length: context.settings.password_minimum_length,
        }
        .validate(&password)?;
        let user = users::create_as(
            &context.database,
            &actor,
            NewUser {
                username,
                email: email.filter(|email| !email.trim().is_empty()),
                display_name: None,
                password_hash: Some(passwords::hash(password).await),
                is_instance_administrator: administrator.is_some(),
            },
            context.settings.personal_organizations,
        )
        .await?;
        Ok(crate::tf!("notices.user_created", username = user.username))
    }
    .await;
    finish(result, "/administration");
    Ok(())
}

#[server(endpoint = "set_user_disabled")]
pub async fn set_user_disabled(user: i64, disabled: bool) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = nanobom_domain::users::set_disabled(database, &actor, user, disabled)
        .await
        .map(|()| {
            if disabled {
                crate::t!("notices.user_disabled").to_owned()
            } else {
                crate::t!("notices.user_enabled").to_owned()
            }
        });
    finish(result, "/administration");
    Ok(())
}

#[server(endpoint = "set_user_administrator")]
pub async fn set_user_administrator(user: i64, administrator: bool) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result =
        nanobom_domain::users::set_instance_administrator(database, &actor, user, administrator)
            .await
            .map(|()| crate::t!("notices.administrator_updated").to_owned());
    finish(result, "/administration");
    Ok(())
}

#[server(endpoint = "reset_password")]
pub async fn reset_password(user: i64, password: String) -> Result<(), ServerFnError> {
    use nanobom_domain::passwords::{self, PasswordPolicy};
    let actor = actor().await?;
    let context = context()?;
    let result = async {
        PasswordPolicy {
            minimum_length: context.settings.password_minimum_length,
        }
        .validate(&password)?;
        nanobom_domain::users::set_password_hash(
            &context.database,
            &actor,
            user,
            passwords::hash(password).await,
        )
        .await?;
        Ok(crate::t!("notices.password_changed").to_owned())
    }
    .await;
    finish(result, "/administration");
    Ok(())
}

// ----- Reporting under the Cyber Resilience Act -----

#[server(endpoint = "reporting")]
pub async fn load_reporting(organization: String) -> Result<ReportingData, ServerFnError> {
    use nanobom_domain::{access::Permission, organizations, reporting};
    let actor = actor().await?;
    let database = &context()?.database;
    let organization = organizations::find(database, &actor, &organization)
        .await
        .map_err(failure)?;
    let enabled = reporting::is_enabled(database, &actor, organization.id)
        .await
        .map_err(failure)?;
    let candidates = reporting::list(database, &actor, organization.id)
        .await
        .map_err(failure)?;
    Ok(ReportingData {
        can_configure: organization.role.allows(Permission::ManageOrganization),
        organization_slug: organization.slug,
        organization_name: organization.name,
        enabled,
        candidates: candidates
            .into_iter()
            .map(crate::server::reporting_candidate)
            .collect(),
    })
}

#[server(endpoint = "reporting_candidate")]
pub async fn load_reporting_candidate(
    candidate: i64,
) -> Result<ReportingCandidateData, ServerFnError> {
    use nanobom_domain::{email::Language, reporting};
    let actor = actor().await?;
    let database = &context()?.database;
    let detail = reporting::detail(database, &actor, candidate)
        .await
        .map_err(failure)?;
    let language = if crate::i18n::tag(crate::i18n::locale()) == "fr" {
        Language::French
    } else {
        Language::English
    };
    let to_complete = reporting::to_complete(language);
    let drafts = reporting::drafts(&detail, language)
        .into_iter()
        .map(|draft| ReportingDraft {
            step: draft.step.as_str().to_owned(),
            text: draft.text(to_complete),
            missing: draft
                .fields
                .iter()
                .filter(|field| field.value.is_none())
                .count(),
        })
        .collect();
    Ok(ReportingCandidateData {
        candidate: crate::server::reporting_candidate(detail.candidate),
        organization_slug: detail.organization_slug,
        summary: detail.summary,
        evidence: detail
            .evidence
            .into_iter()
            .map(|evidence| ReportingEvidence {
                source: evidence.source.as_str().to_owned(),
                identifier: evidence.identifier,
                since: evidence.since,
                ransomware: evidence.ransomware,
            })
            .collect(),
        findings: detail
            .findings
            .into_iter()
            .map(|finding| ReportingFinding {
                finding_id: finding.finding_id,
                version: finding.version,
                purl: finding.purl,
                vulnerability_id: finding.vulnerability_id,
                status: crate::server::status(finding.status),
            })
            .collect(),
        events: detail
            .events
            .into_iter()
            .map(|event| ReportingEvent {
                created_at: event.created_at,
                kind: event.kind.as_str().to_owned(),
                step: event.step.map(|step| step.as_str().to_owned()),
                occurred_at: event.occurred_at,
                actor: event.actor,
                reason: event.reason,
            })
            .collect(),
        can_manage: detail.can_manage,
        drafts,
        now: chrono::Utc::now().fixed_offset(),
    })
}

#[server(endpoint = "set_reporting")]
pub async fn set_reporting(organization: String, enabled: String) -> Result<(), ServerFnError> {
    use nanobom_domain::{organizations, reporting};
    let actor = actor().await?;
    let database = &context()?.database;
    let fallback = format!("/organizations/{organization}/reporting");
    // Only the two values of the switch: a missing or damaged field changes nothing.
    let enabled = match enabled.as_str() {
        "true" => true,
        "false" => false,
        _ => {
            back(
                Err(crate::t!("notices.invalid_switch").to_owned()),
                &fallback,
            );
            return Ok(());
        }
    };
    let result = match organizations::find(database, &actor, &organization).await {
        Ok(organization) => reporting::set_enabled(database, &actor, organization.id, enabled)
            .await
            .map(|created| {
                if enabled {
                    crate::tp!("notices.reporting_enabled", created.len())
                } else {
                    crate::t!("notices.reporting_disabled").to_owned()
                }
            }),
        Err(error) => Err(error),
    };
    finish(result, &fallback);
    Ok(())
}

/// Reads a time entered in a `datetime-local` field, in UTC. `Ok(None)` when blank.
#[cfg(feature = "ssr")]
fn utc_time(value: Option<&str>) -> Result<Option<chrono::DateTime<chrono::FixedOffset>>, String> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    ["%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S"]
        .iter()
        .find_map(|format| chrono::NaiveDateTime::parse_from_str(value, format).ok())
        .map(|time| Some(time.and_utc().fixed_offset()))
        .ok_or_else(|| crate::t!("notices.invalid_time").to_owned())
}

/// Reads a mandatory time, or sends the browser back with an error.
#[cfg(feature = "ssr")]
fn required_time(value: &str, fallback: &str) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    match utc_time(Some(value)) {
        Ok(Some(time)) => Some(time),
        Ok(None) => {
            back(Err(crate::t!("notices.invalid_time").to_owned()), fallback);
            None
        }
        Err(error) => {
            back(Err(error), fallback);
            None
        }
    }
}

/// The page of a reporting candidate, where its forms return when the browser does not send the
/// page they were on. The list of organizations when the actor cannot read the candidate.
#[cfg(feature = "ssr")]
async fn candidate_page(
    database: &sea_orm::DatabaseConnection,
    actor: &nanobom_domain::access::Actor,
    candidate: i64,
) -> String {
    match nanobom_domain::reporting::detail(database, actor, candidate).await {
        Ok(detail) => format!(
            "/organizations/{}/reporting/{candidate}",
            detail.organization_slug
        ),
        Err(_) => "/organizations".to_owned(),
    }
}

#[server(endpoint = "confirm_reporting_candidate")]
pub async fn confirm_reporting_candidate(
    candidate: i64,
    aware_at: Option<String>,
    reason: Option<String>,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let fallback = &candidate_page(database, &actor, candidate).await;
    let aware_at = match utc_time(aware_at.as_deref()) {
        Ok(aware_at) => aware_at,
        Err(error) => {
            back(Err(error), fallback);
            return Ok(());
        }
    };
    let confirmed = nanobom_domain::reporting::confirm(
        database,
        &actor,
        candidate,
        aware_at,
        reason.as_deref(),
    )
    .await;
    // The notice gives the time the deadlines count from, which may be the detection time or a
    // time recorded before.
    let result = match confirmed {
        Ok(()) => nanobom_domain::reporting::detail(database, &actor, candidate)
            .await
            .map(|detail| {
                let time = detail.candidate.aware_at.map(format_time);
                crate::tf!(
                    "notices.reporting_confirmed",
                    time = time.unwrap_or_default()
                )
            }),
        Err(error) => Err(error),
    };
    finish(result, fallback);
    Ok(())
}

#[server(endpoint = "dismiss_reporting_candidate")]
pub async fn dismiss_reporting_candidate(
    candidate: i64,
    reason: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = nanobom_domain::reporting::dismiss(database, &actor, candidate, &reason)
        .await
        .map(|()| crate::t!("notices.reporting_dismissed").to_owned());
    finish(result, &candidate_page(database, &actor, candidate).await);
    Ok(())
}

#[server(endpoint = "reopen_reporting_candidate")]
pub async fn reopen_reporting_candidate(
    candidate: i64,
    reason: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let result = nanobom_domain::reporting::reopen(database, &actor, candidate, &reason)
        .await
        .map(|()| crate::t!("notices.reporting_reopened").to_owned());
    finish(result, &candidate_page(database, &actor, candidate).await);
    Ok(())
}

#[server(endpoint = "change_reporting_awareness")]
pub async fn change_reporting_awareness(
    candidate: i64,
    aware_at: String,
    reason: String,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let fallback = &candidate_page(database, &actor, candidate).await;
    let Some(aware_at) = required_time(&aware_at, fallback) else {
        return Ok(());
    };
    let result =
        nanobom_domain::reporting::change_awareness(database, &actor, candidate, aware_at, &reason)
            .await
            .map(|()| {
                let time = format_time(aware_at);
                crate::tf!("notices.reporting_awareness_changed", time = time)
            });
    finish(result, fallback);
    Ok(())
}

#[server(endpoint = "record_reporting_measure")]
pub async fn record_reporting_measure(
    candidate: i64,
    available_at: String,
    note: Option<String>,
) -> Result<(), ServerFnError> {
    let actor = actor().await?;
    let database = &context()?.database;
    let fallback = &candidate_page(database, &actor, candidate).await;
    let Some(available_at) = required_time(&available_at, fallback) else {
        return Ok(());
    };
    let result = nanobom_domain::reporting::record_measure(
        database,
        &actor,
        candidate,
        available_at,
        note.as_deref(),
    )
    .await
    .map(|()| {
        let due = available_at + nanobom_domain::reporting::FINAL_REPORT_DELAY;
        crate::tf!(
            "notices.reporting_measure_recorded",
            time = format_time(available_at),
            due = format_time(due)
        )
    });
    finish(result, fallback);
    Ok(())
}

#[server(endpoint = "record_reporting_report")]
pub async fn record_reporting_report(
    candidate: i64,
    step: String,
    sent_at: String,
    note: Option<String>,
) -> Result<(), ServerFnError> {
    use nanobom_domain::reporting::{self, Step};
    let actor = actor().await?;
    let database = &context()?.database;
    let fallback = &candidate_page(database, &actor, candidate).await;
    let Some(step) = Step::parse(&step) else {
        back(Err(crate::t!("notices.invalid_step").to_owned()), fallback);
        return Ok(());
    };
    let Some(sent_at) = required_time(&sent_at, fallback) else {
        return Ok(());
    };
    let result =
        reporting::record_report(database, &actor, candidate, step, sent_at, note.as_deref())
            .await
            .map(|()| {
                crate::tf!(
                    "notices.reporting_report_recorded",
                    time = format_time(sent_at)
                )
            });
    finish(result, fallback);
    Ok(())
}
