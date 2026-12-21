//! A project's findings, a finding's details and the component search.

use std::collections::{HashMap, HashSet};

use leptos::prelude::*;
use leptos_router::hooks::{use_params_map, use_query_map};

use crate::{
    components::{
        Empty, Heading, Loaded, Page, PageTitle, SeverityBadge, StatusBadge, action, format_date,
        format_time, ui::*,
    },
    functions::{
        DeleteProject, DeleteVersion, DisableBadge, DisablePublicPage, EnableBadge,
        EnablePublicPage, IgnoreFinding, ListInCsafProvider, RenewProjectToken, RestoreFinding,
        SetLatestVersion, SetSupportEnd, SetVersionActive, TriggerRun, load_finding, load_project,
        search_components,
    },
    model::{
        ComponentMatch, DependencyComponent, DependencyPaths, FindingData, FindingFilter,
        FindingRow, LicenseAction, LicenseViolations, ProjectBadge, ProjectData, ProjectPublicPage,
        ProjectUploadToken, Severity, Status, UploadEntry, VersionFinding, VersionOption,
    },
    pages::{
        components::{ProjectView, project_views},
        organizations::severity_cells,
    },
    t, tf, tp,
};

/// A fraction (0 to 1) as a whole percentage, in the request's language.
pub(crate) fn percent(fraction: f64) -> String {
    #[allow(clippy::cast_possible_truncation)]
    let value = (fraction * 100.0).round() as i64;
    tf!("finding.percent", value = value)
}

/// The direct dependencies that lead to a finding's component, for the project's table, by
/// name. A name appears once; its versions are added only when several versions of it lead to
/// the component, to tell them apart.
pub(crate) fn introduced_via_labels(via: &[DependencyComponent]) -> Vec<String> {
    let mut versions_of: HashMap<&str, HashSet<Option<&str>>> = HashMap::new();
    for component in via {
        versions_of
            .entry(component.name.as_str())
            .or_default()
            .insert(component.version.as_deref());
    }
    let mut labels: Vec<String> = Vec::new();
    for component in via {
        let label = match &component.version {
            Some(version) if versions_of[component.name.as_str()].len() > 1 => {
                format!("{} {version}", component.name)
            }
            _ => component.name.clone(),
        };
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels
}

/// The direct dependencies that lead to a finding's component, for the project's table: the
/// first two, then how many more; all of them in the tooltip.
fn introduced_via(finding: &FindingRow) -> impl IntoView + use<> {
    let via = &finding.introduced_via;
    if via.len() == 1 && via[0].purl == finding.purl {
        return view! { <span class="text-muted-foreground">{t!("project.direct")}</span> }
            .into_any();
    }
    let labels = introduced_via_labels(via);
    let mut shown = labels
        .iter()
        .take(2)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if labels.len() > 2 {
        shown = format!(
            "{shown} {}",
            tf!("project.via_more", count = labels.len() - 2)
        );
    }
    let title = (!labels.is_empty()).then(|| tf!("project.via_title", names = labels.join(", ")));
    view! { <span title=title>{shown}</span> }.into_any()
}

/// Whether the findings table shows its "Introduced via" column: only when a row says which
/// direct dependencies lead to its component, so a project without a dependency graph keeps the
/// room for the vulnerability.
fn shows_via(findings: &[FindingRow]) -> bool {
    findings
        .iter()
        .any(|finding| !finding.introduced_via.is_empty())
}

/// A component's name as its namespace and the rest, which starts with the separator:
/// `org.apache.logging.log4j` and `/log4j-core`. A narrow cell cuts the namespace first, the
/// part that tells the least.
pub(crate) fn split_namespace(name: &str) -> (&str, &str) {
    match name.rfind('/') {
        Some(separator) => name.split_at(separator),
        None => ("", name),
    }
}

/// A component as one line of text, for the tooltip of its cell: the cell cuts what does not
/// fit.
fn component_title(name: &str, version: Option<&str>, ecosystem: &str) -> String {
    match version {
        Some(version) => format!("{name} {version} · {ecosystem}"),
        None => format!("{name} · {ecosystem}"),
    }
}

/// The tag of a known exploited finding. The row shows the short names of the sources that list
/// it (`KEV`, `EUVD`); the full text, with CISA's due date when there is one, is what assistive
/// technology reads and what the tooltip says.
fn known_exploited_tag(finding: &FindingRow) -> Option<impl IntoView + use<>> {
    finding.exploitation.known_exploited.then(|| {
        let exploitation = &finding.exploitation;
        let by = tf!(
            "project.known_exploited_by",
            sources = exploitation.source_names()
        );
        let text = match exploitation.kev_due_date {
            Some(date) => format!(
                "{by} · {}",
                tf!("project.known_exploited_due", date = date.to_string()),
            ),
            None => by,
        };
        let tag = exploitation.source_tag();
        view! {
            <Badge variant=BadgeVariant::Destructive title=text.clone()>
                <span class="sr-only">{text.clone()}</span>
                <span aria-hidden="true">{tag}</span>
            </Badge>
        }
    })
}

/// The rows of the findings table, one line each. The table has a fixed layout (see
/// [`ProjectPage`]), so a cell never grows with its text: long names are cut with an ellipsis
/// and keep their full text in a tooltip.
fn finding_rows(findings: Vec<FindingRow>, shows_via: bool) -> impl IntoView {
    findings
        .into_iter()
        .map(|finding| {
            let href = format!("/findings/{}", finding.id);
            let exploited = known_exploited_tag(&finding);
            let epss = finding
                .exploitation
                .epss_percentile
                .map(percent)
                .unwrap_or_default();
            let via = shows_via.then(|| {
                view! { <td class=format!("{TABLE_CELL} truncate")>{introduced_via(&finding)}</td> }
            });
            // Only a finding that is not open says its status, at the end of its vulnerability
            // cell: the default filter lists open findings, and the word on every row, or a
            // column that is empty on most, would hide the rows that differ.
            let open = finding.status == Status::Open;
            let status = (!open).then(|| view! { <StatusBadge status=finding.status /> });
            let vulnerability = if open {
                "grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-2"
            } else {
                "grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-2"
            };
            let (namespace, name) = split_namespace(&finding.component_name);
            let namespace = (!namespace.is_empty()).then(|| {
                view! { <span class="min-w-0 truncate">{namespace.to_owned()}</span> }
            });
            let name = name.to_owned();
            let summary = finding
                .summary
                .clone()
                .filter(|summary| !summary.is_empty())
                .map(|summary| {
                    view! {
                        <span class="text-muted-foreground truncate" title=summary.clone()>
                            {summary.clone()}
                        </span>
                    }
                });
            let component = component_title(
                &finding.component_name,
                finding.component_version.as_deref(),
                &finding.ecosystem,
            );
            view! {
                <tr class=TABLE_ROW>
                    <td class=format!("{TABLE_CELL} whitespace-nowrap")>
                        <SeverityBadge severity=finding.severity />
                        {finding
                            .cvss_score
                            .map(|score| {
                                view! {
                                    <span class=format!("{MONO} text-muted-foreground ml-1.5 tabular-nums")>
                                        {format!("{score:.1}")}
                                    </span>
                                }
                            })}
                    </td>
                    <th scope="row" class=format!("{TABLE_CELL} text-left font-normal")>
                        // The tag and the identifier take the room they need and the summary what
                        // is left, so the summary is cut first. The identifier is cut only when
                        // it does not fit the column by itself.
                        <div class=vulnerability>
                            <span class="flex min-w-0 items-center gap-2">
                                {exploited}
                                <a
                                    href=href
                                    title=finding.vulnerability_id.clone()
                                    class=format!("{MONO} min-w-0 truncate font-medium underline-offset-4 hover:underline")
                                >
                                    {finding.vulnerability_id.clone()}
                                </a>
                            </span>
                            {summary}
                            {status}
                        </div>
                    </th>
                    // Only the namespace shrinks, so it is cut first; the name is cut when it
                    // does not fit by itself, the version past a fixed width. The tooltip keeps
                    // all of it.
                    <td class=TABLE_CELL title=component>
                        <div class="flex min-w-0 items-baseline gap-1.5">
                            <span class="flex min-w-0 font-medium">
                                {namespace}
                                <span class="max-w-full flex-none truncate">{name}</span>
                            </span>
                            {finding
                                .component_version
                                .clone()
                                .map(|version| {
                                    view! {
                                        <span class=format!("{MONO} text-muted-foreground max-w-24 flex-none truncate")>
                                            {version}
                                        </span>
                                    }
                                })}
                            <span class="text-muted-foreground shrink-0 text-xs whitespace-nowrap">
                                {finding.ecosystem.clone()}
                            </span>
                        </div>
                    </td>
                    {via}
                    <td class=format!("{TABLE_CELL} text-right tabular-nums")>{epss}</td>
                    <td class=format!("{TABLE_CELL} text-muted-foreground whitespace-nowrap")>
                        {format_date(finding.first_seen_at)}
                    </td>
                </tr>
            }
        })
        .collect_view()
}

/// How a version is named in the interface: the unnamed version gets a label.
pub(crate) fn version_label(name: &str) -> String {
    if name.is_empty() {
        t!("project.version_unnamed").to_owned()
    } else {
        name.to_owned()
    }
}

/// `version=…` for a link to a project version, encoded: version names may hold `+` and `/`.
pub(crate) fn version_query(name: &str) -> String {
    format!("version={}", encode_query_value(name))
}

/// Percent-encodes a query string value: every byte but the unreserved ones (RFC 3986), so a
/// version or a filter holding `&`, `#`, `+` or `/` stays one value.
pub(crate) fn encode_query_value(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// The ecosystems the filter offers: those of the version's findings, and the one the address
/// asks for when the version has no finding of it. The filter applies either way, so the form
/// must show it rather than read "Any" over an empty table; that happens when the version
/// changes while an ecosystem is chosen.
fn ecosystem_options(found: &[String], chosen: Option<&str>) -> Vec<String> {
    let mut options = found.to_vec();
    if let Some(chosen) = chosen
        && !found.iter().any(|ecosystem| ecosystem == chosen)
    {
        options.push(chosen.to_owned());
    }
    options
}

/// Whether a project names versions. One that never did has only the unnamed version, and
/// nothing to choose or compare.
pub(crate) fn names_versions(versions: &[VersionOption]) -> bool {
    versions.iter().any(|version| !version.name.is_empty())
}

/// The options of a version selector, `current` selected.
pub(crate) fn version_options(versions: &[VersionOption], current: &str) -> impl IntoView + use<> {
    versions
        .iter()
        .map(|version| {
            let selected = version.name == current;
            let label = if version.latest {
                tf!(
                    "project.version_latest",
                    version = version_label(&version.name)
                )
            } else if !version.active {
                tf!(
                    "project.version_inactive_option",
                    version = version_label(&version.name)
                )
            } else {
                version_label(&version.name)
            };
            view! {
                <option value=version.name.clone() selected=selected>
                    {label}
                </option>
            }
        })
        .collect_view()
}

/// What the findings table shows, a plain GET form with one button: the version, for projects
/// that name versions, and the filters. Both are sent together, so changing the version keeps
/// the filters and filtering keeps the version.
#[component]
fn Filters(page: ProjectData, filter: FindingFilter) -> impl IntoView {
    let selected = |current: &Option<String>, value: &str| current.as_deref() == Some(value);
    let version = if names_versions(&page.versions) {
        let options = version_options(&page.versions, &page.version.name);
        Some(
            view! {
                <div class="grid min-w-0 gap-1">
                    <label class=FILTER_LABEL for="version">{t!("project.version")}</label>
                    <select id="version" name="version" class=format!("{SELECT_COMPACT} max-w-56")>
                        {options}
                    </select>
                </div>
            }
            .into_any(),
        )
    } else {
        // Without a select, the version named in the address is all the form has to go by.
        filter.version.clone().map(|version| {
            view! { <input type="hidden" name="version" value=version /> }.into_any()
        })
    };
    let ecosystems = ecosystem_options(&page.ecosystems, filter.ecosystem.as_deref());
    view! {
        // The row wraps on a narrow page: only the table scrolls sideways.
        <form method="get" class="flex flex-wrap items-end gap-x-3 gap-y-2" aria-label=t!("project.filter_label")>
            {version}
            <div class="grid min-w-0 gap-1">
                <label class=FILTER_LABEL for="filter-severity">{t!("project.severity")}</label>
                <select id="filter-severity" name="severity" class=SELECT_COMPACT>
                    <option value="">{t!("project.filter_any_severity")}</option>
                    {Severity::DESCENDING
                        .into_iter()
                        .map(|severity| {
                            view! {
                                <option
                                    value=severity.as_str()
                                    selected=selected(&filter.severity, severity.as_str())
                                >
                                    {severity.label()}
                                </option>
                            }
                        })
                        .collect_view()}
                </select>
            </div>
            <div class="grid min-w-0 gap-1">
                <label class=FILTER_LABEL for="filter-status">{t!("project.status")}</label>
                <select id="filter-status" name="status" class=SELECT_COMPACT>
                    <option value="">{t!("project.filter_open_and_ignored")}</option>
                    {Status::ALL
                        .into_iter()
                        .map(|status| {
                            view! {
                                <option
                                    value=status.as_str()
                                    selected=selected(&filter.status, status.as_str())
                                >
                                    {status.label()}
                                </option>
                            }
                        })
                        .collect_view()}
                    <option value="all" selected=selected(&filter.status, "all")>{t!("project.filter_all")}</option>
                </select>
            </div>
            <div class="grid min-w-0 gap-1">
                <label class=FILTER_LABEL for="filter-ecosystem">{t!("project.filter_ecosystem")}</label>
                <select id="filter-ecosystem" name="ecosystem" class=format!("{SELECT_COMPACT} max-w-40")>
                    <option value="">{t!("project.filter_any_ecosystem")}</option>
                    {ecosystems
                        .into_iter()
                        .map(|ecosystem| {
                            let is_selected = selected(&filter.ecosystem, &ecosystem);
                            view! {
                                <option value=ecosystem.clone() selected=is_selected>
                                    {ecosystem.clone()}
                                </option>
                            }
                        })
                        .collect_view()}
                </select>
            </div>
            <label class="flex min-h-8 items-center gap-2 text-sm select-none">
                <input type="checkbox" name="exploited" value="1" class=CHECKBOX checked=filter.exploited />
                {t!("project.filter_exploited")}
            </label>
            <Button variant=ButtonVariant::Secondary size=ButtonSize::Small>{t!("project.filter")}</Button>
        </form>
    }
}

/// The hidden fields naming a version in its action forms.
fn version_fields(organization: &str, project: &str, version: &str) -> impl IntoView + use<> {
    view! {
        <input type="hidden" name="organization" value=organization.to_owned() />
        <input type="hidden" name="project" value=project.to_owned() />
        <input type="hidden" name="version" value=version.to_owned() />
    }
}

/// The actions on one version, for users who manage projects: plain forms, deletion behind a
/// disclosure and a confirmation box. The latest version can be neither made inactive nor
/// deleted, so it has no action.
fn version_actions(
    organization: &str,
    project: &str,
    version: &VersionOption,
) -> impl IntoView + use<> {
    let VersionOption {
        name,
        latest,
        active,
        ..
    } = version.clone();
    if latest {
        return view! { <span class="text-muted-foreground">"-"</span> }.into_any();
    }
    let label = version_label(&name);
    let make_latest = active.then(|| {
        view! {
            <form method="post" action={action::<SetLatestVersion>()}>
                {version_fields(organization, project, &name)}
                <Button variant=ButtonVariant::Outline size=ButtonSize::Small>{t!("project.make_latest")}</Button>
            </form>
        }
    });
    view! {
        <div class="flex flex-wrap items-start gap-2">
            {make_latest}
            <form method="post" action={action::<SetVersionActive>()}>
                {version_fields(organization, project, &name)}
                <input type="hidden" name="active" value=(!active).to_string() />
                <Button variant=ButtonVariant::Outline size=ButtonSize::Small>
                    {if active { t!("project.make_inactive") } else { t!("project.make_active") }}
                </Button>
            </form>
            <details>
                <summary class=button_class(ButtonVariant::Outline, ButtonSize::Small)>
                    {t!("project.delete_version")}
                </summary>
                <form method="post" action={action::<DeleteVersion>()} class="mt-2 grid max-w-xs gap-2">
                    {version_fields(organization, project, &name)}
                    <label class="flex items-start gap-2 text-sm">
                        <input type="checkbox" name="confirm" value="1" required />
                        <span>{tf!("project.delete_version_confirm", version = label)}</span>
                    </label>
                    <Button variant=ButtonVariant::Destructive size=ButtonSize::Small>
                        {t!("project.delete_version_submit")}
                    </Button>
                </form>
            </details>
        </div>
    }
        .into_any()
}

/// What a version says about its support, for the versions table.
fn support_label(version: &VersionOption) -> AnyView {
    match version.support_ends_on {
        None => view! { <span class="text-muted-foreground">"-"</span> }.into_any(),
        Some(date) if version.support_ended => view! {
            <Badge variant=BadgeVariant::Muted>
                {tf!("project.support_ended_short", date = date.to_string())}
            </Badge>
        }
        .into_any(),
        Some(date) => tf!("project.support_until_short", date = date.to_string()).into_any(),
    }
}

/// The end of support of the version shown, for everyone; users who manage projects also get
/// the form to set or clear it. A plain date field: the interface works without JavaScript.
#[component]
fn SupportPeriod(
    organization: String,
    project: String,
    version: VersionOption,
    manage: bool,
) -> impl IntoView {
    let status = match version.support_ends_on {
        None => t!("project.support_none").to_owned(),
        Some(date) if version.support_ended => {
            tf!("project.support_ended", date = date.to_string())
        }
        Some(date) => tf!("project.support_until", date = date.to_string()),
    };
    let forms = manage.then(|| {
        let current = version
            .support_ends_on
            .map(|date| date.to_string())
            .unwrap_or_default();
        let clear = version.support_ends_on.is_some().then(|| {
            view! {
                <form method="post" action={action::<SetSupportEnd>()}>
                    {version_fields(&organization, &project, &version.name)}
                    <input type="hidden" name="support_ends_on" value="" />
                    <Button variant=ButtonVariant::Outline>{t!("project.support_clear")}</Button>
                </form>
            }
        });
        view! {
            <div class="flex flex-wrap items-end gap-3">
                <form method="post" action={action::<SetSupportEnd>()} class="flex flex-wrap items-end gap-3">
                    {version_fields(&organization, &project, &version.name)}
                    <Field label=t!("project.support_field") input_id="support-ends-on">
                        <input
                            id="support-ends-on"
                            name="support_ends_on"
                            type="date"
                            value=current
                            class=format!("{INPUT} w-fit")
                        />
                    </Field>
                    <Button variant=ButtonVariant::Secondary>{t!("project.support_save")}</Button>
                </form>
                {clear}
            </div>
        }
    });
    view! {
        <Card>
            <CardHeader>
                <CardTitle>{t!("project.support_title")}</CardTitle>
                <CardDescription>{t!("project.support_description")}</CardDescription>
            </CardHeader>
            <CardContent>
                <div class="grid gap-4">
                    <p class="text-sm font-medium">{status}</p>
                    {forms}
                </div>
            </CardContent>
        </Card>
    }
}

/// The project's versions with their open findings and, for users who manage projects, what can
/// be done with them.
#[component]
fn Versions(page: ProjectData) -> impl IntoView {
    let manage = page.organization.role.can_manage();
    let organization = page.organization.slug.clone();
    let project = page.slug.clone();
    let headers = Severity::DESCENDING
        .into_iter()
        .map(|severity| {
            view! {
                <th scope="col" class=format!("{TABLE_HEAD} text-right")>
                    <SeverityBadge severity />
                </th>
            }
        })
        .collect_view();
    let rows = page
        .versions
        .iter()
        .map(|version| {
            let link = format!(
                "/organizations/{organization}/projects/{project}?{}",
                version_query(&version.name)
            );
            let state = match (version.latest, version.active) {
                (true, _) => view! { <Badge>{t!("project.version_is_latest")}</Badge> }.into_any(),
                (false, true) => view! { <Badge variant=BadgeVariant::Outline>{t!("project.version_active")}</Badge> }.into_any(),
                (false, false) => view! { <Badge variant=BadgeVariant::Muted>{t!("project.version_inactive")}</Badge> }.into_any(),
            };
            let actions = manage.then(|| {
                view! { <td class=TABLE_CELL>{version_actions(&organization, &project, version)}</td> }
            });
            view! {
                <tr class=TABLE_ROW>
                    <th scope="row" class=format!("{TABLE_CELL} text-left font-medium")>
                        <a class="underline-offset-4 hover:underline" href=link>
                            {version_label(&version.name)}
                        </a>
                    </th>
                    <td class=TABLE_CELL>{state}</td>
                    <td class=TABLE_CELL>
                        {version
                            .last_upload_at
                            .map_or_else(|| t!("common.never").to_owned(), format_time)}
                    </td>
                    <td class=TABLE_CELL>{support_label(version)}</td>
                    {severity_cells(version.open)}
                    {actions}
                </tr>
            }
        })
        .collect_view();
    view! {
        <Card>
            <CardHeader>
                <CardTitle>{t!("project.versions_title")}</CardTitle>
                <CardDescription>{t!("project.versions_description")}</CardDescription>
            </CardHeader>
            <CardContent>
                <Table caption=t!("project.versions_caption")>
                    <thead>
                        <tr class=TABLE_HEAD_ROW>
                            <th scope="col" class=TABLE_HEAD>{t!("project.version")}</th>
                            <th scope="col" class=TABLE_HEAD>{t!("project.version_state")}</th>
                            <th scope="col" class=TABLE_HEAD>{t!("project.version_last_upload")}</th>
                            <th scope="col" class=TABLE_HEAD>{t!("project.version_support")}</th>
                            {headers}
                            {manage.then(|| view! { <th scope="col" class=TABLE_HEAD>{t!("common.actions")}</th> })}
                        </tr>
                    </thead>
                    <tbody>{rows}</tbody>
                </Table>
            </CardContent>
        </Card>
    }
}

#[component]
pub fn ProjectPage() -> impl IntoView {
    let params = use_params_map();
    let query = use_query_map();
    let key = move || {
        let params = params.read();
        let query = query.read();
        let nonempty = |name: &str| query.get(name).filter(|value| !value.is_empty());
        (
            params.get("organization").unwrap_or_default(),
            params.get("project").unwrap_or_default(),
            FindingFilter {
                severity: nonempty("severity"),
                status: nonempty("status"),
                ecosystem: nonempty("ecosystem"),
                exploited: nonempty("exploited").is_some_and(|value| value == "1"),
                // Empty names the unnamed version.
                version: query.get("version"),
            },
        )
    };
    let page = Resource::new(key, |(organization, project, filter)| {
        load_project(organization, project, filter)
    });
    view! {
        <Page title=t!("project.title")>
            <Loaded
                resource=page
                render={move |page: ProjectData| {
                    let (_, _, filter) = key();
                    let organization = page.organization.clone();
                    let organization_slug = organization.slug.clone();
                    let project_slug = page.slug.clone();
                    let latest = page.version_upload.clone();
                    let versioned = names_versions(&page.versions);
                    let versions = versioned.then(|| view! { <Versions page=page.clone() /> });
                    let support = view! {
                        <SupportPeriod
                            organization=organization_slug.clone()
                            project=project_slug.clone()
                            version=page.version.clone()
                            manage=organization.role.can_manage()
                        />
                    };
                    let inactive = (!page.version.active).then(|| {
                        view! {
                            <Alert variant=AlertVariant::Warning title=t!("project.inactive_title")>
                                {t!("project.inactive_text")}
                            </Alert>
                        }
                    });
                    // Links to the version shown, unless it is the latest, which they show anyway.
                    let version_suffix = if page.version.latest {
                        String::new()
                    } else {
                        format!("?{}", version_query(&page.version.name))
                    };
                    let subtitle = format!(
                        "{}{}",
                        tp!("project.components", page.component_count),
                        latest
                            .as_ref()
                            .map(|upload| {
                                format!(
                                    " · {}",
                                    tf!("project.last_upload", time = format_time(upload.uploaded_at)),
                                )
                            })
                            .unwrap_or_default(),
                    );
                    let check_now = organization.role.can_triage().then({
                        let organization_slug = organization_slug.clone();
                        let project_slug = project_slug.clone();
                        move || {
                            view! {
                                <form method="post" action={action::<TriggerRun>()}>
                                    <input type="hidden" name="organization" value=organization_slug />
                                    <input type="hidden" name="project" value=project_slug />
                                    <Button variant=ButtonVariant::Outline>{t!("organization.check_now")}</Button>
                                </form>
                            }
                        }
                    });
                    let without_purl = latest
                        .as_ref()
                        .map(|upload| upload.components_without_purl)
                        .filter(|count| *count > 0)
                        .map(|count| {
                            view! {
                                <Alert title=t!("project.without_purl_title")>
                                    {tp!("project.without_purl_text", count)}
                                </Alert>
                            }
                        });
                    let stale = page.stale.then(|| {
                        let message = match page.last_upload_at {
                            Some(time) => tf!("project.stale_alert", date = format_time(time)),
                            None => {
                                tf!("project.stale_never_alert", date = format_date(page.created_at))
                            }
                        };
                        view! { <Alert variant=AlertVariant::Warning>{message}</Alert> }
                    });
                    let count = page.findings.len();
                    let shows_via = shows_via(&page.findings);
                    let rows = finding_rows(page.findings.clone(), shows_via);
                    // The minimum width keeps room for the vulnerability on a narrow page,
                    // where the table scrolls inside its frame instead of squeezing it to
                    // nothing; the optional column needs its own share of it.
                    let layout = if shows_via {
                        "min-w-[66rem] table-fixed"
                    } else {
                        "min-w-[60rem] table-fixed"
                    };
                    let table = if page.findings.is_empty() {
                        view! {
                            <Empty title=t!("project.no_match_title")>
                                {t!("project.no_match_text")}
                            </Empty>
                        }
                            .into_any()
                    } else {
                        view! {
                            // A fixed layout: every column but the vulnerability has a width, the
                            // vulnerability takes what is left, and no text can widen a column.
                            <Table caption=tp!("project.findings_caption", count) class=layout>
                                <thead>
                                    <tr class=TABLE_HEAD_ROW>
                                        <th scope="col" class=format!("{TABLE_HEAD} w-32")>{t!("project.severity")}</th>
                                        <th scope="col" class=TABLE_HEAD>{t!("project.vulnerability")}</th>
                                        <th scope="col" class=format!("{TABLE_HEAD} w-64")>{t!("project.component")}</th>
                                        {shows_via.then(|| view! {
                                            <th scope="col" class=format!("{TABLE_HEAD} w-40")>{t!("project.via")}</th>
                                        })}
                                        <th scope="col" class=format!("{TABLE_HEAD} w-[4.5rem] text-right")>{t!("project.epss")}</th>
                                        <th scope="col" class=format!("{TABLE_HEAD} w-28")>{t!("project.since")}</th>
                                    </tr>
                                </thead>
                                <tbody>{rows}</tbody>
                            </Table>
                        }
                            .into_any()
                    };
                    let uploads = page
                        .uploads
                        .clone()
                        .into_iter()
                        .map(|entry| {
                            let UploadEntry { id, document, upload } = entry;
                            let download = document.then(|| {
                                let label = tf!("project.download_document_label", time = format_time(upload.uploaded_at));
                                view! {
                                    <a
                                        class="text-foreground underline underline-offset-4"
                                        href=format!("/api/organizations/{organization_slug}/projects/{project_slug}/uploads/{id}/sbom")
                                        aria-label=label
                                    >
                                        {t!("project.download_document")}
                                    </a>
                                }
                            });
                            view! {
                                <li class="flex flex-wrap gap-x-2 wrap-anywhere">
                                    <span class="font-medium">{format_time(upload.uploaded_at)}</span>
                                    <span class="text-muted-foreground">
                                        {tp!("project.components", upload.component_count)} " · "
                                        {sbom_format(&upload.specification_version)}
                                        {upload.source_commit.map(|commit| format!(" · {}", tf!("project.commit", commit = commit)))}
                                        {upload.image_tag.map(|tag| format!(" · {}", tf!("project.image", tag = tag)))}
                                        {upload.quality.map(|quality| format!(
                                            " · {}",
                                            tf!(
                                                "quality.upload",
                                                minimum_elements = quality.minimum_elements,
                                                tr_03183 = quality.tr_03183
                                            )
                                        ))}
                                        {versioned
                                            .then(|| {
                                                let version = if upload.version.is_empty() {
                                                    t!("project.upload_unnamed_version").to_owned()
                                                } else {
                                                    tf!("project.upload_version", version = upload.version.clone())
                                                };
                                                format!(" · {version}")
                                            })}
                                    </span>
                                    {download}
                                </li>
                            }
                        })
                        .collect_view();
                    // A project that never received an SBOM has nothing to filter: say so, and
                    // point those who can set CI up at the token.
                    let never_uploaded = page.uploads.is_empty();
                    let findings = if never_uploaded {
                        let setup = page.upload_token.is_some().then(|| {
                            view! {
                                <p class="mt-3">
                                    <a class="text-foreground font-medium underline underline-offset-4" href="#upload-token">
                                        {t!("project.no_upload_setup")}
                                    </a>
                                </p>
                            }
                        });
                        view! {
                            <Empty title=t!("project.no_upload_title")>
                                {t!("project.no_upload_text")}
                                {setup}
                            </Empty>
                        }
                            .into_any()
                    } else {
                        view! {
                            {project_views(
                                &organization_slug,
                                &project_slug,
                                &version_suffix,
                                u64::try_from(page.component_count).unwrap_or_default(),
                                ProjectView::Findings,
                            )}
                            <Filters page=page.clone() filter />
                            {table}
                        }
                            .into_any()
                    };
                    let upload_token = page.upload_token.clone().map({
                        let organization_slug = organization_slug.clone();
                        let project_slug = project_slug.clone();
                        move |token| {
                            view! {
                                <UploadTokenSettings
                                    organization=organization_slug
                                    project=project_slug
                                    token
                                />
                            }
                        }
                    });
                    let badge = organization.role.can_manage().then({
                        let organization_slug = organization_slug.clone();
                        let project_slug = project_slug.clone();
                        let badge = page.badge.clone();
                        move || {
                            view! {
                                <BadgeSettings
                                    organization=organization_slug
                                    project=project_slug
                                    badge
                                />
                            }
                        }
                    });
                    let public_page = organization.role.can_manage().then({
                        let organization_slug = organization_slug.clone();
                        let project_slug = project_slug.clone();
                        let page = page.public_page.clone();
                        move || {
                            view! {
                                <PublicPageSettings
                                    organization=organization_slug
                                    project=project_slug
                                    page
                                />
                            }
                        }
                    });
                    let delete = organization.role.can_manage().then({
                        let organization_slug = organization_slug.clone();
                        let project_slug = project_slug.clone();
                        move || {
                            view! {
                                <Card class="border-destructive/40">
                                    <CardHeader>
                                        <CardTitle>{t!("project.delete_title")}</CardTitle>
                                        <CardDescription>{t!("project.delete_description")}</CardDescription>
                                    </CardHeader>
                                    <CardContent>
                                        <form
                                            method="post"
                                            action={action::<DeleteProject>()}
                                            class="flex flex-wrap items-end gap-3 wrap-anywhere"
                                        >
                                            <input type="hidden" name="organization" value=organization_slug />
                                            <input type="hidden" name="project" value=project_slug.clone() />
                                            <Field
                                                label=tf!("common.type_to_confirm", slug = project_slug.clone())
                                                input_id="delete-project-confirmation"
                                            >
                                                <input
                                                    id="delete-project-confirmation"
                                                    name="confirmation"
                                                    class=INPUT
                                                    required
                                                    autocomplete="off"
                                                />
                                            </Field>
                                            <Button variant=ButtonVariant::Destructive>{t!("project.delete")}</Button>
                                        </form>
                                    </CardContent>
                                </Card>
                            }
                        }
                    });
                    view! {
                        <PageTitle text=page.name.clone() />
                        <nav aria-label=t!("common.breadcrumb") class="text-muted-foreground text-sm wrap-anywhere">
                            <a class="hover:underline" href=format!("/organizations/{organization_slug}")>
                                {organization.name.clone()}
                            </a>
                            " / "
                            <span aria-current="page">{page.name.clone()}</span>
                        </nav>
                        <Heading title=page.name.clone() subtitle>
                            <LinkButton
                                href=format!("/api/organizations/{organization_slug}/projects/{project_slug}/vex{version_suffix}")
                                variant=ButtonVariant::Outline
                            >
                                {t!("project.export_vex")}
                            </LinkButton>
                            {(!never_uploaded).then(|| view! {
                                <LinkButton
                                    href=format!("/api/organizations/{organization_slug}/projects/{project_slug}/audit-archive{version_suffix}")
                                    variant=ButtonVariant::Outline
                                >
                                    {t!("project.audit_archive")}
                                </LinkButton>
                            })}
                            {page.version_document.then(|| view! {
                                <LinkButton
                                    href=format!("/api/organizations/{organization_slug}/projects/{project_slug}/sbom{version_suffix}")
                                    variant=ButtonVariant::Outline
                                >
                                    {t!("project.download_sbom")}
                                </LinkButton>
                            })}
                            <LinkButton
                                href=format!("/organizations/{organization_slug}/projects/{project_slug}/report{version_suffix}")
                                variant=ButtonVariant::Outline
                            >
                                {t!("project.report")}
                            </LinkButton>
                            {check_now}
                        </Heading>
                        // The open findings of the version shown, whatever the filters below.
                        <div class="grid gap-2">
                            <SeverityBar counts=page.counts />
                            <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
                                <p class="font-medium">{tp!("project.open_findings", page.counts.total())}</p>
                                <SeverityLegend counts=page.counts known_exploited=page.known_exploited />
                            </div>
                        </div>
                        {stale}
                        {inactive}
                        {without_purl}
                        {findings}
                        {page.licenses.clone().map(|licenses| view! { <Licenses licenses /> })}
                        {(!never_uploaded).then(|| view! {
                            <Card>
                                <CardHeader>
                                    <CardTitle>{t!("project.uploads_title")}</CardTitle>
                                </CardHeader>
                                <CardContent>
                                    <ul class="grid gap-2 text-sm">{uploads}</ul>
                                </CardContent>
                            </Card>
                        })}
                        {support}
                        {versions}
                        {upload_token}
                        {badge}
                        {public_page}
                        {delete}
                    }
                }}
            />
        </Page>
    }
}

/// The project's upload token, for those who manage tokens: its value, the uploads to paste in
/// CI, and a button to renew it. The anchor is where a new project lands.
#[component]
fn UploadTokenSettings(
    organization: String,
    project: String,
    token: ProjectUploadToken,
) -> impl IntoView {
    let last_used = token.last_used_at.map_or_else(
        || t!("project.token_never_used").to_owned(),
        |time| tf!("project.token_last_used", time = format_time(time)),
    );
    view! {
        <div id="upload-token" class="scroll-mt-20">
            <Card>
                <CardHeader>
                    <CardTitle>{t!("project.token_title")}</CardTitle>
                    <CardDescription>{t!("project.token_description")}</CardDescription>
                </CardHeader>
                <CardContent>
                    <div class="grid gap-4">
                        <Field label=t!("project.token_label") input_id="upload-token-value" hint=last_used>
                            <input
                                id="upload-token-value"
                                class=format!("{INPUT} {MONO}")
                                readonly
                                autocomplete="off"
                                value=token.secret
                            />
                        </Field>
                        <Field
                            label=t!("project.token_github")
                            input_id="upload-token-github"
                            hint=t!("project.token_github_hint")
                        >
                            <textarea
                                id="upload-token-github"
                                class=format!("{TEXTAREA} {MONO} min-h-36")
                                readonly
                                rows="7"
                            >
                                {token.github_actions}
                            </textarea>
                        </Field>
                        <Field
                            label=t!("project.token_curl")
                            input_id="upload-token-curl"
                            hint=t!("project.token_curl_hint")
                        >
                            <textarea
                                id="upload-token-curl"
                                class=format!("{TEXTAREA} {MONO} min-h-28")
                                readonly
                                rows="5"
                            >
                                {token.curl}
                            </textarea>
                        </Field>
                        <form method="post" action={action::<RenewProjectToken>()} class="grid justify-items-start gap-2">
                            <input type="hidden" name="organization" value=organization />
                            <input type="hidden" name="project" value=project />
                            <p class="text-muted-foreground text-sm">{t!("project.token_renew_warning")}</p>
                            <Button variant=ButtonVariant::Outline>{t!("project.token_renew")}</Button>
                        </form>
                    </div>
                </CardContent>
            </Card>
        </div>
    }
}

/// The project's public badge, for those who manage the project: a button to turn it on, or
/// the image, the Markdown to paste and the buttons to replace or remove its address.
#[component]
fn BadgeSettings(
    organization: String,
    project: String,
    badge: Option<ProjectBadge>,
) -> impl IntoView {
    let hidden = {
        let organization = organization.clone();
        let project = project.clone();
        move || {
            view! {
                <input type="hidden" name="organization" value=organization.clone() />
                <input type="hidden" name="project" value=project.clone() />
            }
        }
    };
    let content = match badge {
        None => view! {
            <CardHeader>
                <CardTitle>{t!("project.badge_title")}</CardTitle>
                <CardDescription>{t!("project.badge_off")}</CardDescription>
            </CardHeader>
            <CardContent>
                <form method="post" action={action::<EnableBadge>()}>
                    {hidden()}
                    <Button variant=ButtonVariant::Outline>{t!("project.badge_enable")}</Button>
                </form>
            </CardContent>
        }
            .into_any(),
        Some(badge) => view! {
            <CardHeader>
                <CardTitle>{t!("project.badge_title")}</CardTitle>
                <CardDescription>{t!("project.badge_on")}</CardDescription>
            </CardHeader>
            <CardContent>
                <div class="grid gap-4">
                <img src=badge.image_path alt=t!("project.badge_image") class="h-5 w-fit" />
                <p class="text-muted-foreground text-sm">
                    {if badge.links_to_public_page {
                        t!("project.badge_links_public")
                    } else {
                        t!("project.badge_links_project")
                    }}
                </p>
                <Field
                    label=t!("project.badge_markdown")
                    input_id="badge-markdown"
                    hint=t!("project.badge_version_hint")
                >
                    <textarea
                        id="badge-markdown"
                        class=format!("{TEXTAREA} {MONO} min-h-16 wrap-anywhere")
                        readonly
                        rows="2"
                    >
                        {badge.markdown}
                    </textarea>
                </Field>
                <div class="flex flex-wrap gap-3">
                    <form method="post" action={action::<EnableBadge>()}>
                        {hidden()}
                        <input type="hidden" name="replace" value="1" />
                        <Button variant=ButtonVariant::Outline>{t!("project.badge_replace")}</Button>
                    </form>
                    <form method="post" action={action::<DisableBadge>()}>
                        {hidden()}
                        <Button variant=ButtonVariant::Outline>{t!("project.badge_disable")}</Button>
                    </form>
                </div>
                </div>
            </CardContent>
        }
            .into_any(),
    };
    view! { <Card>{content}</Card> }
}

/// The project's public page, for those who manage the project: what it publishes and a button
/// to turn it on, or its address and the buttons to replace or remove it.
#[component]
fn PublicPageSettings(
    organization: String,
    project: String,
    page: Option<ProjectPublicPage>,
) -> impl IntoView {
    let hidden = {
        let organization = organization.clone();
        let project = project.clone();
        move || {
            view! {
                <input type="hidden" name="organization" value=organization.clone() />
                <input type="hidden" name="project" value=project.clone() />
            }
        }
    };
    let content = match page {
        None => view! {
            <CardHeader>
                <CardTitle>{t!("project.public_page_title")}</CardTitle>
                <CardDescription>{t!("project.public_page_off")}</CardDescription>
            </CardHeader>
            <CardContent>
                <div class="grid justify-items-start gap-3">
                    <p class="text-muted-foreground text-sm">{t!("project.public_page_shows")}</p>
                    <form method="post" action={action::<EnablePublicPage>()}>
                        {hidden()}
                        <Button variant=ButtonVariant::Outline>{t!("project.public_page_enable")}</Button>
                    </form>
                </div>
            </CardContent>
        }
            .into_any(),
        Some(page) => view! {
            <CardHeader>
                <CardTitle>{t!("project.public_page_title")}</CardTitle>
                <CardDescription>{t!("project.public_page_on")}</CardDescription>
            </CardHeader>
            <CardContent>
                <div class="grid gap-4">
                    <p class="text-sm wrap-anywhere">
                        <a
                            class="text-primary underline underline-offset-4"
                            href=page.url.clone()
                            rel="noreferrer"
                        >
                            {page.url.clone()}
                        </a>
                    </p>
                    <p class="text-muted-foreground text-sm">{t!("project.public_page_shows")}</p>
                    <div class="flex flex-wrap gap-3">
                        <form method="post" action={action::<EnablePublicPage>()}>
                            {hidden()}
                            <input type="hidden" name="replace" value="1" />
                            <Button variant=ButtonVariant::Outline>{t!("project.public_page_replace")}</Button>
                        </form>
                        <form method="post" action={action::<DisablePublicPage>()}>
                            {hidden()}
                            <Button variant=ButtonVariant::Outline>{t!("project.public_page_disable")}</Button>
                        </form>
                    </div>
                    <div class="grid justify-items-start gap-3">
                        <p class="text-muted-foreground text-sm">
                            {if page.csaf_listed {
                                t!("project.csaf_listed")
                            } else {
                                t!("project.csaf_not_listed")
                            }}
                        </p>
                        <form method="post" action={action::<ListInCsafProvider>()}>
                            {hidden()}
                            {page.csaf_listed.then(|| view! { <input type="hidden" name="remove" value="1" /> })}
                            <Button variant=ButtonVariant::Outline>
                                {if page.csaf_listed {
                                    t!("project.csaf_remove")
                                } else {
                                    t!("project.csaf_list")
                                }}
                            </Button>
                        </form>
                    </div>
                </div>
            </CardContent>
        }
            .into_any(),
    };
    view! { <Card>{content}</Card> }
}

/// The components whose license the organization's policy forbids or warns about, shown when
/// the organization has a policy.
#[component]
fn Licenses(licenses: LicenseViolations) -> impl IntoView {
    let counts = licenses.counts;
    let total = counts.forbidden + counts.warned;
    let listed = licenses.items.len() as u64;
    let description = format!(
        "{} · {}",
        tp!("project.licenses_forbidden", counts.forbidden),
        tp!("project.licenses_warned", counts.warned),
    );
    let more = (total > listed).then(|| {
        view! {
            <p class="text-muted-foreground text-sm">
                {tp!("project.licenses_more", total - listed)}
            </p>
        }
    });
    let content = if licenses.items.is_empty() {
        view! { <p class="text-muted-foreground text-sm">{t!("project.licenses_none")}</p> }
            .into_any()
    } else {
        let rows = licenses
            .items
            .into_iter()
            .map(|violation| {
                let variant = match violation.verdict {
                    LicenseAction::Forbid => BadgeVariant::Destructive,
                    LicenseAction::Warn | LicenseAction::Allow => BadgeVariant::Outline,
                };
                // The identifiers behind the verdict, when the expression has others too.
                let because = (!violation.licenses.is_empty()
                    && violation.license.as_deref() != Some(&violation.licenses.join(" ")))
                .then(|| {
                    view! {
                        <span class="text-muted-foreground block text-xs">
                            {tf!("project.licenses_because", licenses = violation.licenses.join(", "))}
                        </span>
                    }
                });
                let license = match violation.license {
                    Some(license) => view! { <span class="font-mono text-xs">{license}</span> }.into_any(),
                    None => view! {
                        <span class="text-muted-foreground">{t!("project.license_unknown")}</span>
                    }
                        .into_any(),
                };
                view! {
                    <tr class=TABLE_ROW>
                        <th scope="row" class=format!("{TABLE_CELL} text-left font-medium")>
                            {violation.name}
                            <span class="text-muted-foreground block font-mono text-xs font-normal">
                                {violation.purl}
                            </span>
                        </th>
                        <td class=format!("{TABLE_CELL} text-muted-foreground")>
                            {violation.version.unwrap_or_default()}
                        </td>
                        <td class=TABLE_CELL>{license} {because}</td>
                        <td class=TABLE_CELL>
                            <Badge variant=variant>{violation.verdict.verdict()}</Badge>
                        </td>
                    </tr>
                }
            })
            .collect_view();
        view! {
            <Table caption=t!("project.licenses_caption")>
                <thead>
                    <tr class=TABLE_HEAD_ROW>
                        <th scope="col" class=TABLE_HEAD>{t!("project.component")}</th>
                        <th scope="col" class=TABLE_HEAD>{t!("project.version")}</th>
                        <th scope="col" class=TABLE_HEAD>{t!("project.license")}</th>
                        <th scope="col" class=TABLE_HEAD>{t!("project.verdict")}</th>
                    </tr>
                </thead>
                <tbody>{rows}</tbody>
            </Table>
        }
        .into_any()
    };
    view! {
        <Card>
            <CardHeader>
                <CardTitle>{t!("project.licenses_title")}</CardTitle>
                <CardDescription>{description}</CardDescription>
            </CardHeader>
            <CardContent>
                <div class="grid gap-2">{content} {more}</div>
            </CardContent>
        </Card>
    }
}

/// The justifications offered when ignoring a finding: the CycloneDX impact analysis
/// justifications, then the false positive state (see `nanobom_domain::findings::Justification`).
const JUSTIFICATIONS: [&str; 10] = [
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
    "false_positive",
];

pub(crate) fn justification_label(value: &str) -> &'static str {
    match value {
        "code_not_present" => t!("finding.justification_code_not_present"),
        "code_not_reachable" => t!("finding.justification_code_not_reachable"),
        "requires_configuration" => t!("finding.justification_requires_configuration"),
        "requires_dependency" => t!("finding.justification_requires_dependency"),
        "requires_environment" => t!("finding.justification_requires_environment"),
        "protected_by_compiler" => t!("finding.justification_protected_by_compiler"),
        "protected_at_runtime" => t!("finding.justification_protected_at_runtime"),
        "protected_at_perimeter" => t!("finding.justification_protected_at_perimeter"),
        "protected_by_mitigating_control" => {
            t!("finding.justification_protected_by_mitigating_control")
        }
        "false_positive" => t!("finding.justification_false_positive"),
        _ => t!("finding.justification_none"),
    }
}

/// Who made a change: a member, or an upload token importing a VEX document.
pub(crate) fn changed_by(actor: Option<String>, token: Option<String>) -> Option<String> {
    match (actor, token) {
        (Some(actor), _) => Some(tf!("finding.by", actor = actor)),
        (None, Some(token)) => Some(tf!("finding.by_token", token = token)),
        (None, None) => None,
    }
}

fn event_label(kind: &str) -> &'static str {
    match kind {
        "opened" => t!("finding.event_opened"),
        "fixed" => t!("finding.event_fixed"),
        "reopened" => t!("finding.event_reopened"),
        "ignored" => t!("finding.event_ignored"),
        "restored" => t!("finding.event_restored"),
        "ignore_expired" => t!("finding.event_ignore_expired"),
        _ => t!("finding.event_changed"),
    }
}

/// A component of a dependency path, with its version.
fn path_component(component: &DependencyComponent) -> String {
    match &component.version {
        Some(version) => format!("{} {version}", component.name),
        None => component.name.clone(),
    }
}

/// The paths from the project's direct dependencies to a finding's component, or why there is
/// none.
fn dependency_paths(paths: Option<DependencyPaths>) -> impl IntoView {
    let Some(paths) = paths else {
        return view! { <p class="text-muted-foreground text-sm">{t!("finding.no_dependency_graph")}</p> }
            .into_any();
    };
    let partial = paths.partial.then(|| {
        view! { <p class="text-muted-foreground mt-2 text-sm">{t!("finding.partial_graph")}</p> }
    });
    if paths.paths.is_empty() {
        return view! {
            <p class="text-muted-foreground text-sm">{t!("finding.not_linked")}</p>
            {partial}
        }
        .into_any();
    }
    let more = (paths.more > 0).then(|| {
        view! { <p class="text-muted-foreground mt-2 text-sm">{tp!("finding.more_paths", paths.more)}</p> }
    });
    let items = paths
        .paths
        .into_iter()
        .map(|path| {
            let direct = (path.len() == 1).then(|| {
                view! {
                    <span class="text-muted-foreground">" (" {t!("finding.direct_dependency")} ")"</span>
                }
            });
            let text = path.iter().map(path_component).collect::<Vec<_>>().join(" → ");
            view! {
                <li class="wrap-anywhere">
                    {text}
                    {direct}
                </li>
            }
        })
        .collect_view();
    view! {
        <ul class="grid gap-2 text-sm">{items}</ul>
        {more}
        {partial}
    }
    .into_any()
}

#[component]
fn Triage(page: FindingData) -> impl IntoView {
    let finding = page.finding.id.to_string();
    match page.finding.status {
        Status::Open => view! {
            <form method="post" action={action::<IgnoreFinding>()} class="grid gap-4">
                <input type="hidden" name="finding" value=finding />
                <Field
                    label=t!("finding.reason")
                    input_id="ignore-reason"
                    hint=t!("finding.reason_hint")
                >
                    <textarea id="ignore-reason" name="reason" class=TEXTAREA required></textarea>
                </Field>
                <Field
                    label=t!("finding.justification")
                    input_id="ignore-justification"
                    hint=t!("finding.justification_hint")
                >
                    <select id="ignore-justification" name="justification" class=format!("{SELECT} w-fit")>
                        <option value="">{t!("finding.justification_none")}</option>
                        {JUSTIFICATIONS
                            .iter()
                            .map(|value| view! { <option value=*value>{justification_label(value)}</option> })
                            .collect_view()}
                    </select>
                </Field>
                <Field
                    label=t!("finding.ignore_until")
                    input_id="ignore-expiry"
                    hint=t!("finding.ignore_until_hint")
                >
                    <input id="ignore-expiry" name="expires_on" type="date" class=format!("{INPUT} w-fit") />
                </Field>
                <div>
                    <Button variant=ButtonVariant::Secondary>{t!("finding.ignore")}</Button>
                </div>
            </form>
        }
        .into_any(),
        Status::Ignored => view! {
            <form method="post" action={action::<RestoreFinding>()}>
                <input type="hidden" name="finding" value=finding />
                <Button variant=ButtonVariant::Secondary>{t!("finding.restore")}</Button>
            </form>
        }
        .into_any(),
        Status::Fixed => view! {
            <p class="text-muted-foreground text-sm">{t!("finding.fixed_no_action")}</p>
        }
        .into_any(),
    }
}

#[component]
pub fn FindingPage() -> impl IntoView {
    let params = use_params_map();
    let finding = move || {
        params
            .read()
            .get("finding")
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or_default()
    };
    let page = Resource::new(finding, load_finding);
    view! {
        <Page title=t!("finding.title")>
            <Loaded
                resource=page
                render={|page: FindingData| {
                    let finding = page.finding.clone();
                    let triage = page.can_triage.then({
                        let page = page.clone();
                        move || {
                            view! {
                                <Card>
                                    <CardHeader>
                                        <CardTitle>{t!("finding.triage")}</CardTitle>
                                    </CardHeader>
                                    <CardContent>
                                        <Triage page />
                                    </CardContent>
                                </Card>
                            }
                        }
                    });
                    let cvss_version = page.cvss_version.clone().unwrap_or_default();
                    let cvss_score = finding.cvss_score;
                    let cvss = page.cvss_vector.clone().map(move |vector| {
                        view! {
                            <dt class="text-muted-foreground">"CVSS " {cvss_version}</dt>
                            <dd class=format!("{MONO} break-all")>
                                {cvss_score.map(|score| format!("{score:.1} · "))} {vector}
                            </dd>
                        }
                    });
                    let ignored_by = changed_by(page.ignored_by.clone(), page.ignored_by_token.clone());
                    let ignore_expires_at = finding.ignore_expires_at;
                    let ignore_justification = finding.ignore_justification.clone();
                    // The reason outlives the ignore (see `FindingRow`): shown while ignored only.
                    let ignored = finding
                        .ignore_reason
                        .clone()
                        .filter(|_| finding.status == Status::Ignored)
                        .map(move |reason| {
                        view! {
                            <dt class="text-muted-foreground">{t!("finding.ignored")}</dt>
                            <dd class="wrap-anywhere">
                                {reason}
                                {ignored_by.map(|by| format!(" ({by})"))}
                                {ignore_expires_at
                                    .map(|date| format!(" {}", tf!("finding.until", date = format_date(date))))}
                            </dd>
                            {ignore_justification.map(|value| view! {
                                <dt class="text-muted-foreground">{t!("finding.justification")}</dt>
                                <dd>{justification_label(&value)}</dd>
                            })}
                        }
                    });
                    let details = match page.details_html.clone() {
                        // Advisory text is untrusted: this HTML is the result of `markdown::render`,
                        // which writes no markup of the source. Nothing else may be inserted this way.
                        Some(html) => view! { <div class="prose-advisory" inner_html=html></div> }.into_any(),
                        None => view! { <p class="text-muted-foreground text-sm">{t!("finding.no_description")}</p> }
                            .into_any(),
                    };
                    let exploitation = finding.exploitation.clone();
                    let known_exploited = exploitation.known_exploited;
                    let exploitation_body = if known_exploited || exploitation.epss_score.is_some() {
                        let ransomware = if exploitation.kev_ransomware {
                            t!("finding.ransomware_known")
                        } else {
                            t!("finding.ransomware_unknown")
                        };
                        let kev = exploitation.kev_listed.then(|| {
                            view! {
                                <dt class="text-muted-foreground">{t!("finding.kev_added")}</dt>
                                <dd>{exploitation.kev_date_added.map(|date| date.to_string())}</dd>
                                <dt class="text-muted-foreground">{t!("finding.kev_due")}</dt>
                                <dd>{exploitation.kev_due_date.map(|date| date.to_string())}</dd>
                                <dt class="text-muted-foreground">{t!("finding.ransomware")}</dt>
                                <dd>{ransomware}</dd>
                            }
                        });
                        let euvd = exploitation.euvd_listed.then(|| {
                            view! {
                                <dt class="text-muted-foreground">{t!("finding.euvd_added")}</dt>
                                <dd>{exploitation.euvd_date_added.map(|date| date.to_string())}</dd>
                            }
                        });
                        let epss = exploitation.epss_score.map(|score| {
                            let percentile = exploitation.epss_percentile.map(percent).unwrap_or_default();
                            let date = exploitation.epss_date.map(|date| date.to_string()).unwrap_or_default();
                            view! {
                                <dt class="text-muted-foreground">{t!("finding.epss_score")}</dt>
                                <dd>
                                    {tf!(
                                        "finding.epss_value", score = format!("{score:.3}"), percentile = percentile, date = date
                                    )}
                                </dd>
                            }
                        });
                        view! { <dl class="grid gap-2 text-sm">{kev}{euvd}{epss}</dl> }.into_any()
                    } else {
                        view! { <p class="text-muted-foreground text-sm">{t!("finding.exploitation_none")}</p> }
                            .into_any()
                    };
                    let known_exploited_badge = known_exploited
                        .then(|| view! { <Badge variant=BadgeVariant::Destructive>{t!("project.known_exploited")}</Badge> });
                    view! {
                        <PageTitle text=finding.vulnerability_id.clone() />
                        <nav aria-label=t!("common.breadcrumb") class="text-muted-foreground text-sm wrap-anywhere">
                            <a class="hover:underline" href=format!("/organizations/{}", page.organization_slug)>
                                {page.organization_slug.clone()}
                            </a>
                            " / "
                            <a
                                class="hover:underline"
                                href=format!("/organizations/{}/projects/{}", page.organization_slug, page.project_slug)
                            >
                                {page.project_slug.clone()}
                            </a>
                            " / "
                            {(!finding.version.is_empty())
                                .then(|| {
                                    view! {
                                        <a
                                            class="hover:underline"
                                            href=format!(
                                                "/organizations/{}/projects/{}?{}",
                                                page.organization_slug,
                                                page.project_slug,
                                                version_query(&finding.version),
                                            )
                                        >
                                            {tf!("finding.project_version", version = finding.version.clone())}
                                        </a>
                                        " / "
                                    }
                                })}
                            <span aria-current="page">{finding.vulnerability_id.clone()}</span>
                        </nav>
                        <Heading
                            title=finding.vulnerability_id.clone()
                            subtitle=finding.summary.clone().unwrap_or_default()
                        >
                            <SeverityBadge severity=finding.severity />
                            {known_exploited_badge}
                            <StatusBadge status=finding.status />
                        </Heading>
                        // Every column is `minmax(0, ...)`, here and in the two nested grids: a column sized
                        // by its content would grow with the longest unbreakable string of an advisory (an
                        // address, a line of code) and the page would scroll sideways.
                        <div class="grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
                            <div class="grid grid-cols-1 content-start gap-6">
                                <Card>
                                    <CardHeader>
                                        <CardTitle>{t!("finding.details")}</CardTitle>
                                        <CardDescription>
                                            {page
                                                .published
                                                .map(|date| format!("{} · ", tf!("finding.published", date = format_date(date))))}
                                            {tf!("finding.modified", date = format_date(page.modified))}
                                        </CardDescription>
                                    </CardHeader>
                                    <CardContent>{details}</CardContent>
                                </Card>
                                <Card>
                                    <CardHeader>
                                        <CardTitle>{t!("finding.exploitation")}</CardTitle>
                                    </CardHeader>
                                    <CardContent>
                                        <div class="grid gap-3">
                                        {exploitation_body}
                                        <p class="flex flex-wrap gap-x-4 text-sm">
                                            <a
                                                class="text-primary underline underline-offset-4"
                                                href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                                                rel="noreferrer"
                                            >
                                                {t!("finding.kev_link")}
                                            </a>
                                            <a
                                                class="text-primary underline underline-offset-4"
                                                href="https://euvd.enisa.europa.eu"
                                                rel="noreferrer"
                                            >
                                                {t!("finding.euvd_link")}
                                            </a>
                                            <a
                                                class="text-primary underline underline-offset-4"
                                                href="https://www.first.org/epss/"
                                                rel="noreferrer"
                                            >
                                                {t!("finding.epss_link")}
                                            </a>
                                        </p>
                                        </div>
                                    </CardContent>
                                </Card>
                                <Card>
                                    <CardHeader>
                                        <CardTitle>{t!("finding.history")}</CardTitle>
                                    </CardHeader>
                                    <CardContent>
                                        <ol class="grid gap-2 text-sm">
                                            {page
                                                .events
                                                .clone()
                                                .into_iter()
                                                .map(|event| {
                                                    // The reason of an inherited finding is the version it comes from.
                                                    let (label, reason) = if event.kind == "inherited" {
                                                        let label = match event.reason.as_deref().unwrap_or_default() {
                                                            "" => t!("finding.event_inherited_unnamed").to_owned(),
                                                            version => tf!("finding.event_inherited", version = version),
                                                        };
                                                        (label, None)
                                                    } else {
                                                        (event_label(&event.kind).to_owned(), event.reason.clone())
                                                    };
                                                    view! {
                                                        <li>
                                                            <span class="font-medium">{label}</span>
                                                            <span class="text-muted-foreground">
                                                                " · " {format_time(event.created_at)}
                                                                {changed_by(event.actor.clone(), event.token.clone()).map(|by| format!(" · {by}"))}
                                                                {event
                                                                    .justification
                                                                    .as_deref()
                                                                    .map(|value| format!(" · {}", justification_label(value)))}
                                                            </span>
                                                            {reason
                                                                .map(|reason| view! { <p class="mt-1 whitespace-pre-wrap wrap-anywhere">{reason}</p> })}
                                                        </li>
                                                    }
                                                })
                                                .collect_view()}
                                        </ol>
                                    </CardContent>
                                </Card>
                                {triage}
                            </div>
                            <div class="grid grid-cols-1 content-start gap-6">
                                <Card>
                                    <CardHeader>
                                        <CardTitle>{t!("finding.component")}</CardTitle>
                                    </CardHeader>
                                    <CardContent>
                                        // Labels take the width of the longest one; values take the rest and
                                        // wrap inside it, however long (package URLs, CVSS vectors).
                                        <dl class="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
                                            <dt class="text-muted-foreground">{t!("finding.package")}</dt>
                                            <dd class="font-medium wrap-anywhere">{finding.component_name.clone()}</dd>
                                            <dt class="text-muted-foreground">{t!("finding.version")}</dt>
                                            <dd class=format!("{MONO} wrap-anywhere")>
                                                {finding.component_version.clone().unwrap_or_default()}
                                            </dd>
                                            <dt class="text-muted-foreground">{t!("finding.license")}</dt>
                                            <dd class="wrap-anywhere">
                                                {match finding.license.clone() {
                                                    Some(license) => license.into_any(),
                                                    None => view! {
                                                        <span class="text-muted-foreground">{t!("finding.unknown_license")}</span>
                                                    }
                                                        .into_any(),
                                                }}
                                            </dd>
                                            <dt class="text-muted-foreground">{t!("finding.fixed_in")}</dt>
                                            <dd class="wrap-anywhere">
                                                {if page.fixed_versions.is_empty() {
                                                    t!("finding.no_fixed_version").to_owned()
                                                } else {
                                                    page.fixed_versions.join(", ")
                                                }}
                                            </dd>
                                            <dt class="text-muted-foreground">{t!("finding.package_url")}</dt>
                                            <dd class=format!("{MONO} break-all")>{finding.purl.clone()}</dd>
                                            {cvss}
                                            {ignored}
                                        </dl>
                                    </CardContent>
                                </Card>
                                {(finding.status != Status::Fixed).then(|| view! {
                                    <Card>
                                        <CardHeader>
                                            <CardTitle>{t!("finding.introduced_via")}</CardTitle>
                                            <CardDescription>{t!("finding.introduced_via_description")}</CardDescription>
                                        </CardHeader>
                                        <CardContent>{dependency_paths(page.dependency_paths.clone())}</CardContent>
                                    </Card>
                                })}
                                <Card>
                                    <CardHeader>
                                        <CardTitle>{t!("finding.aliases")}</CardTitle>
                                    </CardHeader>
                                    <CardContent>
                                        <ul class="flex flex-wrap gap-2">
                                            {finding
                                                .aliases
                                                .clone()
                                                .into_iter()
                                                .map(|alias| view! { <li><Badge variant=BadgeVariant::Outline>{alias}</Badge></li> })
                                                .collect_view()}
                                            {finding
                                                .exploitation
                                                .euvd_id
                                                .clone()
                                                .filter(|_| finding.exploitation.euvd_listed)
                                                .map(|id| {
                                                    let badge = view! { <Badge variant=BadgeVariant::Outline>{id}</Badge> };
                                                    let content = match finding.exploitation.euvd_address() {
                                                        Some(address) => view! {
                                                            <a href=address rel="noreferrer">{badge}</a>
                                                        }
                                                            .into_any(),
                                                        None => badge.into_any(),
                                                    };
                                                    view! { <li>{content}</li> }
                                                })}
                                            <li>
                                                <a
                                                    class="text-primary text-sm underline underline-offset-4"
                                                    href=format!("https://osv.dev/vulnerability/{}", finding.vulnerability_id)
                                                    rel="noreferrer"
                                                >
                                                    {t!("finding.view_on_osv")}
                                                </a>
                                            </li>
                                        </ul>
                                    </CardContent>
                                </Card>
                                {(page.versions.len() > 1)
                                    .then(|| {
                                        view! {
                                            <FindingVersions
                                                organization=page.organization_slug.clone()
                                                project=page.project_slug.clone()
                                                versions=page.versions.clone()
                                            />
                                        }
                                    })}
                                <Card>
                                    <CardHeader>
                                        <CardTitle>{t!("finding.also_affected")}</CardTitle>
                                        <CardDescription>{t!("finding.also_affected_description")}</CardDescription>
                                    </CardHeader>
                                    <CardContent>
                                        {if page.affected_components.is_empty() {
                                            view! { <p class="text-muted-foreground text-sm">{t!("finding.no_other_component")}</p> }.into_any()
                                        } else {
                                            view! {
                                                <ul class="grid gap-2 text-sm">
                                                    {page
                                                        .affected_components
                                                        .clone()
                                                        .into_iter()
                                                        .map(|component| {
                                                            view! {
                                                                <li class="wrap-anywhere">
                                                                    <a class="underline-offset-4 hover:underline" href=format!("/findings/{}", component.finding_id)>
                                                                        {component.organization_slug.clone()} "/" {component.project_slug.clone()}
                                                                        {(!component.version.is_empty())
                                                                            .then(|| format!(" · {}", tf!("finding.project_version", version = component.version.clone())))}
                                                                    </a>
                                                                    <span class="text-muted-foreground block font-mono text-xs break-all">
                                                                        {component.purl.clone()}
                                                                    </span>
                                                                    <StatusBadge status=component.status />
                                                                </li>
                                                            }
                                                        })
                                                        .collect_view()}
                                                </ul>
                                            }
                                                .into_any()
                                        }}
                                    </CardContent>
                                </Card>
                                <Card>
                                    <CardHeader>
                                        <CardTitle>{t!("finding.references")}</CardTitle>
                                    </CardHeader>
                                    <CardContent>
                                        <ul class="grid gap-1 text-sm">
                                            {page
                                                .references
                                                .clone()
                                                .into_iter()
                                                .map(|reference| {
                                                    // The address comes from the advisory: it is a link only
                                                    // when it is a web address, and plain text otherwise.
                                                    let address = match reference.target() {
                                                        Some(target) => view! {
                                                            <a
                                                                class="text-primary underline underline-offset-4"
                                                                href=target.to_owned()
                                                                rel="noopener noreferrer nofollow"
                                                            >
                                                                {reference.url.clone()}
                                                            </a>
                                                        }
                                                            .into_any(),
                                                        None => reference.url.clone().into_any(),
                                                    };
                                                    view! {
                                                        <li class="break-all">
                                                            {address}
                                                            <span class="text-muted-foreground text-xs">" " {reference.kind.to_lowercase()}</span>
                                                        </li>
                                                    }
                                                })
                                                .collect_view()}
                                        </ul>
                                    </CardContent>
                                </Card>
                            </div>
                        </div>
                    }
                }}
            />
        </Page>
    }
}

/// Every version of a finding's project with its status for the vulnerability, each linking to
/// its finding, or to the version when it is not affected.
#[component]
fn FindingVersions(
    organization: String,
    project: String,
    versions: Vec<VersionFinding>,
) -> impl IntoView {
    let items = versions
        .into_iter()
        .map(|version| {
            let href = match version.finding_id {
                Some(id) => format!("/findings/{id}"),
                None => format!(
                    "/organizations/{organization}/projects/{project}?{}",
                    version_query(&version.name)
                ),
            };
            let mut notes = Vec::new();
            if version.latest {
                notes.push(t!("finding.version_latest"));
            }
            if !version.active {
                notes.push(t!("finding.version_inactive"));
            }
            if version.current {
                notes.push(t!("finding.version_current"));
            }
            let status = match version.status {
                Some(status) => view! { <StatusBadge status /> }.into_any(),
                None => view! { <Badge variant=BadgeVariant::Muted>{t!("finding.not_affected")}</Badge> }.into_any(),
            };
            view! {
                <li class="flex flex-wrap items-center gap-2 wrap-anywhere">
                    {if version.current {
                        view! { <span class="font-medium" aria-current="page">{version_label(&version.name)}</span> }.into_any()
                    } else {
                        view! {
                            <a class="underline-offset-4 hover:underline" href=href>
                                {version_label(&version.name)}
                            </a>
                        }
                            .into_any()
                    }}
                    {status}
                    {(!notes.is_empty()).then(|| view! { <span class="text-muted-foreground text-xs">{notes.join(", ")}</span> })}
                </li>
            }
        })
        .collect_view();
    view! {
        <Card>
            <CardHeader>
                <CardTitle>{t!("finding.versions_title")}</CardTitle>
                <CardDescription>{t!("finding.versions_description")}</CardDescription>
            </CardHeader>
            <CardContent>
                <ul class="grid gap-2 text-sm">{items}</ul>
            </CardContent>
        </Card>
    }
}

#[component]
pub fn SearchPage() -> impl IntoView {
    let query = use_query_map();
    let text = move || query.read().get("query").unwrap_or_default();
    let license = move || query.read().get("license").unwrap_or_default();
    let inactive = move || {
        query
            .read()
            .get("inactive")
            .is_some_and(|value| value == "1")
    };
    let results = Resource::new(
        move || (text(), license(), inactive()),
        |(text, license, inactive)| search_components(text, license, inactive),
    );
    view! {
        <Page title=t!("search.title")>
            <Heading title=t!("search.heading") subtitle=t!("search.subtitle") />
            <form method="get" role="search" class="flex flex-wrap gap-2">
                <label for="search-query" class="sr-only">{t!("search.label")}</label>
                <input
                    id="search-query"
                    name="query"
                    type="search"
                    class=format!("{INPUT} max-w-md")
                    value=text
                    placeholder="openssl 3."
                />
                <label for="search-license" class="sr-only">{t!("search.license_label")}</label>
                <input
                    id="search-license"
                    name="license"
                    type="search"
                    class=format!("{INPUT} max-w-48")
                    value=license
                    placeholder="GPL"
                />
                <label class="flex items-center gap-2 text-sm">
                    <input type="checkbox" name="inactive" value="1" checked=inactive />
                    {t!("search.include_inactive")}
                </label>
                <Button>{t!("search.submit")}</Button>
            </form>
            <Loaded
                resource=results
                render={move |results: Vec<ComponentMatch>| {
                    if text().trim().is_empty() && license().trim().is_empty() {
                        return ().into_any();
                    }
                    if results.is_empty() {
                        return view! { <Empty title=t!("search.empty_title")>{t!("search.empty_text")}</Empty> }.into_any();
                    }
                    let count = results.len();
                    view! {
                        <Table caption=tp!("search.caption", count)>
                            <thead>
                                <tr class=TABLE_HEAD_ROW>
                                    <th scope="col" class=TABLE_HEAD>{t!("search.component")}</th>
                                    <th scope="col" class=TABLE_HEAD>{t!("search.version")}</th>
                                    <th scope="col" class=TABLE_HEAD>{t!("search.license")}</th>
                                    <th scope="col" class=TABLE_HEAD>{t!("search.project")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                {results
                                    .into_iter()
                                    .map(|component| {
                                        view! {
                                            <tr class=TABLE_ROW>
                                                <th scope="row" class=format!("{TABLE_CELL} text-left font-medium")>
                                                    {component.name}
                                                    <span class="text-muted-foreground block font-mono text-xs font-normal break-all">
                                                        {component.purl}
                                                    </span>
                                                </th>
                                                <td class=TABLE_CELL>{component.version.unwrap_or_default()}</td>
                                                <td class=format!("{TABLE_CELL} break-words")>
                                                    {match component.license {
                                                        Some(license) => license.into_any(),
                                                        None => view! {
                                                            <span class="text-muted-foreground">{t!("search.unknown_license")}</span>
                                                        }
                                                            .into_any(),
                                                    }}
                                                </td>
                                                <td class=TABLE_CELL>
                                                    <a
                                                        class="underline-offset-4 hover:underline"
                                                        href=format!(
                                                            "/organizations/{}/projects/{}?{}",
                                                            component.organization_slug,
                                                            component.project_slug,
                                                            version_query(&component.project_version),
                                                        )
                                                    >
                                                        {component.organization_slug.clone()} "/" {component.project_slug.clone()}
                                                    </a>
                                                    {(!component.project_version.is_empty())
                                                        .then(|| {
                                                            view! {
                                                                <span class="text-muted-foreground block text-xs">
                                                                    {tf!("finding.project_version", version = component.project_version.clone())}
                                                                    {(!component.project_version_active).then(|| format!(" · {}", t!("search.inactive")))}
                                                                </span>
                                                            }
                                                        })}
                                                </td>
                                            </tr>
                                        }
                                    })
                                    .collect_view()}
                            </tbody>
                        </Table>
                    }
                        .into_any()
                }}
            />
        </Page>
    }
}

/// An upload's format and version: SPDX versions are stored as SPDX documents spell them
/// (`SPDX-2.3`), CycloneDX versions bare (`1.6`).
pub(crate) fn sbom_format(specification_version: &str) -> String {
    match specification_version.strip_prefix("SPDX-") {
        Some(version) => format!("SPDX {version}"),
        None => format!("CycloneDX {specification_version}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component(name: &str, version: &str) -> DependencyComponent {
        DependencyComponent {
            purl: format!("pkg:npm/{name}@{version}"),
            name: name.to_owned(),
            version: Some(version.to_owned()),
        }
    }

    #[test]
    fn labels_are_names_unless_versions_tell_them_apart() {
        assert_eq!(
            introduced_via_labels(&[component("bar", "1.0.0"), component("foo", "2.0.0")]),
            ["bar", "foo"]
        );
        assert_eq!(
            introduced_via_labels(&[
                component("bar", "1.0.0"),
                component("foo", "1.0.0"),
                component("foo", "2.0.0"),
            ]),
            ["bar", "foo 1.0.0", "foo 2.0.0"]
        );
    }

    #[test]
    fn a_component_title_names_everything_its_cell_may_cut() {
        assert_eq!(
            component_title("org.example/core", Some("2.14.1"), "maven"),
            "org.example/core 2.14.1 · maven"
        );
        assert_eq!(component_title("left-pad", None, "npm"), "left-pad · npm");
    }

    #[test]
    fn the_ecosystem_asked_for_is_offered_even_when_the_version_has_none() {
        let found = ["npm".to_owned(), "pypi".to_owned()];
        assert_eq!(ecosystem_options(&found, None), ["npm", "pypi"]);
        assert_eq!(ecosystem_options(&found, Some("pypi")), ["npm", "pypi"]);
        assert_eq!(
            ecosystem_options(&found, Some("cargo")),
            ["npm", "pypi", "cargo"]
        );
    }

    fn row(status: Status, via: Vec<DependencyComponent>) -> FindingRow {
        FindingRow {
            id: 1,
            version: String::new(),
            component_name: "lodash".to_owned(),
            component_version: Some("4.17.20".to_owned()),
            license: None,
            ecosystem: "npm".to_owned(),
            purl: "pkg:npm/lodash@4.17.20".to_owned(),
            vulnerability_id: "GHSA-35jh-r3h4-6jhm".to_owned(),
            aliases: Vec::new(),
            summary: None,
            severity: Severity::High,
            cvss_score: None,
            status,
            first_seen_at: chrono::DateTime::UNIX_EPOCH.fixed_offset(),
            fixed_at: None,
            ignore_reason: None,
            ignore_expires_at: None,
            ignore_justification: None,
            exploitation: crate::model::Exploitation::default(),
            introduced_via: via,
        }
    }

    #[test]
    fn the_via_column_follows_the_rows() {
        assert!(!shows_via(&[]));
        assert!(!shows_via(&[row(Status::Open, Vec::new())]));
        assert!(shows_via(&[
            row(Status::Open, Vec::new()),
            row(Status::Ignored, vec![component("express", "4.0.0")]),
        ]));
    }

    #[test]
    fn a_name_gives_its_namespace_apart() {
        assert_eq!(
            split_namespace("org.apache.logging.log4j/log4j-core"),
            ("org.apache.logging.log4j", "/log4j-core")
        );
        assert_eq!(
            split_namespace("github.com/gin-gonic/gin"),
            ("github.com/gin-gonic", "/gin")
        );
        assert_eq!(split_namespace("@types/node"), ("@types", "/node"));
        assert_eq!(split_namespace("lodash"), ("", "lodash"));
    }

    #[test]
    fn a_name_is_listed_once() {
        // The same package with different qualifiers has the same name and version.
        let mut qualified = component("foo", "1.0.0");
        qualified.purl.push_str("?arch=x86_64");
        assert_eq!(
            introduced_via_labels(&[component("foo", "1.0.0"), qualified]),
            ["foo"]
        );
    }
}
