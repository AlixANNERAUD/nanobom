//! Reporting under the EU Cyber Resilience Act (Article 14): the candidates of an organization,
//! and the page of one candidate with its deadlines, decisions, history and the pre-filled text
//! of its reports. Every control is a plain form; the domain checks each action again.

use leptos::prelude::*;
use leptos_router::hooks::use_params_map;

use crate::{
    components::{
        Empty, Heading, Loaded, Page, PageTitle, StatusBadge, action, format_time, ui::*,
    },
    functions::{
        ChangeReportingAwareness, ConfirmReportingCandidate, DismissReportingCandidate,
        RecordReportingMeasure, RecordReportingReport, ReopenReportingCandidate, SetReporting,
        load_reporting, load_reporting_candidate,
    },
    model::{ReportingCandidateData, ReportingCandidateRow, ReportingData, ReportingDeadline},
    t, tf, tp,
};

fn state_label(state: &str) -> String {
    match state {
        "confirmed" => t!("reporting.states.confirmed"),
        "dismissed" => t!("reporting.states.dismissed"),
        _ => t!("reporting.states.candidate"),
    }
    .to_owned()
}

fn step_label(step: &str) -> String {
    match step {
        "early_warning" => t!("reporting.steps.early_warning"),
        "notification" => t!("reporting.steps.notification"),
        _ => t!("reporting.steps.final_report"),
    }
    .to_owned()
}

fn event_label(kind: &str) -> String {
    match kind {
        "confirmed" => t!("reporting.events.confirmed"),
        "dismissed" => t!("reporting.events.dismissed"),
        "reopened" => t!("reporting.events.reopened"),
        "awareness_changed" => t!("reporting.events.awareness_changed"),
        "measure_recorded" => t!("reporting.events.measure_recorded"),
        "report_recorded" => t!("reporting.events.report_recorded"),
        _ => t!("reporting.events.detected"),
    }
    .to_owned()
}

/// A deadline in words: sent, due, overdue or unknown.
fn deadline_text(deadline: &ReportingDeadline) -> String {
    let text = match (deadline.sent_at, deadline.due_at) {
        (Some(sent_at), _) => tf!("reporting.sent", time = format_time(sent_at)),
        (None, None) => t!("reporting.no_deadline").to_owned(),
        (None, Some(due_at)) if deadline.overdue => {
            tf!("reporting.overdue", time = format_time(due_at))
        }
        (None, Some(due_at)) => tf!("reporting.due", time = format_time(due_at)),
    };
    if deadline.provisional && deadline.sent_at.is_none() && deadline.due_at.is_some() {
        format!("{text} ({})", t!("reporting.provisional"))
    } else {
        text
    }
}

fn deadline_variant(deadline: &ReportingDeadline) -> BadgeVariant {
    if deadline.sent_at.is_some() || deadline.due_at.is_none() {
        BadgeVariant::Muted
    } else if deadline.overdue {
        BadgeVariant::Destructive
    } else {
        BadgeVariant::Outline
    }
}

#[component]
fn Deadlines(candidate: ReportingCandidateRow) -> impl IntoView {
    if candidate.deadlines.is_empty() {
        return view! { <span class="text-muted-foreground">{t!("reporting.no_deadlines")}</span> }
            .into_any();
    }
    view! {
        <ul class="grid gap-1">
            {candidate
                .deadlines
                .into_iter()
                .map(|deadline| {
                    let variant = deadline_variant(&deadline);
                    view! {
                        <li class="flex flex-wrap items-center gap-2">
                            <span>{step_label(&deadline.step)}</span>
                            <Badge variant>{deadline_text(&deadline)}</Badge>
                        </li>
                    }
                })
                .collect_view()}
        </ul>
    }
    .into_any()
}

#[component]
fn ReportingSwitch(page: ReportingData) -> impl IntoView {
    let (enabled, label) = if page.enabled {
        ("false", t!("reporting.turn_off"))
    } else {
        ("true", t!("reporting.turn_on"))
    };
    view! {
        <form method="post" action={action::<SetReporting>()}>
            <input type="hidden" name="organization" value=page.organization_slug.clone() />
            <input type="hidden" name="enabled" value=enabled />
            <Button variant=ButtonVariant::Secondary>{label}</Button>
        </form>
    }
}

#[component]
pub fn ReportingPage() -> impl IntoView {
    let params = use_params_map();
    let organization = move || params.read().get("organization").unwrap_or_default();
    let page = Resource::new(organization, load_reporting);
    view! {
        <Page title=t!("reporting.title")>
            <Loaded
                resource=page
                render={|page: ReportingData| {
                    let slug = page.organization_slug.clone();
                    let switch = page.can_configure.then({
                        let page = page.clone();
                        move || view! { <ReportingSwitch page /> }
                    });
                    let status = if page.enabled {
                        t!("reporting.enabled")
                    } else {
                        t!("reporting.disabled")
                    };
                    let candidates = if page.candidates.is_empty() {
                        view! {
                            <Empty title=t!("reporting.empty")>
                                <p>{t!("reporting.empty_hint")}</p>
                            </Empty>
                        }
                        .into_any()
                    } else {
                        view! {
                            <Table caption=t!("reporting.title")>
                                <thead>
                                    <tr class=TABLE_HEAD_ROW>
                                        <th class=TABLE_HEAD>{t!("reporting.vulnerability")}</th>
                                        <th class=TABLE_HEAD>{t!("reporting.product")}</th>
                                        <th class=TABLE_HEAD>{t!("reporting.state")}</th>
                                        <th class=TABLE_HEAD>{t!("reporting.deadlines")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {page
                                        .candidates
                                        .into_iter()
                                        .map(|candidate| {
                                            let href = format!("/organizations/{slug}/reporting/{}", candidate.id);
                                            view! {
                                                <tr class=TABLE_ROW>
                                                    <td class=format!("{TABLE_CELL} {MONO}")>
                                                        <a class="underline-offset-4 hover:underline" href=href>
                                                            {candidate.vulnerability_id.clone()}
                                                        </a>
                                                    </td>
                                                    <td class=TABLE_CELL>{candidate.project_name.clone()}</td>
                                                    <td class=TABLE_CELL>{state_label(&candidate.state)}</td>
                                                    <td class=TABLE_CELL><Deadlines candidate /></td>
                                                </tr>
                                            }
                                        })
                                        .collect_view()}
                                </tbody>
                            </Table>
                        }
                        .into_any()
                    };
                    view! {
                        <PageTitle text=t!("reporting.title") />
                        <Heading title=t!("reporting.title") subtitle=page.organization_name.clone()>
                            {switch}
                        </Heading>
                        <Alert>
                            <p>{status}</p>
                            <p>{t!("reporting.introduction")}</p>
                        </Alert>
                        {candidates}
                    }
                }}
            />
        </Page>
    }
}

/// A `datetime-local` field in UTC.
#[component]
fn TimeField(
    #[prop(into)] label: String,
    /// The current time, in the hint.
    #[prop(into)]
    now: String,
    #[prop(into)] id: String,
    #[prop(into)] name: String,
    #[prop(optional)] required: bool,
) -> impl IntoView {
    view! {
        <Field label input_id=id.clone() hint=tf!("reporting.utc_hint", now = now)>
            <input id=id name=name type="datetime-local" class=format!("{INPUT} w-fit") required=required />
        </Field>
    }
}

/// A reason or a note.
#[component]
fn TextField(
    #[prop(into)] label: String,
    #[prop(into)] id: String,
    #[prop(into)] name: String,
    #[prop(optional)] required: bool,
) -> impl IntoView {
    view! {
        <Field label input_id=id.clone()>
            <textarea id=id name=name class=TEXTAREA required=required></textarea>
        </Field>
    }
}

/// The forms that fit the candidate's state.
#[component]
fn Decisions(page: ReportingCandidateData) -> impl IntoView {
    let candidate = page.candidate.id.to_string();
    let now = format_time(page.now);
    let dismiss = view! {
        <form method="post" action={action::<DismissReportingCandidate>()} class="grid gap-4">
            <input type="hidden" name="candidate" value=candidate.clone() />
            <TextField label=t!("reporting.dismiss_reason") id="dismiss-reason" name="reason" required=true />
            <div><Button variant=ButtonVariant::Secondary>{t!("reporting.dismiss")}</Button></div>
        </form>
    };
    match page.candidate.state.as_str() {
        "candidate" => view! {
            <form method="post" action={action::<ConfirmReportingCandidate>()} class="grid gap-4">
                <input type="hidden" name="candidate" value=candidate.clone() />
                <TimeField now=now.clone() label=t!("reporting.aware_at") id="confirm-aware-at" name="aware_at" />
                <p class="text-muted-foreground text-sm">{t!("reporting.aware_at_hint")}</p>
                <TextField label=t!("reporting.reason_optional") id="confirm-reason" name="reason" />
                <div><Button>{t!("reporting.confirm")}</Button></div>
            </form>
            {dismiss}
        }
        .into_any(),
        "confirmed" => view! {
            <form method="post" action={action::<RecordReportingReport>()} class="grid gap-4">
                <input type="hidden" name="candidate" value=candidate.clone() />
                <Field label=t!("reporting.report") input_id="report-step">
                    <select id="report-step" name="step" class=format!("{SELECT} w-fit")>
                        {["early_warning", "notification", "final_report"]
                            .into_iter()
                            .map(|step| view! { <option value=step>{step_label(step)}</option> })
                            .collect_view()}
                    </select>
                </Field>
                <TimeField now=now.clone() label=t!("reporting.sent_at") id="report-sent-at" name="sent_at" required=true />
                <TextField label=t!("reporting.note") id="report-note" name="note" />
                <div><Button>{t!("reporting.record_report")}</Button></div>
            </form>
            <form method="post" action={action::<RecordReportingMeasure>()} class="grid gap-4">
                <input type="hidden" name="candidate" value=candidate.clone() />
                <TimeField now=now.clone() label=t!("reporting.measure_at") id="measure-at" name="available_at" required=true />
                <TextField label=t!("reporting.note") id="measure-note" name="note" />
                <div><Button variant=ButtonVariant::Secondary>{t!("reporting.record_measure")}</Button></div>
            </form>
            <form method="post" action={action::<ChangeReportingAwareness>()} class="grid gap-4">
                <input type="hidden" name="candidate" value=candidate.clone() />
                <TimeField now=now.clone() label=t!("reporting.aware_at") id="awareness-at" name="aware_at" required=true />
                <TextField label=t!("reporting.reason") id="awareness-reason" name="reason" required=true />
                <div><Button variant=ButtonVariant::Secondary>{t!("reporting.change_awareness")}</Button></div>
            </form>
            {dismiss}
        }
        .into_any(),
        _ => view! {
            <form method="post" action={action::<ReopenReportingCandidate>()} class="grid gap-4">
                <input type="hidden" name="candidate" value=candidate />
                <TextField label=t!("reporting.reason") id="reopen-reason" name="reason" required=true />
                <div><Button variant=ButtonVariant::Secondary>{t!("reporting.reopen")}</Button></div>
            </form>
        }
        .into_any(),
    }
}

#[component]
pub fn ReportingCandidatePage() -> impl IntoView {
    let params = use_params_map();
    let candidate = move || {
        params
            .read()
            .get("candidate")
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or_default()
    };
    let page = Resource::new(candidate, load_reporting_candidate);
    view! {
        <Page title=t!("reporting.candidate_title")>
            <Loaded
                resource=page
                render={|page: ReportingCandidateData| {
                    let candidate = page.candidate.clone();
                    let back = format!("/organizations/{}/reporting", page.organization_slug);
                    let decisions = page.can_manage.then({
                        let page = page.clone();
                        move || view! {
                            <Card>
                                <CardHeader><CardTitle>{t!("reporting.decisions")}</CardTitle></CardHeader>
                                <CardContent><div class="grid gap-8"><Decisions page /></div></CardContent>
                            </Card>
                        }
                    });
                    let evidence = page
                        .evidence
                        .iter()
                        .map(|evidence| {
                            let since = evidence.since.map(|since| tf!("reporting.since", date = since.to_string()));
                            let ransomware = evidence.ransomware.then(|| t!("reporting.ransomware"));
                            let source = match evidence.source.as_str() {
                                "euvd" => t!("reporting.sources.euvd"),
                                _ => t!("reporting.sources.kev"),
                            };
                            view! {
                                <li>
                                    {source} " · " <span class=MONO>{evidence.identifier.clone()}</span>
                                    {since.map(|since| format!(" · {since}"))}
                                    {ransomware.map(|text| format!(" · {text}"))}
                                </li>
                            }
                        })
                        .collect_view();
                    let findings = if page.findings.is_empty() {
                        view! { <p class="text-muted-foreground text-sm">{t!("reporting.no_findings")}</p> }.into_any()
                    } else {
                        view! {
                            <ul class="grid gap-1 text-sm">
                                {page.findings.iter().map(|finding| {
                                    let href = format!("/findings/{}", finding.finding_id);
                                    let version = (!finding.version.is_empty()).then(|| format!(" ({})", finding.version));
                                    view! {
                                        <li class="flex flex-wrap items-center gap-2">
                                            <a class=format!("{MONO} underline-offset-4 hover:underline break-all") href=href>
                                                {finding.purl.clone()}
                                            </a>
                                            {version}
                                            <StatusBadge status=finding.status />
                                        </li>
                                    }
                                }).collect_view()}
                            </ul>
                        }
                        .into_any()
                    };
                    let drafts = page
                        .drafts
                        .iter()
                        .map(|draft| {
                            let id = format!("draft-{}", draft.step);
                            let missing = tp!("reporting.missing_fields", draft.missing);
                            let text = draft.text.clone();
                            view! {
                                <Field label=step_label(&draft.step) input_id=id.clone() hint=missing>
                                    <textarea id=id class=format!("{TEXTAREA} {MONO} min-h-40") readonly>
                                        {text.clone()}
                                    </textarea>
                                </Field>
                            }
                        })
                        .collect_view();
                    let events = page
                        .events
                        .iter()
                        .map(|event| {
                            let mut line = event_label(&event.kind);
                            if let Some(step) = &event.step {
                                line = format!("{line}: {}", step_label(step));
                            }
                            if let Some(time) = event.occurred_at {
                                line = format!("{line} ({})", format_time(time));
                            }
                            let by = event.actor.clone().map(|actor| tf!("reporting.by", user = actor));
                            view! {
                                <li class="grid gap-0.5">
                                    <span class="text-muted-foreground text-xs">{format_time(event.created_at)}</span>
                                    <span>{line} {by.map(|by| format!(" {by}"))}</span>
                                    {event.reason.clone().map(|reason| view! { <span class="wrap-anywhere">{reason}</span> })}
                                </li>
                            }
                        })
                        .collect_view();
                    let aware = candidate
                        .aware_at
                        .map_or_else(|| t!("reporting.not_confirmed").to_owned(), format_time);
                    let measure = candidate
                        .measure_available_at
                        .map_or_else(|| t!("reporting.no_measure").to_owned(), format_time);
                    view! {
                        <PageTitle text=candidate.vulnerability_id.clone() />
                        <Heading title=candidate.vulnerability_id.clone() subtitle=candidate.project_name.clone()>
                            <LinkButton href=back variant=ButtonVariant::Outline>{t!("reporting.back")}</LinkButton>
                        </Heading>
                        {page.summary.clone().map(|summary| view! { <p>{summary}</p> })}
                        <Card>
                            <CardHeader><CardTitle>{t!("reporting.overview")}</CardTitle></CardHeader>
                            <CardContent>
                                <dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
                                    <dt class="text-muted-foreground">{t!("reporting.state")}</dt>
                                    <dd>{state_label(&candidate.state)}</dd>
                                    <dt class="text-muted-foreground">{t!("reporting.detected_at")}</dt>
                                    <dd>{format_time(candidate.detected_at)}</dd>
                                    <dt class="text-muted-foreground">{t!("reporting.aware_at")}</dt>
                                    <dd>{aware}</dd>
                                    <dt class="text-muted-foreground">{t!("reporting.measure_at")}</dt>
                                    <dd>{measure}</dd>
                                    <dt class="text-muted-foreground">{t!("reporting.deadlines")}</dt>
                                    <dd><Deadlines candidate=candidate.clone() /></dd>
                                    <dt class="text-muted-foreground">{t!("reporting.evidence")}</dt>
                                    <dd><ul>{evidence}</ul></dd>
                                </dl>
                            </CardContent>
                        </Card>
                        <Card>
                            <CardHeader><CardTitle>{t!("reporting.findings")}</CardTitle></CardHeader>
                            <CardContent>{findings}</CardContent>
                        </Card>
                        {decisions}
                        <Card>
                            <CardHeader>
                                <CardTitle>{t!("reporting.drafts")}</CardTitle>
                                <CardDescription>{t!("reporting.drafts_hint")}</CardDescription>
                            </CardHeader>
                            <CardContent><div class="grid gap-6">{drafts}</div></CardContent>
                        </Card>
                        <Card>
                            <CardHeader><CardTitle>{t!("reporting.history")}</CardTitle></CardHeader>
                            <CardContent><ul class="grid gap-3 text-sm">{events}</ul></CardContent>
                        </Card>
                    }
                }}
            />
        </Page>
    }
}
