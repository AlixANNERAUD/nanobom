# CRA reporting

Reporting candidates under Article 14 of the Cyber Resilience Act: settings, states, deadlines,
reminders and the pre-filled reports. For the reasons behind these rules, see
[CRA reporting](../explanation/cra-reporting.md); for the steps, see
[Report actively exploited vulnerabilities](../how-to/cra-reporting.md).

## Pages

| Page | Shows |
| --- | --- |
| `/organizations/{organization}/reporting` | Whether reporting is on, and the candidates: undecided first, then confirmed, then dismissed, each by nearest deadline |
| `/organizations/{organization}/reporting/{candidate}` | One candidate: state, times, deadlines, evidence of exploitation, findings, decision forms, reports to copy and history |

The organization page links to the reporting page. Every role sees both pages; the forms depend
on the [permissions](#permissions).

## Setting

| Setting | Default | Changed by |
| --- | --- | --- |
| Reporting on or off, per organization | Off | Owners and administrators, with **Turn reporting on** or **Turn reporting off** on the reporting page |

Turning reporting on detects candidates at once, from the findings of the latest runs. Turning
it off stops detection and reminders, and keeps the candidates and their history.

## Detection

nanobom detects candidates after each run, and when an organization turns reporting on. A
project and a vulnerability make a candidate when:

| Condition | Rule |
| --- | --- |
| Actively exploited | A CVE of the vulnerability (its identifier or an alias) is in the CISA KEV catalog or in the ENISA EUVD list of exploited vulnerabilities |
| Affects the product | A finding of it is `open`, or `ignored` without a justification, in an active version of the project |

The candidate is named by the smallest CVE that KEV or the EUVD lists. There is at most one
candidate for each project and CVE. A candidate is never deleted while its project exists.

## States

| State | Shown as | Deadlines | Next states |
| --- | --- | --- | --- |
| `candidate` | To decide | Provisional, from the detection time | `confirmed`, `dismissed` |
| `confirmed` | Confirmed | From the time of awareness | `dismissed` |
| `dismissed` | Dismissed | None | `candidate` (reopen) |

## Deadlines

| Step | API name | Due | Reminder sent |
| --- | --- | --- | --- |
| Early warning | `early_warning` | 24 hours after the start | 6 hours before |
| Vulnerability notification | `notification` | 72 hours after the start | 24 hours before |
| Final report | `final_report` | 14 days after a corrective or mitigating measure is available; unknown until recorded | 3 days before |

The start is the time of awareness of a confirmed candidate, or the detection time of an
undecided one (`provisional`). A deadline is overdue when it passed and the report is not
recorded as sent.

## Actions

| Action | From state | Fields | Result |
| --- | --- | --- | --- |
| Confirm | `candidate` | Time of awareness (empty: the detection time; not in the future), reason (optional) | `confirmed` |
| Dismiss | `candidate`, `confirmed` | Reason (required) | `dismissed`; the times and reports stay |
| Reopen | `dismissed` | Reason (required) | `candidate` |
| Change the time of awareness | `confirmed` | Time (not in the future), reason (required) | The deadlines move |
| Record the measure | `confirmed` | Time the measure became available (not in the future), note (optional) | The final report's deadline is set |
| Record a report | `confirmed` | Report, time sent (not in the future), note (optional), for example the reference on the platform | The report shows as sent; recording it again replaces the time |

Times are entered in UTC. Reasons and notes are at most 2000 characters. Every action adds an
event to the history, with its author, its time and its reason or note:

| Event | Written when |
| --- | --- |
| `detected` | nanobom creates the candidate |
| `confirmed` | A member confirms it; the event holds the time of awareness |
| `dismissed` | A member dismisses it |
| `reopened` | A member reopens it |
| `awareness_changed` | A member changes the time of awareness |
| `measure_recorded` | A member records the corrective or mitigating measure |
| `report_recorded` | A member records a report as sent |

## Permissions

| Permission | Viewer | Member | Admin | Owner |
| --- | :---: | :---: | :---: | :---: |
| See the reporting page and the candidates | ✓ | ✓ | ✓ | ✓ |
| Confirm, dismiss and reopen candidates; record times and reports | | ✓ | ✓ | ✓ |
| Turn reporting on or off | | | ✓ | ✓ |

A read token sees the candidates of its organization through the [read API](read-api.md#reporting-candidates);
a project token sees those of its project only.

## Reports to copy

The candidate page shows the text of the three reports, in the language of the page (English or
French). Each line is a field of Article 14(2); nanobom fills what it knows and writes
`to complete` for the rest:

| Report | Fields that nanobom fills | Fields to complete |
| --- | --- | --- |
| Early warning | Product, vulnerability (identifier and summary), time of awareness, evidence of active exploitation | Member States where the product is made available |
| Vulnerability notification | Product, vulnerability, affected components and versions, corrective or mitigating measures taken (once recorded) | General nature of the exploit and of the vulnerability, measures that users can take, sensitivity of the information |
| Final report | Product, description of the vulnerability, severity (highest CVSS base score), malicious actor (when CISA KEV lists ransomware use), security update (once recorded) | The fields that nanobom leaves empty |

The texts are computed when the page is read, so they follow the latest data. nanobom sends
nothing to the single reporting platform.

## Reminders

When reporting is on, nanobom sends a [`reports.due`](webhooks.md#reportsdue) message to every
webhook and email destination of the organization, whatever its filters:

- after a run, for the candidates that detection created;
- every five minutes, for each report whose deadline is less than its reminder lead away, or
  passed, and not recorded as sent.

Each report of a candidate is reminded once, also when the organization has no destination yet,
so a destination added later does not replay old reminders. Dismissed candidates and a final
report without a recorded measure are not reminded.
