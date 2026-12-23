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
| Reporting on or off, per organization | Off | Admins and owners, with **Turn reporting on** or **Turn reporting off** on the reporting page |

Turning reporting on detects candidates at once, from the findings of the latest runs. Turning
it off stops detection and reminders, and keeps the candidates and their history.

## Detection

nanobom detects candidates after each run, and when an organization turns reporting on. A
project and a CVE make a candidate when:

| Condition | Rule |
| --- | --- |
| Evidence of active exploitation | The CISA KEV catalog or the ENISA EUVD list of exploited vulnerabilities names the CVE |
| Affects the product | A finding of a record that names the CVE (its identifier or an alias) is `open`, or `ignored` without a justification, in an active version of the project |

A vulnerability without a CVE makes no candidate. There is one candidate for each project and
exploited CVE, and a finding belongs to every candidate whose CVE its record names. A candidate
is never deleted while its project exists. The listing is nanobom's rule, not the legal test of
Article 3, point (42) ([explanation](../explanation/cra-reporting.md#actively-exploited)).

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
| Confirm | `candidate` | Time of awareness (empty: the time recorded before a dismissal, or else the detection time; not in the future), reason (required when the time is after the one that an empty field uses) | `confirmed` |
| Dismiss | `candidate`, `confirmed` | Reason (required) | `dismissed`; the times and reports stay |
| Reopen | `dismissed` | Reason (required) | `candidate`; a recorded time of awareness stays the start of the deadlines |
| Change the time of awareness | `confirmed` | Time (not in the future), reason (required) | The deadlines move |
| Record the measure | `confirmed` | Time the measure became available (not in the future), note (required when it replaces a recorded time) | The final report's deadline is set |
| Record a report | `confirmed` | Report, time sent (not in the future), note (required when it replaces a recorded time), for example the reference on the platform | The report shows as sent |

Times are entered in UTC; the form shows the current UTC time. nanobom records the times as
entered and does not check that they are plausible. Reasons and notes are at most 2000 characters. Every action adds an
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
`to complete` for the rest, followed in parentheses by a fact that helps, when it has one:

| Report | Fields that nanobom fills | Fields to complete (hint) |
| --- | --- | --- |
| Early warning | Product, vulnerability (identifier and summary), time of awareness (once recorded), evidence of active exploitation | Member States where the product is made available |
| Vulnerability notification | Product, vulnerability, affected components and versions, general nature of the exploit and of the vulnerability (summary and evidence, to extend) | Corrective or mitigating measures taken (when a measure became available), measures that users can take, sensitivity of the information |
| Final report | Product, description of the vulnerability | Severity and impact (highest CVSS base score), malicious actor (CISA KEV reports ransomware use), details of the security update (when a measure became available) |

The texts are computed when the page is read, so they follow the latest data. nanobom sends
nothing to the single reporting platform.

## Reminders

When reporting is on, nanobom sends [`reports.due`](webhooks.md#reportsdue) messages to the
organization's webhook and email recipients. It prepares them after each run and every five
minutes:

- each undecided candidate is announced once, also the candidates found when reporting was
  turned on;
- each report is reminded when its deadline is less than its reminder lead away, or passed, and
  the report is not recorded as sent.

Announcements and reminders are marked as sent also when the organization has no destination
yet, so a destination added later does not replay them. A reminder is sent once, unless a change
moves its deadline later: the new deadline is reminded again. Dismissed candidates and a final
report without a recorded measure are not reminded.
