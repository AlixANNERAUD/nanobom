# CRA reporting

Article 14 of the EU Cyber Resilience Act
([Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj)) applies from
11 September 2026. A manufacturer of a product with digital elements must notify each actively
exploited vulnerability in that product, through ENISA's single reporting platform:

| Report | Due |
| --- | --- |
| Early warning | 24 hours after the manufacturer becomes aware of the vulnerability |
| Vulnerability notification | 72 hours after the manufacturer becomes aware of it |
| Final report | 14 days after a corrective or mitigating measure is available |

nanobom finds the vulnerabilities that may call for a report, keeps the time of awareness, shows
the deadlines, prepares the text of each report and records what a person sent. It never submits
a report: a person decides and sends it. Article 14 also covers severe incidents; nanobom does
not track them.

## Candidates

A **reporting candidate** is one project and one vulnerability. nanobom treats a project as the
product. An organization turns reporting on in its reporting page; it is off by default, because
not every organization is a manufacturer. While it is on, nanobom creates a candidate after each
run for each project and vulnerability where both hold:

- **The vulnerability is actively exploited.** A CVE of the vulnerability is in CISA's Known
  Exploited Vulnerabilities catalog (KEV) or in the list of exploited vulnerabilities of ENISA's
  European Vulnerability Database (EUVD). This is the same rule as the `known exploited` flag of
  findings ([Prioritization](prioritization.md)).
- **The vulnerability affects the product.** A finding of it is open, or ignored without a
  justification, in an active [version](../reference/versions.md) of the project. An ignored
  finding with a justification (for example "vulnerable code not reachable") says that the
  product is not affected; an ignored finding without one is an accepted risk, and the product is
  still affected.

A version out of its [support period](../reference/versions.md#support-period) still counts:
Article 14 does not end with support. Make a version inactive to stop counting it.

A candidate is named by the smallest CVE that KEV or the EUVD lists. A GHSA record and a CVE
record of the same vulnerability, in several components and versions of the project, make one
candidate. A CVE that the EUVD lists before KEV keeps the same candidate when KEV lists it too.

A candidate stays when its findings are fixed or its version becomes inactive. The decision and
the dates are evidence that an authority may ask for later. Turning reporting off stops the
detection of new candidates and keeps the existing ones.

## Time of awareness

The deadlines of the early warning and of the notification count from the time when the
manufacturer became aware of the vulnerability. nanobom cannot know this time, so a member sets
it when confirming the candidate:

- **Undecided**: the deadlines count from the time nanobom detected the candidate. They are
  marked *provisional*, because the obligation may already run.
- **Confirmed**: the deadlines count from the time of awareness. It is the detection time by
  default. Set an earlier time when the organization knew before, for example from a security
  advisory. A later change needs a reason, and the history keeps both times.
- **Dismissed**: no report is due. The reason is mandatory. A dismissed candidate has no
  deadlines, and a member can reopen it with a reason.

The final report's deadline is unknown until a member records when a corrective or mitigating
measure became available.

## Reminders

When reporting is on, every webhook and email destination of the organization receives a
`reports.due` message for new candidates and for each report whose deadline is near, whatever its
minimum severity and its known exploited option: every candidate is actively exploited. Each
report of a candidate is reminded once. See [CRA reporting](../reference/cra-reporting.md) for
the lead times.

## Limits

- nanobom knows only the vulnerabilities of the SBOMs it receives, and only the exploitation that
  KEV and the EUVD report. Other sources of knowledge (a customer, a researcher, your own
  monitoring) start the obligation too: record them yourself as the time of awareness.
- The reports leave fields to complete that nanobom cannot know, such as the Member States where
  the product is available and the measures that users can take.
- Whether a product falls under the Cyber Resilience Act, and who the manufacturer is, are legal
  questions that nanobom does not answer.
