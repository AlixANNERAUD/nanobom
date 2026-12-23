# CRA reporting

Article 14 of the EU Cyber Resilience Act
([Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj)) applies from
11 September 2026 (Article 71(2)). It also applies to products with digital elements placed on
the market before 11 December 2027, the date from which most of the Regulation applies
(Article 69(3)).

A manufacturer must notify each actively exploited vulnerability in its product, at the same
time to the CSIRT designated as coordinator and to ENISA, through the single reporting platform
that ENISA operates (Articles 14(1) and 16(1)). Article 14(2) sets three reports:

| Report | Due |
| --- | --- |
| Early warning | Without undue delay, and in any event within 24 hours of the manufacturer becoming aware of the vulnerability |
| Vulnerability notification | Without undue delay, and in any event within 72 hours of becoming aware of it, unless the information was already given |
| Final report | No later than 14 days after a corrective or mitigating measure is available, unless the information was already given |

The 24 and 72 hours are limits, not targets. nanobom computes each deadline as an exact time,
which is the safe side of a period counted in days.

nanobom finds the vulnerabilities that may call for a report, keeps the time of awareness, shows
the deadlines, prepares the text of each report and records what a person sent. It never submits
a report: a person decides and sends it. Article 14(3) also covers severe incidents; nanobom
does not track them.

## Actively exploited

Article 3, point (42), defines an actively exploited vulnerability as "a vulnerability for which
there is reliable evidence that a malicious actor has exploited it in a system without
permission of the system owner".

nanobom cannot apply this test. Its rule is narrower: a CVE that CISA's Known Exploited
Vulnerabilities catalog (KEV) or the list of exploited vulnerabilities of ENISA's European
Vulnerability Database (EUVD) names is evidence enough to make a **reporting candidate**. This
is the rule of the `known exploited` flag of findings ([Prioritization](prioritization.md)). A
candidate does not decide by itself that a report is due: a person confirms or dismisses it. A
vulnerability that neither list names can still be actively exploited, for example when a
customer or your own monitoring reports it.

## Candidates

A candidate is one project and one exploited CVE. nanobom treats a project as the product. An
organization turns reporting on in its reporting page; it is off by default, because not every
organization is a manufacturer. While it is on, nanobom creates a candidate after each run for
each project and CVE where both hold:

- **KEV or the EUVD lists the CVE as exploited.** Only CVEs count: a vulnerability without a CVE
  among its identifier and aliases never makes a candidate.
- **The vulnerability affects the product.** A finding of a record with that CVE is open, or
  ignored without a justification, in an active [version](../reference/versions.md) of the
  project. An ignored finding with a justification (for example "vulnerable code not reachable")
  says that the product is not affected; an ignored finding without one is an accepted risk, and
  the product is still affected.

nanobom keeps the findings of active versions only, so an inactive version makes no candidate,
whether a person made it inactive or the limit of active versions did. Article 14 sets no end
tied to the [support period](../reference/versions.md#support-period), so nanobom's choice is to
count an active version also after its end of support. If you reach another conclusion, make
the version inactive.

A GHSA record and a CVE record of the same CVE, in several components and versions of the
project, make one candidate. An advisory that names two exploited CVEs makes two candidates, one
report each, and a CVE listed later adds a candidate without changing the others.

A candidate stays when its findings are fixed or its version becomes inactive, and the history
keeps the decisions and their dates. New evidence does not reopen a dismissed candidate. Turning
reporting off stops the detection of new candidates and keeps the existing ones.

## Time of awareness

The deadlines of the early warning and of the notification count from the time when the
manufacturer became aware of the vulnerability. nanobom cannot know this time, so a member sets
it when confirming the candidate:

- **Undecided**: the deadlines count from the time nanobom detected the candidate. They are
  marked *provisional*, because the obligation may already run. nanobom does not use the day a
  list added the CVE: that day says when the exploitation became known, not when the
  manufacturer learned of it. The evidence shows that day, to help a person set the time.
- **Confirmed**: the deadlines count from the time of awareness. By default it is
  the time recorded before a dismissal, or else the detection time. Set an earlier time when the
  organization knew before, for example from a security advisory. A later time, and any change
  after the confirmation, needs a reason, and the history keeps both times.
- **Dismissed**: no report is due. The reason is mandatory. A dismissed candidate has no
  deadlines. A member can reopen it with a reason, and the deadlines then count again from the
  recorded time of awareness.

The final report's deadline is unknown until a member records when a corrective or mitigating
measure became available.

## Reminders

When reporting is on, the organization's webhook and email recipients receive
[`reports.due`](../reference/webhooks.md#reportsdue) messages for new candidates and before each
deadline. See the [reference](../reference/cra-reporting.md#reminders) for the lead times.

## Limits

- nanobom knows only the vulnerabilities of the SBOMs it receives, and only the exploitation that
  KEV and the EUVD report. Other sources of knowledge start the obligation too: record them
  yourself as the time of awareness.
- The reports leave fields to complete that nanobom cannot know, such as the Member States where
  the product is available, the impact, the malicious actor, the measures taken and the measures
  that users can take.
- nanobom records the times that a person enters. It does not check that they are plausible, for
  example a final report before a measure.
- Whether a product falls under the Cyber Resilience Act, and who the manufacturer is, are legal
  questions that nanobom does not answer.
