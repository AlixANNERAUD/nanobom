# Prioritization

Severity tells how bad a vulnerability could be. Most critical vulnerabilities are never
exploited, and some medium ones are exploited widely. A project with a few hundred dependencies
easily has dozens of findings, so severity alone does not say where to start. nanobom adds two
public signals of actual exploitation to each finding that has a CVE, and lists findings by them
first.

## The signals

Two sources say that a vulnerability is exploited: CISA's KEV catalog and the list of exploited
vulnerabilities of ENISA's European Vulnerability Database (EUVD). A finding with a CVE in either
is **known exploited**. A third signal, EPSS, predicts exploitation.

**Known exploited (CISA KEV).** The US Cybersecurity and Infrastructure Security Agency keeps the
[Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog):
vulnerabilities with reliable evidence of exploitation in the wild. A finding with a CVE in it is
**known exploited**, and shows:

- the date CISA added it;
- its **due date**, the deadline CISA sets for US federal agencies to remediate it;
- whether it is known to be used in ransomware campaigns.

Someone exploits these in the wild, which makes them the most urgent; CISA's due date is a fair
deadline for anyone.

**Known exploited (ENISA EUVD).** The European Union Agency for Cybersecurity (ENISA) runs the
[European Vulnerability Database](https://euvd.enisa.europa.eu), which gives an EUVD identifier
(`EUVD-YYYY-NNNNN`) to vulnerabilities and marks the exploited ones. Its list brings together
CISA's catalog and the list kept with the EU CSIRTs. A CVE that the list names is **known
exploited**, whichever of the two lists names it, as on the EUVD site. The list also gives the
date it added the CVE and the EUVD identifier; the finding page shows both. European reports
under the Cyber Resilience Act refer to the EUVD. Most CVEs of the list are in KEV too (at the
time of writing, about 30 of the roughly 1900 CVEs of the list are not); the others are listed by
the EU CSIRTs only. The EUVD still says "exploited" when CISA's catalog cannot be downloaded.

**EPSS.** FIRST's [Exploit Prediction Scoring System](https://www.first.org/epss/) estimates the
probability that a CVE is exploited in the next 30 days, from 0 to 1, and its percentile among
all scored CVEs. An EPSS of 0.0149 with a percentile of 0.78 means "1.5% chance, higher than 78%
of CVEs". It is a ranking aid, not a verdict.

CISA distributes the KEV catalog under the
[Creative Commons 0 1.0](https://github.com/cisagov/kev-data) license, and FIRST publishes EPSS
freely, asking products that use it for credit (the interface says "EPSS scores by FIRST.org" on
its **About** page, along with when each was last read). nanobom reads the EUVD list from the
address in `NANOBOM_EUVD_URL`, by default the EUVD service of ENISA, and does not republish it;
check ENISA's terms for any other use.

Only CVE identifiers are looked up: those among the finding's identifier and its aliases. A
finding known only by a GHSA or RustSec identifier, with no CVE alias, has none of the signals.
When a finding has several CVEs, it takes the most alarming value of each signal: known exploited
if any of them is, in any source, the earliest due date, the highest EPSS score.

## Ordering

On the project page, findings are listed:

1. known exploited first;
2. then by severity, critical first;
3. within a severity, by EPSS score, highest first; findings without a score last;
4. then by CVSS score.

The upload response's `evaluation.findings` is ordered by severity first (its 100 entries keep
the most severe), and within a severity in the order above.

The project page tags them with the lists that name them (**KEV**, **EUVD** or both; the
tooltip gives the full names and CISA's due date), counts them in its summary of open findings,
and its filter **Only known exploited vulnerabilities** keeps them alone; the organization page
counts them per project in its **Exploited** column, and the `nanobom_open_findings_known_exploited`
metric counts them across the instance. A CI gate with `fail_on=exploited` fails on them whatever their
severity. All of these apply to a finding that either source lists as exploited. The
`nanobom_open_findings_euvd_exploited` metric counts the findings that the EUVD lists.

## When the data is refreshed

After each successful run, nanobom refreshes the data of the CVEs of the run's scope (those of
open and ignored findings):

- the KEV catalog and the EUVD list are downloaded and kept in memory for 12 hours, so most runs
  reuse them;
- EPSS scores are fetched, 100 CVEs per request, for the CVEs whose score is older than 24 hours.

The feeds fail separately:

- when the KEV catalog cannot be downloaded, the copy in memory is used even if it is older than
  12 hours, and without one (just after a restart) the KEV data stored for each CVE is kept as it
  was; the other feeds are refreshed either way;
- the EUVD list follows the same rule: its copy in memory is used, or the stored EUVD data is
  kept as it was. A failure never turns a CVE into "not exploited";
- when EPSS cannot be reached, the KEV and EUVD data are still written from freshly downloaded
  catalogs, so a newly exploited CVE is notified and fails `fail_on=exploited` gates during an
  EPSS outage; the EPSS scores stored for each CVE are kept as they were;
- when EPSS fails and no catalog is current, nothing is written: the previous data is kept for
  every CVE.

The run itself is not affected by a failed refresh. Failures, including a failure of one feed
while the other was stored, are logged (`refreshing exploitation data failed`) and counted once
per refresh by `nanobom_exploitation_refresh_failures_total`.

Three bounds keep an outage of those services from slowing nanobom down:

- the KEV download, the EUVD download and the EPSS requests each get 25 seconds, retries
  included; KEV and EUVD are downloaded at the same time. A feed that does not answer in time
  has failed, and the others are still refreshed and stored;
- a refresh taking more than 60 seconds is abandoned (and counted as failed), because uploads
  waiting for their evaluation are answered only after it;
- after a failed download of the KEV catalog or of the EUVD list, it is not asked again for 5
  minutes, so a series of uploads during an outage does not wait for the retries each time.

The refresh comes before waiting uploads are answered so that `fail_on=exploited` sees the CVEs
first reported by that very run.

A vulnerability added to the KEV catalog or to the EUVD list after it was first reported is
noticed at the next refresh of a run covering it, at the latest the nightly run, and is
notified once with the `exploited` reason (see [`findings.new`](../reference/webhooks.md#findingsnew)).

## Limits

- The signals only cover CVEs; ecosystems whose advisories rarely get a CVE get few signals.
- EPSS predicts, it does not observe; KEV and the EUVD list only what CISA and the EU CSIRTs
  have evidence for. None says whether the vulnerable code is reachable in your project: that
  is what triage records.
- The EUVD identifier is known only for the CVEs that the EUVD lists as exploited: nanobom does
  not download ENISA's full mapping of CVEs to EUVD identifiers.
- Instances that cannot reach CISA, ENISA and FIRST can use mirrors or turn the data off
  ([Run without internet access](../how-to/offline.md)); `NANOBOM_EUVD_DATA=false` stops the
  ENISA requests alone. With all data off, no finding is known exploited.
