# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.3](https://github.com/AlixANNERAUD/nanobom/compare/v0.2.2...v0.2.3) - 2026-12-28

### Miscellaneous

- *(deps)* parse the command line with getargs-derive instead of clap ([#192](https://github.com/AlixANNERAUD/nanobom/pull/192))
- *(deps)* update getargs-derive to 0.2.0 ([#194](https://github.com/AlixANNERAUD/nanobom/pull/194))

## [0.2.2](https://github.com/AlixANNERAUD/nanobom/compare/v0.2.1...v0.2.2) - 2026-12-23

### Added

- store a CSAF publisher for each organization ([#187](https://github.com/AlixANNERAUD/nanobom/pull/187))
- set the CSAF publisher of an organization in its settings ([#188](https://github.com/AlixANNERAUD/nanobom/pull/188))
- fail GitLab jobs on the quality of the SBOM ([#184](https://github.com/AlixANNERAUD/nanobom/pull/184))

### Miscellaneous

- send each due message once with two callers ([#183](https://github.com/AlixANNERAUD/nanobom/pull/183))
- cover the 503 of the CSAF provider ([#185](https://github.com/AlixANNERAUD/nanobom/pull/185))

## [0.2.1](https://github.com/AlixANNERAUD/nanobom/compare/v0.2.0...v0.2.1) - 2026-12-23

### Fixed

- keep the packages of an SPDX 2 document that describes several ([#181](https://github.com/AlixANNERAUD/nanobom/pull/181))

## [0.2.0](https://github.com/AlixANNERAUD/nanobom/compare/v0.1.4...v0.2.0) - 2026-12-23

### Added

- notify only for supported versions ([#137](https://github.com/AlixANNERAUD/nanobom/pull/137))
- prepare and render the end of support notice of a version ([#146](https://github.com/AlixANNERAUD/nanobom/pull/146))
- keep the document of each SBOM upload ([#129](https://github.com/AlixANNERAUD/nanobom/pull/129))
- add a writer of ZIP archives ([#141](https://github.com/AlixANNERAUD/nanobom/pull/141))
- collect the contents of an audit archive ([#142](https://github.com/AlixANNERAUD/nanobom/pull/142))
- add the CSAF 2.0 document model ([#151](https://github.com/AlixANNERAUD/nanobom/pull/151))
- export a project version as a CSAF VEX document ([#152](https://github.com/AlixANNERAUD/nanobom/pull/152))
- add revisions, CVSS scores, the end of support and audiences to CSAF documents ([#153](https://github.com/AlixANNERAUD/nanobom/pull/153))
- list projects in the CSAF provider and build its documents ([#155](https://github.com/AlixANNERAUD/nanobom/pull/155))
- detect CRA reporting candidates ([#126](https://github.com/AlixANNERAUD/nanobom/pull/126))
- list CRA reporting candidates with their deadlines and EUVD evidence ([#128](https://github.com/AlixANNERAUD/nanobom/pull/128))
- confirm, dismiss and reopen CRA reporting candidates ([#140](https://github.com/AlixANNERAUD/nanobom/pull/140))
- pre-fill the reports of a CRA reporting candidate ([#144](https://github.com/AlixANNERAUD/nanobom/pull/144))
- add the model and storage of the SBOM quality check ([#147](https://github.com/AlixANNERAUD/nanobom/pull/147))
- check CycloneDX SBOMs against the minimum elements ([#148](https://github.com/AlixANNERAUD/nanobom/pull/148))
- check SPDX 2 SBOMs and document the quality checks ([#149](https://github.com/AlixANNERAUD/nanobom/pull/149))
- read the elements of an SPDX 3.0 graph ([#175](https://github.com/AlixANNERAUD/nanobom/pull/175))
- read the AI and dataset packages and the listed licenses of SPDX 3.0 ([#171](https://github.com/AlixANNERAUD/nanobom/pull/171))
- check SPDX 3.0 SBOMs against the minimum elements ([#167](https://github.com/AlixANNERAUD/nanobom/pull/167))
- read more forms of the contact, the identifier and the creation information of SPDX 3.0 ([#173](https://github.com/AlixANNERAUD/nanobom/pull/173))
- store the end of support of a project version ([#127](https://github.com/AlixANNERAUD/nanobom/pull/127))
- show and set the end of support in the interface and the read API ([#134](https://github.com/AlixANNERAUD/nanobom/pull/134))
- [**breaking**] download exploited vulnerabilities from the ENISA EUVD ([#131](https://github.com/AlixANNERAUD/nanobom/pull/131))
- report the EUVD in the logs, the metrics and the guide ([#132](https://github.com/AlixANNERAUD/nanobom/pull/132))
- show which list names an exploited vulnerability ([#133](https://github.com/AlixANNERAUD/nanobom/pull/133))
- name the lists that say a finding is exploited in the APIs and messages ([#136](https://github.com/AlixANNERAUD/nanobom/pull/136))
- announce the end of support of a version in advance ([#138](https://github.com/AlixANNERAUD/nanobom/pull/138))
- download the stored SBOM documents ([#130](https://github.com/AlixANNERAUD/nanobom/pull/130))
- list uploads and link stored SBOM documents ([#135](https://github.com/AlixANNERAUD/nanobom/pull/135))
- download the audit archive of a project version ([#143](https://github.com/AlixANNERAUD/nanobom/pull/143))
- remove the content of old SBOM documents ([#145](https://github.com/AlixANNERAUD/nanobom/pull/145))
- serve CSAF documents from the API and the public page ([#154](https://github.com/AlixANNERAUD/nanobom/pull/154))
- serve the CSAF provider at /.well-known/csaf/ ([#156](https://github.com/AlixANNERAUD/nanobom/pull/156))
- read CRA reporting candidates through the API ([#166](https://github.com/AlixANNERAUD/nanobom/pull/166))
- send reports.due for new CRA candidates and near deadlines ([#150](https://github.com/AlixANNERAUD/nanobom/pull/150))
- show CRA reporting candidates in the interface ([#157](https://github.com/AlixANNERAUD/nanobom/pull/157))
- decide on CRA reporting candidates from the interface ([#158](https://github.com/AlixANNERAUD/nanobom/pull/158))
- fail an upload below a minimum quality score ([#160](https://github.com/AlixANNERAUD/nanobom/pull/160))
- list the quality of each version in the read API ([#161](https://github.com/AlixANNERAUD/nanobom/pull/161))
- show the quality of each SBOM in the interface ([#162](https://github.com/AlixANNERAUD/nanobom/pull/162))
- accept SPDX 3.0 SBOMs ([#168](https://github.com/AlixANNERAUD/nanobom/pull/168))

### Changed

- compare the identifiers of an SPDX document as numbers ([#174](https://github.com/AlixANNERAUD/nanobom/pull/174))

### Fixed

- refuse an empty or truncated EUVD list ([#139](https://github.com/AlixANNERAUD/nanobom/pull/139))
- ignore NONE and NOASSERTION links in the paths of an SPDX document ([#169](https://github.com/AlixANNERAUD/nanobom/pull/169))
- refuse SPDX 3.0 SBOMs that would give an empty inventory by mistake ([#170](https://github.com/AlixANNERAUD/nanobom/pull/170))
- limit the length of package URLs ([#177](https://github.com/AlixANNERAUD/nanobom/pull/177))
- cut the identifiers in the outcome of a VEX import ([#178](https://github.com/AlixANNERAUD/nanobom/pull/178))
- list at most 100 findings per target of a VEX import ([#179](https://github.com/AlixANNERAUD/nanobom/pull/179))
- hold the parsing permit until the parser returns ([#176](https://github.com/AlixANNERAUD/nanobom/pull/176))

### Miscellaneous

- cover the graph shapes of SPDX 3.0 documents ([#172](https://github.com/AlixANNERAUD/nanobom/pull/172))

## [0.1.4](https://github.com/AlixANNERAUD/nanobom/compare/v0.1.3...v0.1.4) - 2026-11-14

### Added

- publish an opt-in public page of a project's findings ([#99](https://github.com/AlixANNERAUD/nanobom/pull/99))
- add an About page and a version footer ([#100](https://github.com/AlixANNERAUD/nanobom/pull/100))

### Miscellaneous

- send the rate-limited sign-in attempts together ([#97](https://github.com/AlixANNERAUD/nanobom/pull/97))

## [0.1.3](https://github.com/AlixANNERAUD/nanobom/compare/v0.1.2...v0.1.3) - 2026-11-12

### Added

- add a status badge for projects ([#87](https://github.com/AlixANNERAUD/nanobom/pull/87))
- add a printable vulnerability report for project versions ([#90](https://github.com/AlixANNERAUD/nanobom/pull/90))
- create projects in the interface, each with its own upload token ([#91](https://github.com/AlixANNERAUD/nanobom/pull/91))
- list the components of a project version ([#93](https://github.com/AlixANNERAUD/nanobom/pull/93))
- add an MCP endpoint for assistants ([#94](https://github.com/AlixANNERAUD/nanobom/pull/94))

### Miscellaneous

- render a full vulnerability report ([#92](https://github.com/AlixANNERAUD/nanobom/pull/92))

## [0.1.2](https://github.com/AlixANNERAUD/nanobom/compare/v0.1.1...v0.1.2) - 2026-11-10

### Added

- give the interface a violet accent, bundled fonts and a mark ([#79](https://github.com/AlixANNERAUD/nanobom/pull/79))
- fit the header on one line with a user menu ([#80](https://github.com/AlixANNERAUD/nanobom/pull/80))
- summarize a project's findings and fit each on one line ([#81](https://github.com/AlixANNERAUD/nanobom/pull/81))
- show advisory text as formatted text ([#82](https://github.com/AlixANNERAUD/nanobom/pull/82))
- draw each project's findings and tabulate recent runs ([#84](https://github.com/AlixANNERAUD/nanobom/pull/84))

### Fixed

- apply the dark theme ([#77](https://github.com/AlixANNERAUD/nanobom/pull/77))
- escape page titles ([#83](https://github.com/AlixANNERAUD/nanobom/pull/83))

## [0.1.1](https://github.com/AlixANNERAUD/nanobom/compare/v0.1.0...v0.1.1) - 2026-11-09

### Miscellaneous

- use embedded-i18n 0.2 from crates.io ([#72](https://github.com/AlixANNERAUD/nanobom/pull/72))
- update Cargo.lock dependencies

## [0.1.0](https://github.com/AlixANNERAUD/nanobom/releases/tag/v0.1.0) - 2026-11-09

### Added

- notify known exploited findings and refresh exploitation after runs
- show exploitation signals in the interface
- let uploads wait for their evaluation and fail on findings
- flag and notify projects whose SBOM stopped coming
- retry failed webhook deliveries
- support PostgreSQL as the database
- accept uploads from Dependency-Track clients
- show which direct dependency introduces a vulnerable component
- post webhook notifications to Slack and Microsoft Teams ([#55](https://github.com/AlixANNERAUD/nanobom/pull/55))
- accept SPDX SBOMs ([#56](https://github.com/AlixANNERAUD/nanobom/pull/56))
- export and import CycloneDX VEX statements
- add a read-only API for projects, findings and runs
- cap waiting uploads and re-check tokens before answering
- store and show component licenses
- gate uploads and serve license violations in the read API
- edit the license policy and show violations in the interface
- send notifications by email
- upload SBOMs to named project versions
- choose the project version in the interface
- manage project versions in the interface and read them in the API

### Documentation

- document the server crate
- correct claims about failed runs, logs and redirects

### Fixed

- describe stale projects that never received an SBOM
- answer waiting uploads before webhook deliveries
- refuse fail_on=exploited without exploitation data
- keep a scheduled run scheduled when merged into a queued one
- keep the run worker alive after a panic in a run
- report the upload gate's outcome and counts accurately
- keep the OpenID Connect issuer exactly as configured
- mark runs that stop unexpectedly as failed
- record every webhook delivery before attempting any
- keep the webhook retry loop running after a panic
- abandon pending deliveries when a webhook is disabled or moved
- show a delivery whose first attempt is in progress as Sending
- never make logs more verbose with the PostgreSQL notice directive
- never redirect a form to another site through its Referer
- write logs to standard error
- fail interrupted runs and queue their webhooks in one transaction
- harden the Dependency-Track upload endpoint and its examples
- harden dependency paths and flag partial graphs ([#54](https://github.com/AlixANNERAUD/nanobom/pull/54))
- harden the read API (privacy of counts, caching, token writes)
- harden the exploitation feed refresh
- bound each exploitation feed and keep KEV data when EPSS fails
- omit the exploited badge tooltip when the KEV entry has no due date
- refresh the stale projects gauge on each metrics scrape
- judge invalid license text by the identifiers it names
- harden email delivery, test emails and SMTP credentials

### Miscellaneous

- cover KEV expiry, refresh failures, gauges and migrations

### Other

- Scaffold the workspace, tooling and CI
- Add the migrate and backup commands
- Add the SBOM upload endpoint
- Add organization webhooks and failure payloads
- Run evaluations on a schedule and after uploads
- Add sign-in routes and administration commands
- Add the web interface
- Add the healthcheck command, request logs and security headers
- Translate the interface into French
