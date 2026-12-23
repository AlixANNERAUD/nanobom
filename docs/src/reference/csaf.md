# CSAF documents

nanobom gives the findings of a project version as a CSAF 2.0 document with the VEX profile
([OASIS CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html), section 4.5),
and serves the documents of the projects that ask for it as a CSAF provider. Why and how the
statuses are chosen is explained in [VEX](../explanation/vex.md#csaf); the steps to publish are
in [Publish CSAF advisories](../how-to/csaf.md).

## Endpoints

| Path | Authentication | Returns |
| --- | --- | --- |
| `GET /api/organizations/{organization}/projects/{project}/csaf` | As the [VEX export](vex-api.md#endpoints): a token of either scope, or the session of a member | The members' document of a project version |
| `GET /public/{key}/csaf.json` | The key of the project's [public page](public-pages.md) | The public document of a project version |
| `GET /.well-known/csaf/…` | None | The [provider structure](#provider-structure), for the projects listed in it |

The first two take `version`, the name of a [project version](versions.md) (`?version=2.4`;
an empty `version=` names the unnamed version). Without it, they give the latest version.

The members' export is `Content-Type: application/json` with
`Content-Disposition: attachment; filename="nanobom-{project id}-{version id}.json"`, and
`Cache-Control: private, no-cache`, like the [read API](read-api.md#caching). Its errors are
those of the [VEX export](vex-api.md#status-codes-and-errors): `401` without a valid token or
session, `404` for an organization, project or version that does not exist or that the caller
does not reach.

The public document has the headers and the `404` of the other public page documents
([Public pages](public-pages.md#responses)), with `Content-Type: application/json`.

## Document

| Part | Content |
| --- | --- |
| `document.category` | `csaf_vex`; `csaf_base` for a version without findings, since the VEX profile requires vulnerabilities. The tracking `id` stays the same when the category changes |
| `document.csaf_version` | `2.0` |
| `document.lang` | `en` |
| `document.title` | `Vulnerability status of {project name} {version name}` |
| `document.publisher` | Category `vendor`, the name and namespace of the [publisher](#publisher) |
| `document.distribution` | Public documents only: `tlp.label` `WHITE`. Members' documents have no label |
| `document.notes` | A summary, the meaning of the statuses, and the last day of support when the version has an [end of support](versions.md#support-period) |
| `document.tracking` | See [Tracking](#tracking) |
| `product_tree.full_product_names` | The version, product `version`, named `{project name} {version name}`; then each component that has a finding, product `{package URL}`, named `{name} {version}`, with `product_identification_helper.purl` when the package URL parses |
| `product_tree.relationships` | For each component, a `default_component_of` relationship to the version, product `version:{package URL}`, with the `product_identification_helper` of the component |
| `vulnerabilities` | One item per CVE, or per identifier without a CVE, sorted by it |

Each item of `vulnerabilities`:

| Field | Content |
| --- | --- |
| `cve` | The smallest CVE among the identifiers and aliases of the item's findings, if any |
| `ids` | The other identifiers and aliases; `system_name` is the prefix of the identifier (`GHSA`, `RUSTSEC`, `CVE`…) |
| `notes` | The OSV summary (category `summary`) |
| `references` | The page of each identifier: NVD for `CVE-`, GitHub Advisories for `GHSA-`, osv.dev otherwise |
| `release_date` | The earliest publication date of the OSV records |
| `product_status` | The relationship products, per the [mapping](#mapping-of-findings) |
| `flags` | The flag of each not affected product |
| `threats` | An `impact` statement for each not affected product; in members' documents, also the reason of each ignore |
| `scores` | The CVSS 2.0, 3.0 or 3.1 vector and base score of each OSV record, for the products of its findings. A product has at most one score per CVSS version: when two records of the item score it, the highest base score wins. CSAF 2.0 has no field for CVSS 4.0: such scores are left out. nanobom keeps one score per OSV record, the 4.0 one when the record has both 3.1 and 4.0, so such a record gives no score |

### Mapping of findings

| Finding | `product_status` | `flags` | `threats` |
| --- | --- | --- | --- |
| Open | `under_investigation` | | |
| Ignored with a justification | `known_not_affected` | See below | The justification in words, and its CycloneDX name. Members: also the reason |
| Ignored without a justification | `under_investigation` | | Members: the reason |
| Fixed | `fixed` | | |

| Justification | Flag |
| --- | --- |
| `code_not_present`, `false_positive` | `vulnerable_code_not_present` |
| `code_not_reachable` | `vulnerable_code_not_in_execute_path` |
| `requires_configuration`, `requires_dependency`, `requires_environment` | `vulnerable_code_cannot_be_controlled_by_adversary` |
| `protected_by_compiler`, `protected_at_runtime`, `protected_at_perimeter`, `protected_by_mitigating_control` | `inline_mitigations_already_exist` |

`known_affected` is never stated. When two findings of one item are about the same component
(an advisory and its CVE, for example), the component gets one status: under investigation
before fixed, fixed before not affected.

### Tracking

| Field | Content |
| --- | --- |
| `id` | `NANOBOM-{project id}-{version id}`, the database identifiers. It does not change for the life of the version |
| `status` | `interim` for an active version, `final` for an inactive one |
| `revision_history` | One revision per UTC day on which the version was created, a finding was first seen or a finding changed (opened, fixed, reopened, ignored, restored, ignore expired, inherited), numbered from `1`. Its date is the latest change of that day, and never before the creation of the version (an inherited finding keeps its older first sight). Its summary counts the findings opened (also reopened, restored or with an expired ignore), inherited, fixed and ignored; public documents count neither an ignore without a justification nor its end |
| `version` | The number of the last revision |
| `initial_release_date`, `current_release_date` | The dates of the first and last revisions |
| `generator.engine` | `nanobom`; members' documents also give its version |

The document has no generation time: the same state gives the same bytes. These changes show in
the document but make no revision, so a stored hash can stop matching while `version` stays the
same:

- a change to an OSV record (summary, score);
- a new name of the project or the version, a new end of support, or a version made inactive or
  active;
- a change to the publisher of the organization or of the instance;
- in members' documents, an upgrade of nanobom.

## Provider structure

The provider serves the public documents of the **active versions** of the projects whose
public page is on and **listed in the CSAF provider** ([Publish CSAF
advisories](../how-to/csaf.md)). While no project is listed, every path below is a `404`. A
version that turns inactive leaves the provider: its document is no longer listed or served. The
projects of an organization whose publisher has another namespace than the instance are never in
the provider ([Publisher](#publisher)).

| Path (after `NANOBOM_PUBLIC_URL`) | Content |
| --- | --- |
| `.well-known/csaf/provider-metadata.json` | The provider metadata |
| `.well-known/csaf/` | Directory listing (HTML) |
| `.well-known/csaf/white/` | Directory listing: `index.txt`, `changes.csv` and the year folders |
| `.well-known/csaf/white/index.txt` | The path of each document, `{year}/{file name}`, one per line, sorted |
| `.well-known/csaf/white/changes.csv` | `"{year}/{file name}","{current_release_date}"` per document, latest first, without a heading |
| `.well-known/csaf/white/{year}/` | Directory listing of the documents whose initial release is in that year, and of their hashes |
| `.well-known/csaf/white/{year}/nanobom-{project id}-{version id}.json` | The public document |
| `.well-known/csaf/white/{year}/nanobom-{project id}-{version id}.json.sha256` | Its SHA-256: the hexadecimal hash, two spaces, the file name |

The provider metadata:

| Field | Value |
| --- | --- |
| `canonical_url` | `{NANOBOM_PUBLIC_URL}.well-known/csaf/provider-metadata.json` |
| `distributions` | One `directory_url`: `{NANOBOM_PUBLIC_URL}.well-known/csaf/white/` |
| `last_updated` | The latest `current_release_date` of the documents; `1970-01-01T00:00:00Z` when the listed projects have no active version |
| `list_on_CSAF_aggregators`, `mirror_on_CSAF_aggregators` | `false`, unless `NANOBOM_CSAF_LIST_ON_AGGREGATORS` or `NANOBOM_CSAF_MIRROR_ON_AGGREGATORS` is `true` ([Configuration](configuration.md#csaf)) |
| `metadata_version` | `2.0` |
| `publisher` | The [publisher](#publisher) of the instance |
| `role` | `csaf_provider` |

Responses are `Cache-Control: public, max-age=300` and `X-Content-Type-Options: nosniff`.
`.json` files are `application/json`, `index.txt` and the hashes `text/plain; charset=utf-8`,
`changes.csv` `text/csv; charset=utf-8`, listings `text/html; charset=utf-8`. Anything else
under `/.well-known/csaf/` is an empty `404` with `Cache-Control: no-store`; a method other than
`GET` or `HEAD` is a `405`.

The listings, `index.txt`, `changes.csv` and `last_updated` come from the revision histories of
the documents, read at most once a minute: a newly listed version can take a minute to appear,
and a version that left can stay in them as long. A document is built only for a path that the
lists contain, at most two at once. nanobom keeps it for a minute, with a limit of 32 MiB for
all kept documents, and computes its hash from the kept bytes; a document larger than the limit
is built for each request. With the HTTP cache of five minutes, a document, its hash and the
lists may disagree for up to six minutes. A project or a version that leaves the provider is a
`404` at once, except in the caches between nanobom and the reader. A request that waits more
than five seconds for the lists or for a build gets a `503` with `Retry-After: 10`.

### Roles of the specification

The provider meets the requirements of a **CSAF provider** (section 7.2.2) that nanobom can
meet itself: valid documents and file names (requirements 1, 2), TLP:WHITE documents freely
accessible (4), no TLP:AMBER or TLP:RED documents (5), no redirects (6), the provider metadata
(7) at the well-known URL (9), one folder per year (11), `index.txt` (12), `changes.csv` (13),
and directory listings (14). It also gives SHA-256 hashes (18), one of the three requirements
that a **CSAF trusted provider** (section 7.2.3) adds.

The deployment provides the rest:

- **TLS (3)**: `NANOBOM_PUBLIC_URL` must be `https://` ([reverse proxy](../how-to/reverse-proxy.md)).
  nanobom logs a warning at startup otherwise, when a project is listed.
- **Well-known URL (9)**: it must be at the root of the domain. When nanobom is served under a
  path, such as `https://example.com/nanobom/`, publish the provider metadata URL in the
  `security.txt` of the domain instead (requirement 8):
  `CSAF: https://example.com/nanobom/.well-known/csaf/provider-metadata.json`.

Documents are not signed: there are no OpenPGP signatures (`.asc`, requirements 19 and 20), the
other two requirements of a trusted provider, so the instance is not one. There is no ROLIE feed (15 to 17), which the
directory distribution makes optional.

## Publisher

| Publisher | Set by | Used for |
| --- | --- | --- |
| Of the instance | `NANOBOM_CSAF_PUBLISHER_NAME` and `NANOBOM_CSAF_PUBLISHER_NAMESPACE` ([Configuration](configuration.md#csaf)); by default, the host and the origin of `NANOBOM_PUBLIC_URL` | The provider metadata, and the documents of the organizations without their own publisher |
| Of an organization | The **CSAF publisher** section of the organization settings, by its administrators and owners | The documents of the organization |

The category is always `vendor`. The name has at most 200 characters. The namespace is an http or
https URL of at most 500 characters, without a user name or a password, and is stored without a
trailing slash. nanobom does not check that an organization owns the namespace that it sets.

The provider distributes only documents with the namespace of the instance. An organization with
the same namespace and another name stays in the provider. When an organization saves a different
namespace, its projects are removed from the provider at once, and listing one is refused. They
are not listed again by themselves when the organization returns to the namespace of the instance.
When the namespace of the instance changes, an organization that set the old one leaves the
provider until the two are equal again: its listed projects then return without a new listing. To
prevent this, turn off their public pages.

CSAF tools identify a document by its namespace and its `tracking.id`. Do not use one namespace on
two instances: their identifiers can be equal.
