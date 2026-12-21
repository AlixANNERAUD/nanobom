# CSAF documents

nanobom gives the findings of a project version as a CSAF 2.0 document with the VEX profile
([OASIS CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html), section 4.5).
Why and how the statuses are chosen is explained in [VEX](../explanation/vex.md#csaf).

## Endpoints

| Path | Authentication | Returns |
| --- | --- | --- |
| `GET /api/organizations/{organization}/projects/{project}/csaf` | As the [VEX export](vex-api.md#endpoints): a token of either scope, or the session of a member | The members' document of a project version |
| `GET /public/{key}/csaf.json` | The key of the project's [public page](public-pages.md) | The public document of a project version |

Both take `version`, the name of a [project version](versions.md) (`?version=2.4`;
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
| `document.publisher` | Category `vendor`, the name and namespace of the [configuration](#configuration) |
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
- a change to the publisher options;
- in members' documents, an upgrade of nanobom.

## Configuration

The publisher of every document comes from
`NANOBOM_CSAF_PUBLISHER_NAME` and `NANOBOM_CSAF_PUBLISHER_NAMESPACE`
([Configuration](configuration.md#csaf)): by default, the host and the origin of
`NANOBOM_PUBLIC_URL`. Its category is always `vendor`.
