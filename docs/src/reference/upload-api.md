# Upload API

## Request

```text
PUT /api/organizations/{organization}/projects/{project}/sbom
Authorization: Bearer nanobom_…
```

The body is the CycloneDX or SPDX JSON document, as is; the `Content-Type` header is not
checked, and a multipart form is not read. One request replaces the components of one
[version](#versions) of the project with those of the document and records the upload in the
project's history. The project is created if it does not exist and the token allows it.

Organization and project slugs are case-insensitive (`Web` and `web` are the same project). A new
project's slug must be 1 to 64 characters among lower-case letters, digits, `.`, `_` and `-`,
starting with a letter or a digit.

The body may be at most `NANOBOM_MAXIMUM_SBOM_SIZE` MiB (16 by default).

## Tokens

Tokens are random 256-bit values prefixed with `nanobom_`. Tokens authenticate on the upload API,
the [VEX API](vex-api.md) and the [read API](read-api.md), never on the interface.

A token has a reach, its organization or one project, and a scope:

| Reach | Created with | May |
| --- | --- | --- |
| **Organization token** | project **Whole organization** in **Settings → API tokens**, or `nanobom token create` without `--project` | reach any project of its organization; with the upload scope, create projects by uploading to a new slug |
| **Project token** | a project chosen, or `--project web` | reach that project only; it never creates one |

| Scope | Created with | May |
| --- | --- | --- |
| **`upload`** (default) | scope **Upload and read**, or `--scope upload` | upload SBOMs, import VEX documents, and read |
| **`read`** | scope **Read only**, or `--scope read` | read only, through the [read API](read-api.md) and the VEX export; uploads and VEX imports answer `403` |

### The project's upload token

Every project has one upload token of its own: a project token with the `upload` scope, created
with the project, whether it was created in the interface, by `nanobom project create`, or by an
upload with an organization token (Dependency-Track's `autoCreate` included). Projects created
before nanobom had project upload tokens got one when the server was upgraded.

| | The project's upload token | Other tokens |
| --- | --- | --- |
| Shown | on the project page, under **Upload token**, at any time, and by `nanobom project token` | once, at creation |
| Stored | its SHA-256 digest, and its clear value | its SHA-256 digest only |
| Replaced | **Renew** on the project page, or `nanobom project token --renew`: the old value stops working at once | create a new token, then revoke the old one |
| Revoked | never, so a project always has one: the settings offer no **Revoke** for it, and `nanobom token revoke` refuses it | **Revoke** in **Settings → API tokens**, or `nanobom token revoke` |
| Deleted | with its project | with their project or organization |

**Settings → API tokens** lists it as **Project token**, without its value, with a link to the
project instead of **Revoke**; a renewed token stays listed there, revoked. Its value is kept in
clear so that it can be shown again: whoever can read the database can upload to the project
([security model](../explanation/security.md#api-tokens)).

### Who manages tokens

Tokens, the project's upload token included, are created, renewed, revoked and seen by the
organization's admins and owners ([roles](accounts.md#organization-roles)), in **Settings → API
tokens**, which shows each token's project, scope and last use, on the project page, or with
[`nanobom token`](command-line.md#nanobom-token) and
[`nanobom project`](command-line.md#nanobom-project). Members and viewers never see a token's
value. Which token to give to what is discussed in [Tokens and scopes](../explanation/tokens.md).

## The document

nanobom reads three formats, told apart by the document's content, never by a header:

| Format | Recognized by | Versions | Recorded as |
| --- | --- | --- | --- |
| **CycloneDX JSON** | `"bomFormat": "CycloneDX"` | `specVersion` 1.3 to 1.7 | `1.6` |
| **SPDX 2 JSON** | `spdxVersion` | `SPDX-2.2` and `SPDX-2.3` | `SPDX-2.3` |
| **SPDX 3.0 JSON-LD** | the version in the `@context` (`https://spdx.org/rdf/3.0.1/spdx-context.jsonld`) | `SPDX-3.0.0` and `SPDX-3.0.1` | `SPDX-3.0.1` |

A document with both `"bomFormat": "CycloneDX"` and an `spdxVersion` is read as CycloneDX.
Anything else is refused with a `422` and a message naming what was sent: XML (CycloneDX XML),
SPDX tag-value, SPDX RDF (RDF/XML, Turtle, or JSON-LD with the SPDX 2 vocabulary), older or
newer versions of any format
([error messages](#error-messages)). The recorded version is shown in the project's upload
history.

In every format:

- Components are identified by their package URL (purl), such as `pkg:npm/lodash@4.17.20`.
  Components with the same package URL are merged.
- A component without a package URL, or with an invalid one, is skipped: it is reported in the
  response (`components_without_purl`, `skipped`) and flagged on the project page, but cannot be
  checked. So is a component whose package URL gives a version requirement rather than a
  version (`pkg:npm/ava@%5E6.1.2`, that is `^6.1.2`; `2.*.*`): its `reason` is
  `version requirement "^6.1.2" instead of a resolved version`. So is a component whose package
  URL is longer than 2,048 bytes, as written or once its special characters are encoded: its
  `reason` is `package URL longer than 2048 bytes`.
- A component whose package URL has no version is kept in the inventory and in search results,
  but cannot be matched.
- Qualifiers and subpath of the package URL (`?arch=amd64&distro=debian-12`) are kept for display
  and dropped when querying OSV.
- The dependency graph is kept between the components stored. It is optional: without it, or
  without the project's own dependencies in it, findings show no path
  ([Dependency paths](../explanation/dependency-paths.md)).
- Each component's license is kept as one SPDX license expression (`MIT`,
  `Apache-2.0 OR MIT`), read as described below for each format. It is trimmed but neither
  parsed nor validated, so it may hold free-text license names. A license longer than 1000
  characters is dropped, and the component has no license, rather than cut into an expression
  that names other licenses. When several components share a package URL, the first one's
  license is kept. Licenses are replaced with the components at each upload; components
  uploaded before nanobom read licenses have none until their project's next upload.

### CycloneDX

- Only `components` count (nested components included). The `metadata.component`, which
  describes the project itself, is not a component.
- Components of type `file` and `operating-system` are skipped silently: they describe what was
  scanned, not packages.
- The graph comes from `dependencies`; the entry of `metadata.component` gives the project's
  direct dependencies.
- The serial number (`serialNumber`) is recorded with the upload.
- The license comes from the component's `licenses`. Each entry gives an `expression`, an SPDX
  license identifier (`license.id`) or a free-text name (`license.name`, kept as written). One
  entry gives the license. Several are joined with `AND`, sorted and without duplicates, with
  compound expressions in parentheses: an `MIT` identifier and a `GPL-2.0-only OR BSD-3-Clause`
  expression give `(GPL-2.0-only OR BSD-3-Clause) AND MIT`. CycloneDX does not say
  whether several entries are alternatives or all apply; `AND` is the conservative reading,
  since a component is then only as permissive as its most restrictive license. License
  `text`, `url` and `evidence.licenses` are not read.
- Entries of `vulnerabilities` with an `analysis.state` are VEX statements: they are imported
  into the project ([statements inside an SBOM](vex-api.md#statements-inside-an-sbom)). Entries
  without one, such as a scanner's results, are not read.

### SPDX 2

- Only `packages` count; `files` and `snippets` are ignored. A package's package URL is its
  first `externalRefs` entry of type `purl` in the `PACKAGE-MANAGER` category
  (`PACKAGE_MANAGER` in SPDX 2.2, or no category).
- A `null` or missing field counts as absent, even one SPDX requires: a package without a
  `name` is kept, a relationship missing one of its ends is ignored.
- The package the document describes (a `DESCRIBES` relationship from the document, or
  `documentDescribes`) is the project, not a component.
- When the document describes several packages, those with a valid package URL are components, and
  direct dependencies of the project when they are linked to another package. The others are skipped
  and counted, and keep their dependencies as those of the project. A single described package is
  always the project, and is neither a component nor counted as skipped.
- Packages whose `primaryPackagePurpose` is `FILE` or `OPERATING-SYSTEM` are skipped silently.
- The graph comes from `relationships`:

  | Relationship | Edge |
  | --- | --- |
  | `A DEPENDS_ON B` | A depends on B |
  | `B DEPENDENCY_OF A`, and `BUILD_`, `DEV_`, `OPTIONAL_`, `PROVIDED_`, `RUNTIME_`, `TEST_DEPENDENCY_OF` | A depends on B |
  | `A CONTAINS B`, `B CONTAINED_BY A`, between two packages | A depends on B |
  | `CONTAINS` from the project | none: a scanned directory or image contains every package, direct dependency or not |
  | any other | none |

  Edges from the project are its direct dependencies, but only to packages that are also
  linked to another package (as a dependency or a dependent): a document whose project
  depends on every crate of a lock file, with no edge between crates, gives no direct
  dependency, and neither does a direct dependency that depends on nothing and that no other
  package depends on ([why](../explanation/spdx.md#dependency-graph)).
- An `SPDXID` given to several packages with different package URLs (or with and without
  one) is ambiguous: relationships naming it are ignored.
- The license is the package's `licenseConcluded`, or its `licenseDeclared` when
  `licenseConcluded` is missing, `NOASSERTION` or `NONE`. `NOASSERTION` or `NONE` in both means
  no license is known. Expressions are kept as written, `LicenseRef-` identifiers included. A
  license field that is not a string is ignored like a missing one.
- The document namespace (`documentNamespace`) is recorded with the upload as its serial
  number.

### SPDX 3

An SPDX 3.0.0 or 3.0.1 document is a JSON-LD file with an `@context` and an `@graph` of elements.
nanobom reads these elements and ignores the others:

- The elements must be in the `@graph` list. A document without a `@graph` is refused with a
  `422`: reading it would give an empty inventory that looks like a valid one. A document that
  writes an element inside `rootElement`, `element`, `from`, `to`, `subject` or
  `security_assessedElement`, where an identifier belongs, is refused for the same reason. An
  embedded `creationInfo` is accepted.
- A `software_Package`, an `ai_AIPackage` or a `dataset_DatasetPackage` with a package URL is a
  component: `software_packageUrl`, or an external identifier of the type `packageUrl`. A
  package without one is skipped and counted. A package whose `software_primaryPurpose` is
  `file` or `operatingSystem` is skipped silently. Files and snippets are not components.
- The elements the document is about are the project, not components: the `rootElement` of the
  `SpdxDocument`, the `rootElement` of a collection found that way (such as a `software_Sbom`),
  and what a `describes` relationship from the document names. Only a graph without an
  `SpdxDocument` starts from each `software_Sbom`, so the SBOM of a library inside the document
  does not hide the library.
- When the document has several root packages, those with a valid package URL are components, and
  direct dependencies of the project when they are linked to another package. The others are skipped
  and counted, and keep their dependencies as those of the project. A single root package is always
  the project, and is neither a component nor counted as skipped. Packages with the same `spdxId`
  are one root.
- The license is the `simplelicensing_LicenseExpression` or the listed license
  (`expandedlicensing_ListedLicense`, or only its address `https://spdx.org/licenses/<identifier>`)
  that a `hasConcludedLicense` relationship reaches, or the one of `hasDeclaredLicense` when
  there is no concluded license. Several licenses are joined as for CycloneDX. `NOASSERTION`,
  `NONE` and the special elements `NoAssertionElement`, `NoneElement`, `NoAssertionLicense` and
  `NoneLicense` mean no license.
- The other forms of the expanded licensing profile are not read: a custom license
  (`CustomLicense`), a license set (`ConjunctiveLicenseSet`, `DisjunctiveLicenseSet`) and an
  operator (`OrLaterOperator`, `WithAdditionOperator`). When one of the licenses has such a form,
  or is not in the document, the component has no license: the declared license does not replace
  a concluded one that nanobom cannot read.
- The graph comes from relationships:

  | Relationship | Edge |
  | --- | --- |
  | `A dependsOn B`, `hasOptionalDependency`, `hasProvidedDependency`, `hasStaticLink`, `hasDynamicLink` | A depends on B |
  | `A contains B`, between two packages | A depends on B |
  | `contains` from the project, any other type | none |

  The rules of [SPDX 2](#spdx-2) for the edges from the project and for an identifier given to
  several packages apply. A `LifecycleScopedRelationship` counts like a `Relationship`. A
  relationship has one `from`: a relationship with several is ignored. A relationship to
  `NoneElement` or `NoAssertionElement` links nothing.
- A property that holds a list can hold one value, as JSON-LD compaction writes it. A `null`, a
  value of another type, or a relationship without one of its ends counts as absent. A list in
  place of an element of the `@graph` is ignored.
- The prefixes of the `@context` are not expanded: identifiers are read as written. A context
  that defines a prefix (`{"ex": "https://example.org/"}`) and an `spdxId` that uses it keep
  the prefixed form.
- An element of the `@graph` without a `type` (or `@type`, its JSON-LD name) is ignored. When an
  object repeats a property, nanobom uses the last text, or all the entries of the lists.
- The `spdxId` of the `SpdxDocument` is recorded with the upload as its serial number.

## Stored document

nanobom keeps the document of each accepted upload, exactly as received. For the
[Dependency-Track API](#dependency-track-api), the document is the one decoded from base64,
without the UTF-8 byte order mark that some clients add. A document that is refused is not kept.

| Kept with the upload | Content |
| --- | --- |
| Content | The bytes received, compressed with gzip |
| Media type | `application/vnd.cyclonedx+json` for CycloneDX, `application/spdx+json` for SPDX |
| Size | The number of bytes received |
| Digest | The SHA-256 digest of the bytes received, in lower-case hexadecimal |

The digest proves what nanobom received. Uploads made before nanobom kept documents have no
document. With `NANOBOM_DOCUMENT_RETENTION_DAYS` above 0, nanobom removes the content of the
document of an upload older than that many days, once a day. It keeps the media type, the size,
the digest and the time of the removal, and it never removes the document of the latest upload
of a project version. A project version that is deleted, or a project that is deleted, takes
its documents with it. How much space the documents use is explained in
[Architecture](../explanation/architecture.md#resources).

### Download a stored document

```text
GET /api/organizations/{organization}/projects/{project}/sbom
GET /api/organizations/{organization}/projects/{project}/uploads/{upload}/sbom
```

| Route | Returns |
| --- | --- |
| `.../sbom` | The document of the latest upload of a [project version](../explanation/concepts.md#versions). It takes `version` like an upload: without it, the latest version. An unknown version is a `404` |
| `.../uploads/{upload}/sbom` | The document of one upload. `{upload}` is the number of the upload. An upload of another project is a `404` |

Both routes accept the callers of the [read API](read-api.md#authentication): a
[token](#tokens) of either scope, in `Authorization: Bearer nanobom_…` or `X-Api-Key`, or the
session of a signed-in member of any role. The route `.../sbom` answers `PUT` for uploads and
`GET` for downloads.

The response is `200` with the document exactly as received:

| Header | Content |
| --- | --- |
| `Content-Type` | The media type kept with the document |
| `Content-Length` | The size of the document as received |
| `Content-Disposition` | `attachment; filename="{organization}-{project}-{version}-{upload}.cdx.json"`, or `.spdx.json` for SPDX. The organization and the project are their slugs as stored. The version is absent for the unnamed version. Characters other than letters, digits, `.`, `_` and `-` are replaced by `-` |
| `Repr-Digest` | `sha-256=:` and the SHA-256 digest of the document in base64, then `:` ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)) |
| `ETag` | The SHA-256 digest in lower-case hexadecimal, in quotes. The tag is strong, so nanobom does not compress the response, even when the client sends `Accept-Encoding`: `Content-Length` and `Repr-Digest` describe the bytes sent |
| `Cache-Control` | `private, no-cache`, as for every [read API](read-api.md#caching) response |

nanobom inflates the document while it sends it. If the stored content is damaged, the
connection is aborted, so that a client does not take a truncated document for a complete one.

A document that does not exist is a `404`, like a document of another organization: an upload
made before nanobom kept documents, or a latest upload without a document.

## Query parameters

| Parameter | Value | Effect |
| --- | --- | --- |
| `version` | 1 to 64 characters among letters, digits, `.`, `_`, `+`, `/` and `-` | The [project version](#versions) the SBOM describes; without it, the unnamed version |
| `latest` | `true` or `false` | `true` makes the version the latest; `false` keeps a version this upload creates from becoming the latest |
| `support_ends_on` | a date, `YYYY-MM-DD` | Sets the [end of support](versions.md#support-period) of the version, as the last supported day in UTC; without it, the date is unchanged |
| `source_commit` | text, up to 300 characters | The commit the SBOM was built from, shown in the upload history |
| `image_tag` | text, up to 300 characters | The container image tag the SBOM describes, shown in the upload history |
| `wait` | `true` or `false` | Wait for the project's evaluation and return it |
| `fail_on` | `critical`, `high`, `medium`, `low`, `exploited` or `license`, or several separated by commas | Fail the upload when one of these thresholds is reached; implies `wait` |
| `minimum_quality` | a whole number from 0 to 100 | Fail the upload when the [quality score](sbom-quality.md#score) of the SBOM is lower; does not imply `wait` |
| `quality_profile` | `minimum_elements` (default) or `tr_03183` | The profile `minimum_quality` applies to; refused without `minimum_quality` |

All are optional. Empty `source_commit` and `image_tag` count as absent; control characters are
refused. `version` is trimmed and case-sensitive (`2.4-RC1` and `2.4-rc1` are two versions); an
empty `version` is refused. Each `fail_on` value is trimmed and case-insensitive
(`fail_on=high,license`); `wait` and `latest` accept exactly `true` or `false`.
`quality_profile` is trimmed and case-insensitive, and accepts hyphens for underscores
(`tr-03183`).
`support_ends_on` is trimmed and must be a calendar date: a blank value is refused, so an upload
cannot clear a date (use **Clear** in the **Support period** card of the project page). Invalid
parameters are refused with a `422` before the body is read, so nothing is stored.

## Versions

A project has one or more versions, each with its own components, findings and triage
([concepts](../explanation/concepts.md#versions)). The version of an upload is the `version`
parameter only: nanobom never reads it from the SBOM (CycloneDX `metadata.component.version`
or SPDX `versionInfo`).

- Without `version`, the upload goes to the **unnamed version**, the only version of a project
  that never names one.
- The first upload naming a version creates it. A project created by an upload starts with the
  version the upload names, without an unnamed version next to it. A project created in the
  interface or with `nanobom project create` starts with an unnamed version; if it has received
  nothing when the first upload names a version, it is renamed to that version instead of
  staying next to it, empty.
- One version of each project is the **latest**: the one the project page, the
  [read API](read-api.md) and the [VEX export](vex-api.md) show unless they are asked for
  another. A version the upload creates becomes the latest, unless `latest=false`;
  `latest=true` makes the version uploaded to the latest, whether it is new or not. Without
  `latest`, an existing version keeps its flag, and `latest=false` on an existing version
  changes nothing: a project always has exactly one latest version.
- A new version starts with the open and ignored findings of the latest version, with their
  status, ignore and first-seen date. The run that follows the upload then compares them with
  the new SBOM, like any findings: those whose component is gone are fixed. They are never
  announced as new. Fixed findings are not copied
  ([why](../explanation/concepts.md#versions)).
- An upload to an [inactive version](versions.md#states) makes it active again.
- `support_ends_on` sets the [end of support](versions.md#support-period) of the version uploaded
  to, a new one included. An upload without it leaves the date as it is.
- A project has at most **50 active versions**. An upload that would create the 51st, or make
  an inactive version active past 50, first makes the active version uploaded to the longest
  ago inactive (never the latest one), and proceeds ([the cap](versions.md#the-cap)). Nothing
  is deleted.

Versions are also made inactive, marked latest and deleted in the interface
([Project versions](versions.md#changes)).

The run after an upload evaluates every active version of the project; the [evaluation](#the-evaluation-object)
returned, and `fail_on`, judge the version uploaded only.

### `fail_on` thresholds

| `fail_on` | Fails (`409`) when an open finding is |
| --- | --- |
| `critical` | critical |
| `high` | high or critical |
| `medium` | medium, high or critical |
| `low` | low, medium, high or critical (anything but unknown) |
| `exploited` | known exploited, whatever its severity |
| `license` | not a finding: a component has a license the organization's [license policy](license-policy.md) forbids |

Ignored findings do not count. Findings of unknown severity (`open.unknown`) never reach a
severity threshold, not even `low`. `exploited` needs exploitation data: with
`NANOBOM_EXPLOITATION_DATA=false` it is refused with a `422`.

With several thresholds, the upload fails when any of them is reached, and `error` names each
one, separated by `; ` (`1 open finding at or above high; 3 components have forbidden
licenses`).

`license` counts only `forbid` verdicts: licenses the policy warns about never fail the upload,
and an organization without a policy always passes. Licenses come from the uploaded SBOM, not
from the run, so a run that fails or times out does not fail `fail_on=license` alone; with a
vulnerability threshold as well, it fails with `503` as before.

## Waiting for the evaluation

Without `wait` or `fail_on`, the request returns as soon as the SBOM is stored, and the project
is checked in the background (unless `NANOBOM_RUN_AFTER_UPLOAD` is `false`, in which case it waits
for the next scheduled run).

With `wait=true` or `fail_on`, the request returns once a run of the project that **started after
the upload** has finished, and the response gets an `evaluation` object. Runs execute one at a
time, so a waiting upload can queue behind a long scheduled run. The wait is bounded by
`NANOBOM_UPLOAD_WAIT_SECONDS` (300 by default); past it, the response says `timed_out` and the run
still completes in the background. Waiting runs the project even when `NANOBOM_RUN_AFTER_UPLOAD`
is `false`.

At most `NANOBOM_MAX_WAITING_UPLOADS` uploads (32 by default) wait at once. Another upload with
`wait` or `fail_on` is refused with a `503` and a `Retry-After` header before its body is parsed,
so nothing is stored and it can be sent again unchanged. The body is still received first, up to
`NANOBOM_MAXIMUM_SBOM_SIZE`. Uploads without `wait` or `fail_on` are
not limited.

The token is checked again when the wait ends. If it was revoked or renewed meanwhile, or deleted
with its project or organization, the upload answers `401` with no evaluation, as an invalid token would,
and VEX statements in the SBOM are not imported. The SBOM, accepted while the token was valid,
stays stored.

When exploitation data is on, the run refreshes the KEV, EUVD and EPSS data of the CVEs it found before
the upload is answered, so `fail_on=exploited` sees a vulnerability first reported by this very
run. That refresh is bounded to 60 seconds. Webhooks are sent after waiting uploads are answered.

## Response

A successful upload returns `201 Created` when it created the project, `200 OK` otherwise:

```json
{
  "organization": "acme",
  "project": "web",
  "project_id": 3,
  "project_created": false,
  "version": "2.4",
  "version_created": false,
  "upload_id": 58,
  "component_count": 212,
  "components_without_purl": 2,
  "skipped": [
    { "name": "internal-tool", "version": "1.2.0", "reason": "no package URL" },
    { "name": "vendored-lib", "version": null, "reason": "invalid package URL \"pkg:foo\": …" }
  ],
  "quality": {
    "components": 214,
    "scores": { "minimum_elements": 58, "tr_03183": 31 },
    "checks": [
      { "id": "sbom_author", "scope": "document", "profiles": ["minimum_elements"], "met": 0, "total": 1 },
      { "id": "component_hash", "scope": "component", "profiles": ["minimum_elements"], "met": 12, "total": 214 }
    ]
  },
  "evaluation": {
    "status": "succeeded",
    "run_id": 42,
    "open": { "critical": 0, "high": 2, "medium": 5, "low": 1, "unknown": 0 },
    "known_exploited": 1,
    "findings": [
      {
        "vulnerability": "GHSA-35jh-r3h4-6jhm",
        "component": "pkg:npm/lodash@4.17.20",
        "severity": "high",
        "known_exploited": true,
        "exploited_sources": ["kev", "euvd"],
        "euvd_id": "EUVD-2021-9696",
        "introduced_via": ["web-framework"],
        "url": "https://nanobom.example.org/findings/17"
      }
    ],
    "licenses": {
      "forbidden": 1,
      "warned": 2,
      "violations": [
        {
          "component": "pkg:npm/left-pad@1.3.0",
          "name": "left-pad",
          "version": "1.3.0",
          "license": "MIT AND GPL-3.0-only",
          "verdict": "forbid",
          "licenses": ["GPL-3.0-only"]
        }
      ]
    }
  }
}
```

| Field | |
| --- | --- |
| `organization`, `project` | The slugs, normalized to lower case |
| `project_id`, `upload_id` | Identifiers in nanobom |
| `project_created` | Whether this upload created the project |
| `version` | The [version](#versions) uploaded to; `""` for the unnamed version |
| `version_created` | Whether this upload created the version (always `true` when it created the project) |
| `component_count` | Distinct components stored (by package URL) |
| `components_without_purl` | Components skipped for a missing or invalid package URL |
| `skipped` | The first 100 of them, with `name`, `version` and `reason` |
| `quality` | How well the SBOM fills the data elements that public guidance expects, see below |
| `evaluation` | Only with `wait` or `fail_on`, see below |
| `vex` | Only when the SBOM carries VEX statements: what importing them did, as in the [VEX API](vex-api.md#response) |
| `error` | Only when the upload fails, as `{"error": "…"}` alone or next to the fields above |

### The `quality` object

The result of the [SBOM quality checks](sbom-quality.md): the SBOM against the data elements of
the 2026 Minimum Elements for a Software Bill of Materials and of BSI TR-03183-2. It is in every
successful response and does not depend on `wait`. nanobom never refuses an SBOM because of it.

| Field | |
| --- | --- |
| `components` | The components that the component checks count: the packages the SBOM lists, whether nanobom stores them or not |
| `scores` | One score from 0 to 100 for each profile: `minimum_elements` and `tr_03183`. A score is the mean coverage of the checks of the profile, rounded down, see [Score](sbom-quality.md#score) |
| `checks` | Every check, in a fixed order, with `id`, `scope` (`document` or `component`), `profiles` (the profiles that require it, empty for an informational check), `met` and `total` |

A check is missing when `met` is lower than `total`. For a document check, `total` is 1.

With `minimum_quality`, the upload fails with `409` when the score of the chosen profile is lower
than the value. The score comes from the parsed SBOM: the check does not wait for the run and
works with or without `wait`. The SBOM is stored. The upload also fails when the SBOM lists no
component, or when it has no quality result, so that a gate never passes on missing data. Every
format that nanobom accepts has a result: the second case is a safeguard. A `minimum_quality` of 0 never fails. Without
`minimum_quality`, nanobom accepts every SBOM whatever its score.

The answer is `409` even when `fail_on` is set and the evaluation did not complete, because the
score does not depend on the run and a retry cannot change it. The `error` field then lists both
reasons.

### The `evaluation` object

| Field | |
| --- | --- |
| `status` | `succeeded`; `failed` when the run could not complete (OSV unreachable, for example); `timed_out` when it did not finish within `NANOBOM_UPLOAD_WAIT_SECONDS` |
| `run_id` | The run's identifier, `null` when timed out |
| `open` | The **open** findings of the version uploaded by severity (`critical`, `high`, `medium`, `low`, `unknown`); ignored findings are not counted |
| `known_exploited` | How many open findings are known exploited, according to CISA KEV or the ENISA EUVD |
| `findings` | The open findings, most severe first, known exploited first within a severity, then by EPSS score; at most 100, so a long list drops the least severe. Each has `vulnerability`, `component` (package URL), `severity`, `known_exploited`, `exploited_sources`, `euvd_id`, `introduced_via` and `url` (the finding's page) |
| `findings[].exploited_sources` | The lists that name a CVE of the finding as exploited: `kev` (CISA), `euvd` (ENISA); more lists can be added later, so ignore values you do not know; empty when `known_exploited` is `false` |
| `findings[].euvd_id` | The EUVD identifier (`EUVD-YYYY-NNNNN`) of a CVE that the EUVD lists as exploited, or `null` |
| `findings[].introduced_via` | The names of the project's direct dependencies that lead to the component, sorted; the component's own name when it is one; empty when the SBOM's dependency graph does not say ([Dependency paths](../explanation/dependency-paths.md)) |
| `licenses` | Only when the organization has an active [license policy](license-policy.md), whatever `fail_on` says: `forbidden` and `warned`, the number of components with each verdict, and `violations`, the first 20 of them, forbidden first, then by name |
| `licenses.violations[]` | `component` (package URL), `name`, `version`, `license` (as read from the SBOM, `null` when it gave none), `verdict` (`forbid` or `warn`) and `licenses`, the identifiers that lead to the verdict (empty when the action for unknown licenses alone gives it) |

`open` and `findings` describe the findings of the version uploaded as they are when the
response is written; other versions of the project do not count.
After a `failed` or `timed_out` evaluation, they are the findings of the previous successful run,
not of this SBOM.

## Status codes

| Status | When | What to do |
| --- | --- | --- |
| `200` | The SBOM replaced the components of the version | |
| `201` | The SBOM created the project | |
| `401` | No `Authorization: Bearer` header, or a token that is unknown or revoked, including one revoked while the upload waited and a project's upload token since renewed | Check the secret in CI; the response has a `WWW-Authenticate: Bearer` header |
| `403` | A project token used for another existing project, or a read token | Use that project's slug, or an organization token; upload with a token of the upload scope |
| `404` | The organization does not exist or is not the token's; or a project token used for a project that does not exist | Check the organization slug in the URL; create the project first, in the interface or with an organization token |
| `409` | With `fail_on`: the evaluation succeeded and open findings reach a threshold, or, with `license`, a component has a forbidden license | Fix or triage the findings listed in `evaluation.findings`; replace the components listed in `evaluation.licenses.violations`, or change the policy |
| `409` | With `minimum_quality`: the score of the SBOM on the profile is lower, or the SBOM lists no component | Fill the missing elements listed in `quality.checks`, fix the generator, or lower the minimum |
| `413` | The body is larger than `NANOBOM_MAXIMUM_SBOM_SIZE` (16 MiB by default) | Raise the limit, or split the SBOM; this error's body is plain text, not JSON |
| `422` | Invalid parameter, invalid project slug, or invalid document (not JSON, neither CycloneDX nor SPDX, unsupported version) | Read `error` |
| `500` | A database error | See the server's logs |
| `503` | With a `fail_on` threshold other than `license`: the evaluation failed or timed out, so the findings are not up to date, unless the quality gate also fails, which gives `409` | Retry later; see [Troubleshoot](../how-to/troubleshoot.md#upload-answers-503) |
| `503` | With `wait` or `fail_on`: `NANOBOM_MAX_WAITING_UPLOADS` uploads are already waiting; the response has a `Retry-After` header (in seconds) | Send the upload again after `Retry-After`; nothing was stored |

The `409` and `503` responses still stored the SBOM, except a `503` for too many waiting uploads:
the inventory is up to date even when the gate fails. So did a `401` for a token revoked while
the upload waited. A `422` for a parameter is answered before anything is stored.

## Error messages

API messages are always in English, whatever the instance's users read: they end up in CI logs.
Values of the document they quote (a version, the part of the document a parse error names) are
cut to 200 characters, followed by `…`.

| Status | `error` |
| --- | --- |
| `401` | `a valid upload token is required in the Authorization header (Bearer)` |
| `403` | `this token does not allow uploads to this project` |
| `403` | `this token is read-only: uploads need a token with the upload scope` |
| `404` | `not found` |
| `422` | `wait must be true or false` (or `latest must be …`) |
| `422` | `the version must be 1 to 64 characters: letters, digits, '.', '_', '+', '/' or '-'` |
| `422` | `fail_on must be critical, high, medium, low, exploited or license, or several of them separated by commas` |
| `422` | `minimum_quality must be a whole number from 0 to 100` |
| `422` | `quality_profile must be minimum_elements or tr_03183`, or `quality_profile needs minimum_quality` |
| `422` | `fail_on=exploited needs exploitation data (NANOBOM_EXPLOITATION_DATA)`: exploitation data is off on this instance, so no finding could ever be known exploited and the gate would always pass |
| `422` | `the source commit must be at most 300 printable characters` (or `the image tag …`) |
| `422` | `the project slug must be 1 to 64 characters: letters, digits, '.', '_' or '-', starting with a letter or a digit` |
| `422` | `the SBOM is not valid JSON: …` |
| `422` | `XML SBOMs are not supported: generate the SBOM as CycloneDX JSON or SPDX JSON` |
| `422` | `SPDX tag-value documents are not supported: generate the SBOM as SPDX JSON (SPDX 2.2, 2.3 or 3.0) or CycloneDX JSON` |
| `422` | `SPDX RDF documents are not supported: generate the SBOM as SPDX JSON (SPDX 2.2, 2.3 or 3.0) or CycloneDX JSON` |
| `422` | `the SBOM must be a CycloneDX JSON document (bomFormat "CycloneDX"), an SPDX 2 JSON document (spdxVersion "SPDX-2.3") or an SPDX 3 JSON-LD document (an @context that names the SPDX 3 version)` |
| `422` | `unsupported CycloneDX version "1.2"; supported versions are 1.3, 1.4, 1.5, 1.6, 1.7` |
| `422` | `unsupported SPDX version "SPDX-3.1.0"; supported versions are SPDX-2.2, SPDX-2.3, SPDX-3.0.0, SPDX-3.0.1, in JSON` |
| `422` | `invalid CycloneDX document: …` |
| `422` | `invalid SPDX document: …` |
| `422` | `the SPDX 3 document has no @graph list: nanobom reads the elements of a JSON-LD document only from that list, so write every element in it` |
| `422` | `the SPDX 3 document writes an element inside the property rootElement: nanobom reads only identifiers there, so move the element to the @graph list and write its spdxId in the property` (also `element`, `from`, `to`, `subject` and `security_assessedElement`) |
| `409` | `the minimum_elements quality score is 74, below the minimum 80` (or `the tr_03183 quality score …`) |
| `409` | `the SBOM lists no component, so the quality gate cannot pass` |
| `503` | `the evaluation did not complete` |
| `503` | `too many uploads are waiting for their evaluation (at most 32, NANOBOM_MAX_WAITING_UPLOADS): nothing was stored, retry later` |

## Dependency-Track API

nanobom also answers the upload requests of Dependency-Track's API, for clients written for it
(see [Upload with Dependency-Track clients](../how-to/dependency-track-clients.md), and
[Dependency-Track compatibility](../explanation/dependency-track.md) for what the mapping
implies). The document, the [tokens](#tokens), the size limit and the run after the upload are
the same as above.

### Requests

```text
PUT  /api/v1/bom                 JSON body, the SBOM base64-encoded in "bom"
POST /api/v1/bom                 multipart/form-data, the SBOM in the "bom" part
GET  /api/v1/bom/token/{token}   processing status of an upload
GET  /api/v1/event/token/{token} same as above
X-Api-Key: nanobom_…
```

The upload token goes in `X-Api-Key`; `Authorization: Bearer nanobom_…` is accepted too. The
organization is the token's.

| Field | Value | Effect |
| --- | --- | --- |
| `projectName` | text | The project slug: trimmed and folded to lower case, then 1 to 64 characters among letters, digits, `.`, `_` and `-`, starting with a letter or a digit. Required |
| `projectVersion` | 1 to 64 characters among letters, digits, `.`, `_`, `+`, `/` and `-` | The [project version](#versions), like the native `version`; blank or missing, the unnamed version |
| `isLatest` (form), `isLatestProjectVersion` (JSON) | `true` or `false` | Like the native `latest`: `true` makes the version the latest, `false` keeps a new version from becoming it; missing, a new version becomes the latest |
| `autoCreate` | `true` or `false` (default) | Create the project if it does not exist (organization tokens only). Without it, a missing project is a `404` |
| `bom` | base64 text (`PUT`), file or text part (`POST`) | The CycloneDX or SPDX JSON [document](#the-document). In `PUT`, line breaks in the base64 text are ignored. A UTF-8 byte order mark is removed. In `POST`, only the first `bom` part is read |
| `project` | UUID | Refused with a `400` when `projectName` is missing; ignored otherwise |
| `projectTags`, `parentUUID`, `parentName`, `parentVersion`, `isActive` | | Accepted and ignored; an upload makes its version active whatever `isActive` says |

In `PUT`, the body is parsed as JSON whatever its `Content-Type`; `autoCreate` and
`isLatestProjectVersion` may be booleans or strings (`"true"`). In `POST`, `autoCreate` and
`isLatest` are `true` when the field reads `true` in any case, `false` otherwise.

The decoded SBOM may be at most `NANOBOM_MAXIMUM_SBOM_SIZE` MiB, like a native upload. The `PUT`
body may be larger, for the base64 encoding (a third more) and for the line breaks of wrapped
base64 (about 5% more), plus 64 KiB for the other fields. Like Dependency-Track, nanobom
requires the base64 text to be padded (`=`).

### Response

A stored upload answers `200 OK`, whether or not it created the project:

```json
{ "token": "0b8f3c2e-5d1a-4c47-9e0b-3a6f1d2c4b5e" }
```

The processing status endpoints answer `200 OK` with:

```json
{ "processing": true }
```

`processing` is `true` from the upload until the run of the project it queued has finished,
including the refresh of exploitation data, or until `NANOBOM_UPLOAD_WAIT_SECONDS` have passed.
It is `false` for an unknown token: a finished one, one issued before the server restarted, one
of another organization, and every token when `NANOBOM_RUN_AFTER_UPLOAD` is `false`. Both
endpoints need a valid token in `X-Api-Key`.

### Status codes

Error bodies are plain text, as Dependency-Track's, except invalid documents, which are RFC 9457
problems (`Content-Type: application/problem+json`):

```json
{ "status": 400, "title": "The uploaded BOM is invalid", "detail": "the SBOM is not valid JSON: …" }
```

| Status | When | Body |
| --- | --- | --- |
| `200` | The SBOM replaced the components of the version | `{"token": …}` |
| `400` | No `projectName` (`projectName is required`), a project given by UUID only (`nanobom cannot find projects by UUID: send projectName (the nanobom project slug) instead of project`), a `projectName` that cannot be a slug (`projectName "…" cannot be a nanobom project slug: …`), a `projectVersion` nanobom cannot name a version with (`the version must be 1 to 64 characters: …`), a request that is not JSON (`invalid upload request: …`), `bom` not base64 (`The BOM must be Base64 encoded`), no SBOM (`No BOM file provided.`) | Plain text |
| `400` | An invalid document: any [document error](#error-messages) of the native API, XML and SPDX tag-value included | Problem |
| `401` | No `X-Api-Key`, or a token that is unknown or revoked | `a valid nanobom upload token is required in the X-Api-Key header` |
| `403` | A project token used for another existing project | `Access to the specified project is forbidden` |
| `403` | A read token | `This nanobom token is read-only: uploads need a token with the upload scope.` |
| `404` | A missing project without `autoCreate`, or with a project token | `The project could not be found.` |
| `409` | `autoCreate` and another upload created the same project first: send the upload again | `the project "…" already exists` |
| `413` | An SBOM larger than `NANOBOM_MAXIMUM_SBOM_SIZE` | Plain text |
| `500` | A database error | `internal error` |

The status endpoints answer `400` (`the token must be a UUID`) for a token that is not a UUID,
and `401` like uploads.
