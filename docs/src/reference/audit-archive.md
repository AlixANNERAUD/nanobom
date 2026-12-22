# Audit archive

The audit archive of a [project version](../explanation/concepts.md#versions) is one ZIP file.
It holds what a manufacturer shows to an auditor or a market surveillance authority for that
version: the SBOM documents as nanobom received them, a VEX document, the vulnerability report
and the history of the findings. The SBOM is part of the technical documentation that a
manufacturer keeps and gives to market surveillance authorities (Regulation (EU) 2024/2847,
Article 13(13) and Annex VII, point 8). The steps to produce and check an archive are in
[Export an audit archive](../how-to/audit-archive.md).

## Endpoint

```text
GET /api/organizations/{organization}/projects/{project}/audit-archive
```

| Parameter | Value | Effect |
| --- | --- | --- |
| `version` | The name of a [project version](../explanation/concepts.md#versions); an empty `version=` names the unnamed version | The version to export; without it, the latest version. An unknown version is a `404` |
| `documents` | `all` or `latest` | `all` (the default) puts the document of every upload to the version in the archive. `latest` puts the document of the newest upload only. Another value is a `422` |

Callers are those of the [read API](read-api.md#authentication): a [token](upload-api.md#tokens)
of either scope, in `Authorization: Bearer nanobom_…` or `X-Api-Key`, or the session of a
signed-in member of any role. The **Audit archive** button of the project page links to this
endpoint, for the version the page shows. Anything out of the caller's reach is a `404`.

The response is `200` with `Content-Type: application/zip` and
`Content-Disposition: attachment; filename="{organization}-{project}-{version}-audit.zip"`. The
version is absent from the name for the unnamed version, and characters other than letters,
digits, `.`, `_` and `-` are replaced by `-`. Like every [read API](read-api.md#caching)
response, it is `Cache-Control: private, no-cache`. It varies on `Cookie`, `Authorization`,
`X-Api-Key` and `Accept-Language`, since the report follows the language of the request.

nanobom does not load all the documents at once. It builds the archive while it sends it, and
reads the SBOM documents from the database one at a time. The manifest, the generated entries
and the list of entries still to send stay in memory, and they grow with the number of uploads.
The response has no `Content-Length`. If nanobom cannot complete the archive, for example
because a retention removed a document after the export started, it aborts the connection, so
that a client does not take a truncated download for a complete archive.

nanobom reads the findings, the uploads and the documents with separate queries, not in one
transaction. A change made while the export runs can show in one entry and not in another.

## Entries

| Entry | Content |
| --- | --- |
| `manifest.json` | The first entry. See [Manifest](#manifest) |
| `sbom/{time}-{upload}.cdx.json` or `.spdx.json` | One SBOM document, exactly as nanobom received it. `{time}` is the time of the upload in UTC (`20261109T081240Z`) and `{upload}` the number of the upload |
| `vex.cdx.json` | The findings of the version as a CycloneDX 1.6 VEX document, as the [VEX export](vex-api.md#export) returns it |
| `report.html` | The [vulnerability report](report.md) of the version, in the language of `Accept-Language` (English by default), with its stylesheet inlined |
| `finding-history.json` | The findings of the version, by vulnerability identifier then package URL, each with its events, oldest first |

Entries are compressed with deflate and have UTF-8 names. All carry the time of the export.

Each finding of `finding-history.json` has `finding`, `vulnerability`, `purl`, `status`,
`first_seen_at`, `last_seen_at`, `fixed_at` and `events`. Each event has `at`, `kind`
(`opened`, `fixed`, `reopened`, `ignored`, `restored`, `ignore_expired` or `inherited`),
`actor` (the username of the member), `token` (the name of the upload token that imported the
change from a VEX document), `reason`, `justification` and `run` (the number of the run).

A finding that a version inherited from an earlier one has only an `inherited` event in the
archive of the later version. Its earlier events are not in that archive. The `reason` of the
`inherited` event is the name of the version the finding comes from, and its archive holds the
earlier events. Its `justification` is that of the ignore that the finding was copied with.

## Manifest

| Field | Content |
| --- | --- |
| `format` | `nanobom-audit-archive` |
| `format_version` | `1`. A change that removes or renames a field raises it |
| `generated_at` | The time of the export |
| `nanobom_version` | The version of nanobom that wrote the archive |
| `organization` | The slug of the organization |
| `project` | `slug` and `name` of the project |
| `version` | The version name; `""` for the unnamed version |
| `documents` | `all` or `latest`, as requested |
| `files` | `name`, `size` and `sha256` of `vex.cdx.json`, `report.html` and `finding-history.json` |
| `sbom` | The uploads considered, oldest first. See below |

Each item of `sbom`:

| Field | Content |
| --- | --- |
| `upload` | The number of the upload |
| `uploaded_at`, `specification_version`, `serial_number`, `source_commit`, `image_tag` | What the [upload history](read-api.md#uploads) says about the upload |
| `uploaded_by_token` | The name of the [upload token](upload-api.md#tokens) that sent the upload; `null` once the token is deleted |
| `media_type`, `size`, `sha256` | The media type, the size and the SHA-256 digest of the document as received, in lower-case hexadecimal; `null` when the upload has no document |
| `removed_at` | When a retention removed the content of the document; `null` if it did not |
| `file` | The entry that holds the document; `null` when it is not in the archive |
| `omitted` | Why the document is not in the archive: `no_document` when the upload was made before nanobom kept documents, `removed` when a retention removed it; else `null` |

A removed document keeps its size and its digest in the manifest. The digests prove what
nanobom received, whether or not the document is still in the archive.

The manifest is not signed. Its digests show that the entries are what the manifest says. They
do not show who made the archive or that nobody replaced the manifest with its entries. To
prove that, record the SHA-256 digest of the ZIP file where you keep your records, or sign the
file.

## Limits

- The archive is a ZIP file without ZIP64. It holds at most 65,534 entries, and neither the
  archive nor an entry reaches 4 GiB. nanobom checks the number of entries and an upper bound
  of the size before it sends the first byte. A version that exceeds them is a `422` with a
  message that names `documents=latest`.
- The SBOM documents are copied from the database as they are stored, compressed. nanobom does
  not check their digest again while it writes the archive.
- The archive shows the findings as they are at the time of the export, not as they were when
  an upload was made.
