# Export an audit archive

An auditor or a market surveillance authority may ask for the technical documentation of a
release, which includes its SBOM. nanobom exports one ZIP file per [project
version](../explanation/concepts.md#versions) with the SBOM documents it received, a VEX
document, the vulnerability report and the history of the findings. The format is in the
[Audit archive reference](../reference/audit-archive.md).

## Before you start

- The version must have received an SBOM. An archive of a version without an upload is a `404`.
- nanobom keeps the document of each upload made since it stores documents. An upload made
  earlier has no document: the manifest lists it as `no_document`. A document that a
  [retention](document-retention.md) removed is listed as `removed`, with its digest.

## Download the archive

From the interface: open the project, choose the version, and select **Audit archive**. Any
member, viewers included, can download it.

From a script or CI, with a token of the project or its organization, of either scope (a
[read token](../explanation/tokens.md) is enough):

```sh
curl -fsS -H "Authorization: Bearer $NANOBOM_TOKEN" \
  -o web-2.4-audit.zip \
  "https://nanobom.example.org/api/organizations/acme/projects/web/audit-archive?version=2.4"
```

Use `-f`: if nanobom cannot complete the archive, it aborts the connection, and `curl` then
fails instead of saving a partial file.

A version that CI uploads to at every build has many documents. Add `documents=latest` to put
the newest one only in the archive. The manifest still lists the other uploads, with the
digest of each. If a version has too many documents for a ZIP file, nanobom answers `422`
and names this parameter.

## Check the archive

Read the manifest, then compare the digests with the files:

```sh
unzip -q web-2.4-audit.zip -d web-2.4-audit
cd web-2.4-audit
jq -r '.sbom[] | select(.file) | "\(.sha256)  \(.file)"' manifest.json | sha256sum -c -
jq -r '.files[] | "\(.sha256)  \(.name)"' manifest.json | sha256sum -c -
```

Each SBOM document must match the digest that nanobom computed when it received it. It must
also match the file your CI produced: compare it with the `sha256sum` of that file.

## Hand over the archive

Give the whole ZIP file. Before you send it, check that:

- the version in `manifest.json` is the release the auditor asks about;
- `report.html` and `vex.cdx.json` show the findings you accept to share: they include the
  reasons of the ignores that members recorded, and the usernames in `finding-history.json`.
  If you remove or change a file to hide something, its digest in `manifest.json` no longer
  matches and `sha256sum -c` reports it. Name the files you changed in your answer, so the
  auditor does not read the mismatch as damage;
- the uploads in `manifest.json` cover the build of the release. The commit and the image tag
  of each upload are in the manifest.

The archive is a snapshot of the current findings. Export it again if a run or a triage changed
the findings since.

The manifest is not signed. Record the SHA-256 digest of the ZIP file (`sha256sum`) with your
records of the release, or sign the file, so that you can show later that it did not change.
