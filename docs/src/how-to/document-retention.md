# Limit the storage of SBOM documents

nanobom keeps the document of every accepted upload, without limit, because the Cyber
Resilience Act asks a manufacturer to keep the SBOM of a product for years. A project that
uploads at every build makes the database grow with each upload
([Architecture](../explanation/architecture.md#resources)). A retention removes the content of
old documents and keeps what proves them.

## Estimate the cost

The database grows by the compressed size of each document. A JSON SBOM usually compresses to
between one fifth and one tenth of its size. Take the size of one of your SBOMs, divide it by
five, and multiply by the number of uploads a day and by 365.

## Turn the retention on

Set the number of days after which the content of a document is removed:

```sh
NANOBOM_DOCUMENT_RETENTION_DAYS=365
```

Restart nanobom. It runs a pass at startup and then once a day. The log line `old SBOM
documents removed` gives the number of documents of each pass. With `0`, the default, no pass
runs. The value is at most 36500 days.

A pass removes the content of the document of every upload older than the period, except:

- the document of the latest upload of each project version, however old, because it describes
  what the version is made of now;
- a document that is already removed.

An upload without a version name still belongs to the unnamed version, and so it is protected
like the others. An upload made before nanobom had versions belongs to no version: nothing
protects its document.

Upload to a release version only once. If you upload to it again after the release, the SBOM
that you shipped is no longer the latest upload of the version, and a pass can remove its
content after the period. Export the [audit archive](audit-archive.md) of the release before
that, or upload the next builds to another version.

nanobom keeps the media type, the size and the SHA-256 digest of a removed document, with the
time of the removal. The upload history shows it
(`document.available` is `false` in the [read API](../reference/read-api.md#uploads)), and an
[audit archive](audit-archive.md) lists it with its digest and the reason `removed`. A request
for the document itself is a `404`.

An audit archive that was asked for with `documents=all` and is being sent while a pass runs
can fail: nanobom aborts the download, and the log says that the document of an upload was
removed meanwhile. Download the archive again after the pass.

## Check the period against your obligations

A removal cannot be undone: the content is not recoverable, except from a backup made earlier.
Before you set a period, check how long you must keep the SBOM of a release. The Cyber
Resilience Act asks for at least 10 years, or the support period of the product if it is
longer. If your obligation is longer than the storage you accept, export an
[audit archive](audit-archive.md) of each release when you publish it and keep the archive
elsewhere.

Deleting a project version or a project deletes its documents at once, whatever the retention.

## Free the disk space

Removing content frees space inside the database. A SQLite file does not shrink by itself: stop
nanobom and run `VACUUM` on the file with `sqlite3`, or restore a backup made with
`nanobom backup`, which writes a compact copy. PostgreSQL returns the space with its own
vacuum.
