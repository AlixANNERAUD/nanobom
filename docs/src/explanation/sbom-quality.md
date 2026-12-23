# SBOM quality

An SBOM that lists only names and versions is enough to match vulnerabilities, which is all that
nanobom needs. It is not enough for other uses of an SBOM: to know who produced a component, to
check a file against its hash, to review licences, or to hand the SBOM to a customer or an
authority. Public guidance now sets a minimum for these uses, and nanobom measures an upload
against it.

## Two lists

The "2026 Minimum Elements for a Software Bill of Materials" were published in July 2026 by CISA
and agencies of many countries, ANSSI and BSI among them. They replace the 2021 minimum elements
of NTIA. The new list adds, among others, hashes, licences, the generation tool and the
generation context.

BSI TR-03183-2 is stricter and more precise. It names the exact field for each element in both
formats. It also sets a lower limit for the format version: CycloneDX 1.6 and SPDX 3.0.1.

nanobom keeps the two lists apart, as two profiles with one score each. The profiles overlap
but differ. Many SBOM generators do not write the SHA-512 hash or the file properties that
TR-03183-2 requires, so a document can score well on the minimum elements and poorly on
TR-03183-2. Choose the profile that your customers or your authority use.
See [SBOM quality checks](../reference/sbom-quality.md) for the list of checks.

## Why nanobom does not reject an SBOM

Most SBOMs in use today do not meet either list. A server that refused them would make an
upload fail for a reason that the person who runs the pipeline often cannot change: the fields
come from the generator. nanobom accepts the document, reports what is missing and lets the
organization decide. A pipeline that wants a hard limit can set one with the `minimum_quality`
parameter of the [upload API](../reference/upload-api.md#query-parameters).

## Why the check runs at upload time

The parser already holds the document, so the check costs little. For SPDX 2, nanobom reads the
fields of the check separately: a field that it cannot read counts as missing and never makes an
upload fail. The check depends on nothing else: the result of an upload does not change when the
guidance changes or when another feature of nanobom stores the document.

The price is that the check does not run again on an old upload. nanobom stores the counts of
each check with the upload. It also stores the original document. The
[document retention](../how-to/document-retention.md) setting can remove its content, and
nanobom does not recompute the result from it. A later version could run the same parser over the stored
documents that remain, for example to add a check that a later version of the guidance requires.
The stored counts would then be replaced.

## What a score means

A score is the share of the checked data that the SBOM holds. A component check counts the
components that meet it, so one component without a hash lowers the score of the check a little,
and an SBOM with no hashes at all lowers it fully. All checks weigh the same. A score of 100
means that every checked element is present. It does not cover the elements that nanobom does
not check, such as the described component, files and the operating system.

The score measures how complete the data is. It does not measure whether the data is correct.
A generator can write a licence that is wrong, and nanobom reads it as present.

## Formats

CycloneDX and SPDX do not offer the same fields. SPDX 2.2 and 2.3 have no field for the lifecycle
phase of the generation, for a signature or for the properties of TR-03183-2, so an SPDX 2
document cannot meet these checks, whatever the generator does. SPDX 2 can say `NONE` or
`NOASSERTION` for the dependencies of one package. That is only a part of the completeness of the
dependency relations, and nanobom does not read it. TR-03183-2 also asks for CycloneDX 1.6 or
later, or SPDX 3.0.1 or later, so no SPDX 2 document, no SPDX 3.0.0 document and no CycloneDX
document older than 1.6 meets `sbom_format_version`. The
reference page lists the fields that each format uses for each check.
