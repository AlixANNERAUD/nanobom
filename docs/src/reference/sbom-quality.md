# SBOM quality checks

nanobom checks each uploaded SBOM against two lists of data elements and stores the result with
the upload. The check never rejects a document. It tells which elements the document has, and
for how many components. This page lists every check, the fields that satisfy it and the rule it
comes from. For the reasons behind the design, see
[SBOM quality](../explanation/sbom-quality.md). To make an upload fail below a score, see
`minimum_quality` in [Upload API](upload-api.md).

## Sources

| Profile | Identifier | Source |
| --- | --- | --- |
| Minimum elements | `minimum_elements` | [2026 Minimum Elements for a Software Bill of Materials (SBOM)](https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom), version 2.1, 29 July 2026. Published by CISA with NSA, FBI, ANSSI, BSI and other agencies. The checks use the data fields of its section "SBOM Minimum Elements" and Appendix A |
| TR-03183-2 | `tr_03183` | [BSI TR-03183-2, Cyber Resilience Requirements for Manufacturers and Products, Part 2: Software Bill of Materials](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf?__blob=publicationFile&v=5), version 2.1.0, 20 August 2025. The checks use its section 4 (formats), the required data fields of section 5.2 and the field mapping of section 8.2 |

Both documents describe more than a program can check on one file. The practices of the minimum
elements (frequency, coverage, distribution and delivery, updates, unknown information,
machine-processable data) say how an organization works, not what a document contains.
nanobom does not check them.

## Score

Each profile has a score from 0 to 100.

1. For each check of the profile, nanobom computes the coverage: the number of components that
   meet the check divided by the number of components. A document check has the coverage 1 when
   the document meets it and 0 when it does not.
2. A component check is left out when the SBOM lists no component.
3. The score is the exact mean of the coverages, multiplied by 100 and rounded down once, at
   the end. Rounding each coverage first would change the result.

A score of 100 means that the document has every element that nanobom checks, for every
component that it counts. It does not mean that the values are true: nanobom does not verify a
hash, a licence or a producer against another source. The elements that nanobom does not check
are listed in [What is not checked](#what-is-not-checked).

The components counted are the packages the SBOM lists. Files and the operating system are not
counted, and neither is the described component (the CycloneDX `metadata.component`, the SPDX
package that the document describes, the root element of an SPDX 3 document). An SPDX
document that describes several packages is an exception: they are all counted. Components that
share a package URL are counted once for each entry in the SBOM, although the inventory stores
them once.

## Document checks

Each document check has the total 1.

| Check | Meaning | Profiles | CycloneDX | SPDX 2.2 and 2.3 | SPDX 3.0 |
| --- | --- | --- | --- | --- | --- |
| `sbom_author` | The entity that created the SBOM is named | Minimum elements | `metadata.manufacturer` (1.6 and later) with a name, or `metadata.authors` with a name or an email | A `Person:` or `Organization:` entry of `creationInfo.creators` | An agent of `createdBy` of the `CreationInfo` of the `SpdxDocument`, which the document names or writes out, with a `name`. When the document has none, the first `CreationInfo` of the `@graph` is used |
| `sbom_author_contact` | The creator has an email address or a web address | TR-03183-2 | `metadata.manufacturer` with a `url` or a contact `email`, or the `email` of an author | A `Person:` or `Organization:` creator with an email address in parentheses | The same agent, with a value for an external identifier of the type `email` or `urlScheme`, or of the type `other` that starts with `https://` or `http://` (TR-03183-2 table 9 gives a web address that way) |
| `sbom_timestamp` | The SBOM has a date and time | Both | `metadata.timestamp` | `creationInfo.created` | `created` of the `CreationInfo` |
| `sbom_tool_name` | The tool that generated the SBOM is named | Minimum elements | `metadata.tools` (a list of tools, or the `components` and `services` of 1.5 and later) with a name | A `Tool:` entry of `creationInfo.creators` | A tool of `createdUsing` with a `name` |
| `sbom_tool_version` | Every named tool has a version | Minimum elements | The same entries, with a `version` | A `Tool:` entry written `name-version`: a hyphen, an optional `v` and a digit, as in `LicenseFind-1.0`, `scanner-v1.2.0` or `scanner-1.2.0-rc1` | A tool name written `name-version`, as for SPDX 2 |
| `sbom_generation_context` | The lifecycle phase of the generation is given | Minimum elements | `metadata.lifecycles` (1.5 and later) | Not available | `software_sbomType` of a `software_Sbom`, with any value |
| `sbom_version` | The SBOM has a version, an identifier that tells one revision of the SBOM from another | Minimum elements | The `version` of the document. nanobom requires it: a document without it is refused with `422` | `documentNamespace`: SPDX 2 has no version field, and the namespace is unique to one document | `spdxId` of the `SpdxDocument`, unless it is a blank node (`_:`) |
| `sbom_format_version` | The format version is one that TR-03183-2 accepts | TR-03183-2 | CycloneDX 1.6 or later | SPDX 3.0.1 or later | 3.0.1 or later: 3.0.0 is accepted but does not meet the check |
| `sbom_dependency_completeness` | The SBOM says whether its dependency relations are complete | TR-03183-2 | A `compositions` entry with an aggregate other than `not_specified` and with `dependencies` or `assemblies` | Not available. SPDX 2 can say `NONE` or `NOASSERTION` for the dependencies of one package, which is only a part of this element. nanobom does not read it | A dependency or `contains` relationship (a `LifecycleScopedRelationship` too) with a `completeness` of `complete` or `incomplete`. `noAssertion` says nothing and does not meet the check |
| `sbom_signature` | The document carries a digital signature | None | `signature` | Not available | Not available |

The minimum elements ask for the SBOM Data Format Name and the SBOM Data Format Version. An SBOM
that nanobom accepts always has them, so they are not checks. They are shown on the upload as the
format.

The minimum elements ask for a signature of the SBOM author. A signature is usually a separate
file or an attestation next to the SBOM, which nanobom does not see. For this reason
`sbom_signature` is shown but belongs to no profile and does not change a score.

## Component checks

Each component check has the total equal to the number of components.

| Check | Meaning | Profiles | CycloneDX | SPDX 2.2 and 2.3 | SPDX 3.0 |
| --- | --- | --- | --- | --- | --- |
| `component_version` | The component has a version | Both | `version` | `versionInfo`; `NOASSERTION` is not a version | `software_packageVersion` |
| `component_producer` | The entity that produced the component is named | Minimum elements | `supplier` or `manufacturer` with a name, `publisher`, `author`, or `authors` with a name | `supplier` or `originator` with a `Person:` or `Organization:` name | `suppliedBy` or `originatedBy`: an agent with a `name` |
| `component_creator_contact` | The producer has an email address or a web address | TR-03183-2 | `manufacturer`, or `supplier` when there is no manufacturer, with a `url` or a contact `email`; also the `email` of one of the `authors` | `supplier` or `originator` with an email address in parentheses | The same agent, with a value for an external identifier of the type `email` or `urlScheme`, or of the type `other` that starts with `https://` or `http://` (TR-03183-2 table 9 gives a web address that way) |
| `component_identifier` | The component has an identifier that a database can look up | Minimum elements | `purl`, `cpe`, `swid`, `swhid` or `omniborId` | An external reference of the type `purl`, `cpe22Type`, `cpe23Type`, `swid`, `swh` or `gitoid` | `software_packageUrl`, an external identifier of the type `packageUrl`, `cpe22`, `cpe23`, `swid`, `swhid` or `gitoid`, or a `software_contentIdentifier` of the type `gitoid` or `swhid`. The value must not be empty |
| `component_hash` | The component has a hash value with its algorithm | Minimum elements | `hashes` (with an algorithm and a value), or the hashes of a `distribution` external reference | `checksums`, with an algorithm and a value | `verifiedUsing` of the package, or of a file that it reaches with `hasDistributionArtifact` |
| `component_hash_sha512` | The component has a SHA-512 hash value | TR-03183-2 | The same fields, with the algorithm `SHA-512` | `checksums` with the algorithm `SHA512` | The same, with the algorithm `sha512` |
| `component_license` | The component has a licence | Both | `licenses`. `NOASSERTION` and `NONE` are not a licence | `licenseConcluded`, or `licenseDeclared` when the first is missing, `NOASSERTION` or `NONE`. `NOASSERTION` and `NONE` are not a licence | A `simplelicensing_LicenseExpression` or a listed licence (`expandedlicensing_ListedLicense`, or only its address) that a `hasConcludedLicense` relationship reaches, or a `hasDeclaredLicense` one when there is none; `NOASSERTION` and `NONE` are no licence, and neither is a form that nanobom does not read ([SPDX 3](upload-api.md#spdx-3)) |
| `component_license_valid` | The licence is a valid SPDX licence expression | TR-03183-2 | The licence that nanobom stores (see [Components of a version](components.md)), parsed as an SPDX expression. Deprecated identifiers such as `GPL-2.0` are valid. A value of more than 1000 characters is not | The same | The licence that nanobom stores, parsed as an SPDX expression |
| `component_dependencies` | The component is linked to another in the dependency graph | Minimum elements | A `dependencies` entry that lists it in `dependsOn`, or that has dependencies of its own. An empty entry is not a relation. A nested component counts as linked to its parent | A dependency relationship (`DEPENDS_ON`, `DEPENDENCY_OF` and its variants, `CONTAINS`, `CONTAINED_BY`) that names it. A relationship to `NOASSERTION` or `NONE` links nothing | A `dependsOn`, `hasOptionalDependency`, `hasProvidedDependency`, `hasStaticLink`, `hasDynamicLink` or `contains` relationship that names it, with a target other than `NoneElement` and `NoAssertionElement` |
| `component_dependency_entry` | The component has its own entry in the dependency graph, even when it has no dependency, as TR-03183-2 section 5.2 asks | TR-03183-2 | A `dependencies` entry for its `bom-ref`, even an empty one, or a component that holds other components (the nested components have no entry of their own) | A dependency relationship that makes the package the dependent one. `DEPENDS_ON NONE` counts, `DEPENDS_ON NOASSERTION` does not | The same relationships, with the package as `from`. A complete relationship without a target, or with the target `NoneElement`, counts. `NoAssertionElement` does not |
| `component_filename` | The component has the name of its file | TR-03183-2 | The property `bsi:component:filename` | `packageFileName` | `name` of a file that the package reaches with `hasDistributionArtifact` |
| `component_bsi_properties` | The component has the three properties of TR-03183-2 | TR-03183-2 | The properties `bsi:component:executable`, `bsi:component:archive` and `bsi:component:structured` | Not available | `container` or `firmware` in the `software_additionalPurpose` of that file: the structured property, which TR-03183-2 always requires. The executable and archive properties are written only when they apply, so nanobom cannot tell that they are missing |

The component name is not a check, because every format requires it. nanobom accepts an SPDX
package without a name.

### Where nanobom reads wider than the sources

- The BSI mapping gives the creator of an SBOM and of a component as the `manufacturer`. Generators
  fill the `authors` and the `supplier` far more often. nanobom does not read the `supplier` as
  the manufacturer: they are different roles. For `sbom_author_contact`, nanobom also accepts
  the email of an author. For `component_creator_contact`, it also accepts the `supplier` and the
  email of an author of the component.
- The minimum elements ask for the Component Producer, which replaces the Supplier Name of the
  earlier minimum elements. nanobom accepts the `supplier` of a component as the producer. It
  also accepts the `publisher` and the authors of a CycloneDX component, and the `originator`
  of an SPDX package.
- The minimum elements ask for hash values of "an executable component artifact", and TR-03183-2
  (table 9) gives the hash of the deployable form as a `distribution` external reference.
  nanobom accepts any hash that the SBOM gives, including a hash on the component itself, for
  both profiles, because it cannot tell which artifact a hash belongs to.
- A package that only `CONTAINS` files meets both dependency checks, because a `CONTAINS`
  relationship links the package. For this reason an SPDX document from a scanner such as Syft
  can have many packages with an entry.
- The minimum elements ask for the dependency relationship of a component. nanobom also accepts
  a component that is listed as the dependency of another, and a nested CycloneDX component.
- A CycloneDX `compositions` entry that covers only one component counts for
  `sbom_dependency_completeness`.
- TR-03183-2 names the licence by its role: distribution licence (concluded) and original licence
  (declared). nanobom does not separate them. `component_license` accepts either.

## What is not checked

- The fields of TR-03183-2 that it requires only "if they exist": the SBOM address, the source code
  address, the address of the deployable form of the component, the original licences and the
  other unique identifiers (table 5). A document cannot say whether they exist.
- The described component, the files and the operating system of a document. Both sources ask
  for the properties of the described component too. nanobom does not count it, as the section
  "Score" explains.
- The completeness of the dependencies of each component, and the level of detail of section 5.1
  (for example, the recursive resolution up to the first component outside the scope of delivery).
- Whether the licence text is used instead of an identifier, whether the timestamp is in UTC, and
  whether a hash is correct.
- The data format name and version of the minimum elements (see above).

## Uploads without a result

An upload stored before nanobom had this check has no result. The result is computed from the
document at upload time. nanobom does not recompute it later.
