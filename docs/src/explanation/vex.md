# VEX

An SBOM lists what a product contains; matched against vulnerability databases, it yields every
vulnerability of every component. Most do not affect the product: the vulnerable function is
never called, the feature is not compiled in, the attack needs a configuration nobody uses. A
customer or an auditor who receives the SBOM finds the same long list and cannot tell.

VEX (Vulnerability Exploitability eXchange) is the answer to that list: a statement, per
vulnerability and component, of whether the product is affected, and why not when it is not. In
CycloneDX, it is the `analysis` of each entry of `vulnerabilities`: a state (`not_affected`,
`exploitable`, `in_triage`, `resolved`…), a justification for `not_affected`, and free text.

## Why it matters now

Customers increasingly ask for one, and regulation is following. The EU Cyber Resilience Act
requires manufacturers of products with digital elements to identify and document the
components and vulnerabilities of their products, with an SBOM, and to handle vulnerabilities
without delay. A VEX document is the usual way to show that handling for each vulnerability the
SBOM reveals, in a form tools can read.

## What nanobom says, and what it does not

nanobom's triage already holds the information: an ignored finding has a reason. What a reason
lacks is a form a machine can read, and a distinction between "does not affect us" and "we
accept the risk". Hence the **justification** of an ignore, from the CycloneDX vocabulary, and
these choices in exports:

- **Only a justification makes a `not_affected`.** An ignore with just a reason is often an
  accepted risk or a postponed fix. Telling a customer it does not affect the product would be a
  claim nobody made, so it is exported as `in_triage`, with the reason as detail.
- **Open is `in_triage`, never `exploitable`.** nanobom knows when a vulnerability is exploited
  in the wild (CISA KEV, ENISA EUVD), not whether this product exposes it. Being exploited somewhere does not
  make it exploitable here, and stating `exploitable` would be as unfounded as stating
  `not_affected`.
- **Fixed is `resolved`.** A fixed finding's component is often gone or upgraded, so the
  statement is about a version the product no longer contains. It stays in the document as the
  record of what was handled.
- **False positive is kept apart.** CycloneDX has a `false_positive` state for a vulnerability
  wrongly associated with a component. nanobom offers it alongside the justifications so an
  ignore can say it, and an import of `false_positive` round-trips.

## CSAF

CSAF 2.0 (Common Security Advisory Framework, an OASIS standard) is the format of security
advisories that BSI, CERTs and many European vendors publish and read. Its VEX profile says the
same as a CycloneDX VEX document, in an advisory: per vulnerability, which products are known
affected, known not affected, fixed or under investigation. A CSAF provider publishes its
documents at a well-known address, `/.well-known/csaf/`, where tools and aggregators collect
them. For the CRA, it supports the duty to publish information about fixed vulnerabilities in a
form that machines read. It is not the whole answer: nanobom's documents have no CVSS 4.0
scores (CSAF 2.0 has no field for them) and no remediations, which the manufacturer gives in its
own advisories.

nanobom writes CSAF from the same triage, with the same choices:

- **The product is a version, the statement is about a component in it.** Each component with a
  finding is joined to the version by a relationship, and the statuses name that pair. A
  version is what a manufacturer ships, and a finding is about one of its components.
- **Only a justification makes "known not affected"**, with the CSAF flag of the same meaning.
  CSAF has five flags where CycloneDX has nine justifications: the document also states the
  justification in words, with its CycloneDX name, so a reader loses nothing.
- **"Known affected" is never stated**, for the reason open findings are not `exploitable`.
  Open findings and ignores without a justification are "under investigation".
- **One revision per day of changes.** nanobom keeps no copy of the documents it publishes, so
  it derives their revision history from the history of the findings. The same findings always
  give the same document, byte for byte, which lets a hash of it stay valid until the next
  change.

Publishing is a separate decision from the public page: a page is seen by those who hold its
address, while the provider lists its documents for anyone. A project enters the provider only
when someone who manages it asks for it, and only its active versions are listed. nanobom does
not sign documents with OpenPGP, which the "trusted provider" role of the specification needs;
the reference lists what the provider meets ([CSAF documents](../reference/csaf.md)).

## Importing statements

Imports turn others' statements, or your own kept in a repository, into ignores, so the same
decision is not made twice and the CI gate stops failing on what was already analysed. Only
`not_affected` and `false_positive` act; the other states inform and change nothing, since
reopening or prioritizing a finding on someone else's word is a decision for a member.

Matching is deliberately strict. A statement must name the vulnerability (by any alias) and the
component's exact version: a statement written for `lodash 4.17.20` says nothing about
`4.17.21`, which may contain other code. Version ranges (`affects[].versions`) are not read for
the same reason.

An import is attributed to the upload token that sent it, not to a person: tokens are how CI
acts, and whoever reads the history sees where the decision came from. Restoring an imported
ignore works as for any other; a later import of the same statement ignores the finding again,
so fix the statement rather than the finding.

## Limits

- **CycloneDX in, CycloneDX and CSAF out.** Imports read CycloneDX only; OpenVEX, CSAF and
  SPDX security information are not read. OpenVEX describes the same idea with the CSAF flags
  (`vulnerable_code_not_in_execute_path`, `inline_mitigations_already_exist`…), which map only
  partly onto CycloneDX's justifications; triage keeps the CycloneDX vocabulary, and the CSAF
  export translates it (see below). Converters exist between the formats.
- **The export describes the current state** of the project version, with the findings of its
  latest SBOM; nanobom keeps no copy of the documents it exported. The revisions of a CSAF
  document are derived from the findings, so a change to an OSV record alone makes none.
- **References to elements of another document** (BOM-Links whose fragment is a `bom-ref` rather
  than a package URL) cannot be resolved, since nanobom does not keep the `bom-ref`s of uploaded
  SBOMs.
- **Responses** (`can_not_fix`, `update`…) and `affects[].versions` are neither read nor
  written.
