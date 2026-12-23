# Publish CSAF advisories

This guide publishes the vulnerability status of a product as CSAF 2.0 documents, the
machine-readable advisories that BSI, CERTs and many European vendors use, so that customers'
CSAF tools find them at `/.well-known/csaf/` on your nanobom instance. It suits a manufacturer
that must publish information about the vulnerabilities of its products, as the EU Cyber
Resilience Act asks.

nanobom writes one document per project version from your triage: what is under investigation,
what does not affect the product and why, what is fixed.
[CSAF documents](../reference/csaf.md) lists their content.

## Before you start

- Triage with justifications ([Triage findings](triage.md)): only an ignore with a VEX
  justification becomes "known not affected". An ignore without one stays "under investigation".
- The provider is public. Anyone can list it and read every document in it: publish only
  products whose vulnerability status you want to make public.

## Export a document for one customer

To send a document by hand, without publishing anything, download it from the API with a
[read token](../explanation/tokens.md):

```sh
curl -H "Authorization: Bearer $NANOBOM_TOKEN" -OJ \
  "https://nanobom.example.com/api/organizations/acme/projects/web/csaf?version=2.4"
```

The file, such as `nanobom-12-40.json`, carries the reasons members wrote when ignoring
findings. Read it before you send it.

## Set the publisher

CSAF documents name their publisher. By default it is the host of `NANOBOM_PUBLIC_URL`. Set your
company's name and website ([Configuration](../reference/configuration.md#csaf)):

```sh
NANOBOM_CSAF_PUBLISHER_NAME="Acme Product Security"
NANOBOM_CSAF_PUBLISHER_NAMESPACE=https://www.acme.example
```

Restart nanobom. Choose the namespace once: CSAF tools use it to tell publishers apart.

This is the publisher of the instance. It applies to every organization that does not set its own.

### Set the publisher of an organization

On an instance shared by several companies, give each organization its own publisher:

1. Open the settings of the organization.
2. In the **CSAF publisher** section, enter the name of the company and its website.
3. Select **Save publisher**.

The CSAF documents of the organization, from the API and from the public pages, now name this
publisher. To return to the publisher of the instance, empty both fields and save.

A CSAF provider distributes only the documents of its own publisher. When the website differs from
the namespace of the instance, the projects of the organization leave the CSAF provider of the
instance, and you cannot list them there. Give the documents through the
[public page](public-page.md) or the API.

## List a project in the CSAF provider

1. Open the project's page. In the **Public page** section, select **Turn on** if the page is
   off ([Publish a public page of a project](public-page.md)).
2. In the same section, select **List in the CSAF provider**.

The documents of all the project's active versions are now in the provider, within a minute.
Their names become public, not only the name of the version that the public page shows.
Inactive versions are left out, and a version that turns inactive leaves the provider.
**Remove from the CSAF provider** takes the project out again, and turning the public page off
does too. CSAF tools keep the copies they already downloaded.

A new revision of a document appears when its findings change. A new summary or score in OSV, or
a new end of support, changes the document without a new revision, so a tool that follows
`changes.csv` can keep its older copy until the next change of a finding
([Tracking](../reference/csaf.md#tracking)).

## Let aggregators collect the documents

CSAF aggregators collect the documents of many providers. By default, the provider metadata
asks them not to list the provider and not to mirror its documents. To allow it, set
([Configuration](../reference/configuration.md#csaf)):

```sh
NANOBOM_CSAF_LIST_ON_AGGREGATORS=true
NANOBOM_CSAF_MIRROR_ON_AGGREGATORS=true
```

## Make the provider reachable

CSAF tools look for `https://<your domain>/.well-known/csaf/provider-metadata.json`.

- Serve nanobom over HTTPS, at the root of its domain, and forward `/.well-known/csaf/` to it
  ([Run behind a reverse proxy with TLS](reverse-proxy.md)).
- If nanobom is served under a path, add this line to the `security.txt` of your domain, with
  your address:

  ```text
  CSAF: https://www.acme.example/nanobom/.well-known/csaf/provider-metadata.json
  ```

## Check the result

Open `https://nanobom.example.com/.well-known/csaf/white/` in a browser: it lists the year
folders, `index.txt` and `changes.csv`. A CSAF checker, such as `csaf_checker` of the
[BSI CSAF tools](https://github.com/gocsaf/csaf), reads the whole provider:

```sh
csaf_checker nanobom.example.com
```

It reports the missing OpenPGP signatures: nanobom does not sign documents
([Roles of the specification](../reference/csaf.md#roles-of-the-specification)). It can also
report that `security.txt` is missing. That is expected when the provider metadata is at the
root of the domain.
