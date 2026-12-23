//! SPDX 2.2 and 2.3 JSON documents, mapped onto the same inventory as CycloneDX.
//!
//! The model below holds only the fields nanobom reads, and ignores the others: generators
//! disagree on the rest of the schema (checksums, files, license details), and a strict model
//! would refuse documents for fields that do not matter here. For the same reason a `null` or
//! missing field counts as absent, even where the specification requires it; a relationship
//! missing one of its ends is ignored. No maintained crate parses SPDX leniently, and none
//! parses SPDX 3.
//!
//! - **Components** are the packages with a package URL: an `externalRefs` entry of type `purl`
//!   in the `PACKAGE-MANAGER` category (`PACKAGE_MANAGER` in SPDX 2.2, or no category); the
//!   first one when a package has several. Packages without one are skipped and counted, like CycloneDX
//!   components without a purl. Files are not packages, and neither are packages whose
//!   purpose is `FILE` or `OPERATING-SYSTEM`.
//! - **Licenses** come from `licenseConcluded`, or `licenseDeclared` when the former is
//!   missing, `NOASSERTION` or `NONE`. Either is already an SPDX license expression and is kept
//!   as written, `LicenseRef-` identifiers included; `NOASSERTION` and `NONE` alone mean no
//!   license is known. A value that is not a string is ignored, like a missing one.
//! - **The project** is what the document describes (`DESCRIBES` relationships from the
//!   document, `documentDescribes` in SPDX 2.2): a directory, an image or a repository. It is
//!   not a component, like the CycloneDX `metadata.component`. Of several described packages,
//!   those with a valid package URL are components, and direct dependencies of the project under
//!   the rule below. The others are the project and are counted as skipped.
//! - **Dependencies** come from `DEPENDS_ON` and `DEPENDENCY_OF` (and its `BUILD_`, `DEV_`,
//!   `OPTIONAL_`, `PROVIDED_`, `RUNTIME_` and `TEST_` variants), and from `CONTAINS` between
//!   two packages (an archive bundling a library). A `CONTAINS` from the project is not an
//!   edge: a scanned directory or image contains every package, direct dependency or not
//!   (Syft lists them all that way). An `SPDXID` given to several packages that do not map to
//!   the same package URL is ambiguous: no edge goes through it.
//!
//! GitHub's dependency graph export makes the repository depend on every package of a lock
//! file it does not read as a graph (all crates of a `Cargo.lock`), which would show every
//! transitive package as a direct dependency. A repository can hold such a flat list next to
//! a graphed lock file of the same ecosystem, so an edge from the project to a package is kept
//! only when that package is itself linked to another package. A direct dependency that
//! depends on nothing and that nothing else depends on is then left out: its path is missing
//! rather than made up (see [`crate::dependencies`]).

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use serde::{Deserialize, Deserializer, de::IgnoredAny};
use serde_json::value::RawValue;

use super::{
    Collector, DependencyEdge, ParsedSbom, SUPPORTED_SPDX_VERSIONS, bounded_license, capped,
    known_license,
    quality::{
        MINIMUM_SPDX_VERSION, is_valid_license_expression, tool_has_version, version_at_least,
    },
};
use crate::{
    error::{Error, Result},
    problem::Problem,
    quality::{Check, Tally},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    #[serde(rename = "SPDXID")]
    spdx_id: Option<String>,
    document_namespace: Option<String>,
    /// Deprecated in SPDX 2.3 in favour of `DESCRIBES` relationships, still written by some
    /// generators.
    #[serde(default, deserialize_with = "nullable")]
    document_describes: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    packages: Vec<Package>,
    #[serde(default, deserialize_with = "nullable")]
    relationships: Vec<Relationship>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    #[serde(rename = "SPDXID")]
    spdx_id: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    name: String,
    version_info: Option<String>,
    primary_package_purpose: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    external_refs: Vec<ExternalReference>,
    #[serde(default, deserialize_with = "lenient_text")]
    license_concluded: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    license_declared: Option<String>,
}

impl Package {
    /// Whether this is a package, and not a file or an operating system written as one.
    fn is_package(&self) -> bool {
        !matches!(
            self.primary_package_purpose.as_deref(),
            Some("FILE" | "OPERATING-SYSTEM")
        )
    }

    fn package_url(&self) -> Option<&str> {
        self.external_refs
            .iter()
            .find(|reference| {
                matches!(
                    reference.reference_category.as_deref(),
                    None | Some("PACKAGE-MANAGER" | "PACKAGE_MANAGER")
                ) && reference.reference_type.as_deref() == Some("purl")
            })
            .and_then(|reference| reference.reference_locator.as_deref())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExternalReference {
    reference_category: Option<String>,
    reference_type: Option<String>,
    reference_locator: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Relationship {
    spdx_element_id: Option<String>,
    relationship_type: Option<String>,
    related_spdx_element: Option<String>,
}

/// The fields that only the quality check reads, in a model of their own.
///
/// The inventory model above is the one that accepted every document before the quality check
/// existed, and it must keep accepting them. These fields are read apart: when one cannot be
/// decoded (a lone surrogate in a name, a field written twice, a wrong type), it counts as
/// absent, and the upload does not fail for it. A package whose fields cannot be read lacks
/// them all, the others keep theirs. Packages are matched by their position in the array, and
/// stay undecoded until [`QualityFields::package`]: a large document has many.
struct QualityFields<'a> {
    creation_info: Option<CreationInfo>,
    packages: Vec<&'a RawValue>,
}

impl<'a> QualityFields<'a> {
    /// `document` is text, because a raw value must be valid UTF-8. The caller replaces the
    /// bytes that are not: the inventory model accepts them in the values that it skips.
    fn read(document: &'a str) -> Self {
        // The values are kept raw: they are skipped, not decoded, so what they hold cannot make
        // this read fail, and a field written twice keeps its last value.
        let top: BTreeMap<String, &'a RawValue> =
            serde_json::from_str(document).unwrap_or_default();
        let creation_info = top
            .get("creationInfo")
            .and_then(|raw| serde_json::from_str(raw.get()).ok());
        let packages = top
            .get("packages")
            .and_then(|raw| serde_json::from_str(raw.get()).ok())
            .unwrap_or_default();
        Self {
            creation_info,
            packages,
        }
    }

    /// The fields of the package at `index` in the document.
    fn package(&self, index: usize) -> PackageFields {
        self.packages
            .get(index)
            .and_then(|raw| serde_json::from_str(raw.get()).ok())
            .unwrap_or_default()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreationInfo {
    #[serde(default, deserialize_with = "lenient_text")]
    created: Option<String>,
    #[serde(default, deserialize_with = "lenient_list")]
    creators: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Checksum {
    #[serde(default, deserialize_with = "lenient_text")]
    algorithm: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    checksum_value: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PackageFields {
    #[serde(default, deserialize_with = "lenient_text")]
    supplier: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    originator: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    package_file_name: Option<String>,
    #[serde(default, deserialize_with = "lenient_list")]
    checksums: Vec<Checksum>,
}

/// Reads `null` as the default value, like a missing field.
fn nullable<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// A value of the type wanted, or anything else, which is ignored.
#[derive(Deserialize)]
#[serde(untagged)]
enum Loose<T> {
    Value(T),
    Other(IgnoredAny),
}

/// Reads a list, leaving out the entries of another type; anything but a list is an empty one.
fn lenient_list<'de, D, T>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(
        match Option::<Loose<Vec<Loose<T>>>>::deserialize(deserializer)? {
            Some(Loose::Value(items)) => items
                .into_iter()
                .filter_map(|item| match item {
                    Loose::Value(value) => Some(value),
                    Loose::Other(_) => None,
                })
                .collect(),
            _ => Vec::new(),
        },
    )
}

/// Reads a string, and any other JSON value as absent.
fn lenient_text<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(
        match Option::<serde_json::Value>::deserialize(deserializer)? {
            Some(serde_json::Value::String(text)) => Some(text),
            _ => None,
        },
    )
}

/// The license of a package (see the [module](self)), within the bounds of
/// [`super::MAXIMUM_LICENSE_LENGTH`].
fn license(package: &Package) -> Option<String> {
    fn known(value: &Option<String>) -> Option<&str> {
        value.as_deref().and_then(known_license)
    }
    known(&package.license_concluded)
        .or_else(|| known(&package.license_declared))
        .and_then(bounded_license)
}

/// Parses an SPDX JSON document whose `spdxVersion` is `version`.
pub(super) fn parse(bytes: &[u8], version: String) -> Result<ParsedSbom> {
    if !SUPPORTED_SPDX_VERSIONS.contains(&version.as_str()) {
        return Err(Error::invalid(Problem::UnsupportedSpdxVersion { version }));
    }
    let document: Document = serde_json::from_slice(bytes).map_err(|error| {
        Error::invalid(Problem::InvalidSpdx {
            detail: capped(&error.to_string()),
        })
    })?;

    let mut identifiers = Identifiers::default();
    let described = described(&document, &mut identifiers);
    let ids: Vec<Option<Id>> = document
        .packages
        .iter()
        .map(|package| Some(identifiers.id(package.spdx_id.as_deref()?)))
        .collect();
    let packages = document.packages.iter().zip(&ids);
    let only_root = only_package(
        &described,
        packages
            .clone()
            .filter(|(package, _)| package.is_package())
            .filter_map(|(_, id)| *id),
    );
    let links = links(&document.relationships, &mut identifiers);
    let relations = Relations::new(&links);
    let text = String::from_utf8_lossy(bytes);
    let facts = QualityFields::read(&text);
    let mut tally = Tally::default();
    document_checks(
        &document,
        facts.creation_info.as_ref(),
        &version,
        &mut tally,
    );
    let mut collector = Collector::default();
    let mut references = References::default();
    for (index, (package, &id)) in packages.enumerate() {
        if id.is_some() && id == only_root {
            continue;
        }
        if !package.is_package() {
            if let Some(id) = id {
                references.discard(id, false);
            }
            continue;
        }
        tally.component(package_checks(
            package,
            id,
            &facts.package(index),
            &relations,
        ));
        let kept = collector.add(
            &package.name,
            package.version_info.clone(),
            package.package_url(),
            license(package),
        );
        match (id, kept) {
            (Some(id), Some(purl)) => references.keep(id, purl),
            (Some(id), None) => references.discard(id, true),
            (None, _) => {}
        }
    }
    references.forget_ambiguous();
    let (dependencies, partial) = dependency_edges(links, &described, &references);
    Ok(collector.finish(
        version,
        document.document_namespace,
        dependencies,
        partial,
        Some(tally.finish()),
    ))
}

/// The package that the document describes, when there is only one: it is the project, and not a
/// component. Several described packages are listed like the other packages, because leaving them
/// out would lose them without a word. Packages that share an identifier are one.
pub(super) fn only_package(
    described: &HashSet<Id>,
    packages: impl Iterator<Item = Id>,
) -> Option<Id> {
    let mut roots = packages.filter(|id| described.contains(id));
    let first = roots.next()?;
    roots.all(|id| id == first).then_some(first)
}

/// The SPDX identifiers of what the document describes.
fn described<'a>(document: &'a Document, identifiers: &mut Identifiers<'a>) -> HashSet<Id> {
    let document_id = document.spdx_id.as_deref().unwrap_or("SPDXRef-DOCUMENT");
    let mut described: HashSet<Id> = document
        .document_describes
        .iter()
        .map(|id| identifiers.id(id))
        .collect();
    for relationship in &document.relationships {
        let (Some(from), Some(kind), Some(to)) = (
            relationship.spdx_element_id.as_deref(),
            relationship.relationship_type.as_deref(),
            relationship.related_spdx_element.as_deref(),
        ) else {
            continue;
        };
        match kind {
            "DESCRIBES" if from == document_id => {
                described.insert(identifiers.id(to));
            }
            "DESCRIBED_BY" if to == document_id => {
                described.insert(identifiers.id(from));
            }
            _ => {}
        }
    }
    described
}

/// An identifier of a document, as the number that [`Identifiers`] gives it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Id(u32);

impl Id {
    /// `NONE`, which says that there is no dependency.
    pub(super) const NONE: Self = Self(0);
    /// `NOASSERTION`, which says that it is not known.
    pub(super) const NOASSERTION: Self = Self(1);

    pub(super) fn is_special(self) -> bool {
        self == Self::NONE || self == Self::NOASSERTION
    }
}

/// The identifiers of a document, each with a number of its own.
///
/// An identifier can be long, and the relationships of a document can lead to it many times.
/// Its text is hashed and compared once for each time that the document writes it. Everything
/// after that works on the number, at a cost that does not depend on the length of the text.
pub(super) struct Identifiers<'a> {
    numbers: HashMap<Cow<'a, str>, Id>,
}

impl Default for Identifiers<'_> {
    fn default() -> Self {
        Self {
            numbers: HashMap::from([
                (Cow::Borrowed("NONE"), Id::NONE),
                (Cow::Borrowed("NOASSERTION"), Id::NOASSERTION),
            ]),
        }
    }
}

impl<'a> Identifiers<'a> {
    pub(super) fn id(&mut self, text: impl Into<Cow<'a, str>>) -> Id {
        let next = u32::try_from(self.numbers.len()).expect("fewer identifiers than memory holds");
        *self.numbers.entry(text.into()).or_insert(Id(next))
    }

    /// The texts back from the numbers.
    pub(super) fn texts(&self) -> Texts<'_> {
        let mut texts = vec![""; self.numbers.len()];
        for (text, id) in &self.numbers {
            texts[id.0 as usize] = text;
        }
        Texts(texts)
    }
}

/// The text of each identifier, by its number.
pub(super) struct Texts<'a>(Vec<&'a str>);

impl<'a> Texts<'a> {
    pub(super) fn get(&self, id: Id) -> &'a str {
        self.0[id.0 as usize]
    }
}

/// How the `SPDXID`s of a document resolve to the components kept.
#[derive(Default)]
pub(super) struct References {
    /// `SPDXID` to package URL, for the packages kept.
    resolved: HashMap<Id, Arc<str>>,
    /// `SPDXID`s of packages without a usable package URL.
    skipped: HashSet<Id>,
    /// `SPDXID`s of packages not kept, skipped or not packages at all (files, the operating
    /// system).
    dropped: HashSet<Id>,
    /// `SPDXID`s given to several packages with different package URLs, or to one kept and
    /// one not: an edge naming one cannot be attributed to a component, and attributing it to
    /// either would make up a link.
    ambiguous: HashSet<Id>,
}

impl References {
    pub(super) fn keep(&mut self, id: Id, purl: Arc<str>) {
        if self.dropped.contains(&id) || self.resolved.get(&id).is_some_and(|known| *known != purl)
        {
            self.ambiguous.insert(id);
        }
        self.resolved.entry(id).or_insert(purl);
    }

    pub(super) fn discard(&mut self, id: Id, skipped: bool) {
        if self.resolved.contains_key(&id) {
            self.ambiguous.insert(id);
        }
        self.dropped.insert(id);
        if skipped {
            self.skipped.insert(id);
        }
    }

    /// Run once every package was seen: ambiguous identifiers resolve to nothing.
    pub(super) fn forget_ambiguous(&mut self) {
        let ambiguous = &self.ambiguous;
        self.resolved.retain(|id, _| !ambiguous.contains(id));
    }
}

/// A dependency or containment between two elements of a document, by identifier: `parent`
/// depends on, or contains, `child`.
pub(super) struct Link {
    pub(super) parent: Id,
    pub(super) child: Id,
    pub(super) containment: bool,
}

/// The dependency and containment relationships of an SPDX 2 document.
fn links<'a>(relationships: &'a [Relationship], identifiers: &mut Identifiers<'a>) -> Vec<Link> {
    relationships
        .iter()
        .filter_map(|relationship| {
            let (from, kind, to) = (
                relationship.spdx_element_id.as_deref()?,
                relationship.relationship_type.as_deref()?,
                relationship.related_spdx_element.as_deref()?,
            );
            let (parent, child, containment) = match kind {
                "DEPENDS_ON" => (from, to, false),
                "CONTAINS" => (from, to, true),
                "CONTAINED_BY" => (to, from, true),
                kind if kind == "DEPENDENCY_OF" || kind.ends_with("_DEPENDENCY_OF") => {
                    (to, from, false)
                }
                _ => return None,
            };
            Some(Link {
                parent: identifiers.id(parent),
                child: identifiers.id(child),
                containment,
            })
        })
        .collect()
}

/// The edges between kept components, and whether links were lost through packages that are
/// not kept (see [`ParsedSbom::dependencies_partial`]).
///
/// What the document describes is the project, except the packages that are components: the
/// project depends on them directly. Without that edge, a document whose described packages are
/// all components would have no direct dependency, and no component would have a path.
pub(super) fn dependency_edges(
    links: Vec<Link>,
    described: &HashSet<Id>,
    references: &References,
) -> (Vec<DependencyEdge>, bool) {
    let is_project = |id: &Id| {
        described.contains(id)
            && !references.resolved.contains_key(id)
            && !references.ambiguous.contains(id)
    };
    let mut edges: BTreeSet<DependencyEdge> = described
        .iter()
        .filter_map(|id| references.resolved.get(id))
        .map(|purl| DependencyEdge {
            parent: None,
            child: purl.clone(),
        })
        .collect();
    // The identifiers relationships lead to and from, to tell whether a path went through a
    // package that is not kept.
    let mut entered = HashSet::new();
    let mut left = HashSet::new();
    for Link {
        parent,
        child,
        containment,
    } in links
    {
        // `NONE` and `NOASSERTION` are not packages: a link to one of them leads nowhere, so it
        // must not make its other end look like a path through a package that is not kept.
        if is_project(&child) || parent.is_special() || child.is_special() {
            continue;
        }
        left.insert(parent);
        entered.insert(child);
        if containment && is_project(&parent) {
            continue;
        }
        let Some(child) = references.resolved.get(&child) else {
            continue;
        };
        let parent = if is_project(&parent) {
            None
        } else {
            match references.resolved.get(&parent) {
                Some(purl) => Some(purl.clone()),
                None => continue,
            }
        };
        // Two packages can share a package URL, and a package can list itself.
        if parent.as_ref() != Some(child) {
            edges.insert(DependencyEdge {
                parent,
                child: child.clone(),
            });
        }
    }

    // Edges from the project are kept only to packages linked to another package, so that a
    // flat list of every package of a lock file does not make them all direct dependencies.
    let linked: HashSet<&str> = edges
        .iter()
        .filter_map(|edge| Some([edge.parent.as_deref()?, &*edge.child]))
        .flatten()
        .collect();
    let edges = edges
        .iter()
        .filter(|edge| edge.parent.is_some() || linked.contains(&*edge.child))
        .cloned()
        .collect();

    let partial = entered
        .iter()
        .chain(&left)
        .any(|id| references.ambiguous.contains(id))
        || references
            .skipped
            .iter()
            .any(|id| entered.contains(id) && left.contains(id));
    (edges, partial)
}

/// What the dependency and containment relationships of a document say about its elements.
pub(super) struct Relations {
    /// The identifiers that a relationship links to another element.
    pub(super) linked: HashSet<Id>,
    /// The identifiers that start a relationship, with `NONE` as the other end allowed: the
    /// element has its own entry in the graph, as TR-03183-2 asks, even without dependencies.
    pub(super) entries: HashSet<Id>,
}

impl Relations {
    pub(super) fn new(links: &[Link]) -> Self {
        let mut linked = HashSet::new();
        let mut entries = HashSet::new();
        for link in links {
            // `NOASSERTION` says nothing. `NONE` says that there is no dependency: it gives
            // the parent an entry and links nothing.
            if link.parent == Id::NOASSERTION || link.child == Id::NOASSERTION {
                continue;
            }
            entries.insert(link.parent);
            if link.parent != Id::NONE && link.child != Id::NONE {
                linked.extend([link.parent, link.child]);
            }
        }
        Self { linked, entries }
    }
}

/// A creator, supplier or originator written `Person: Name (email)` or
/// `Organization: Name (email)`.
struct Agent<'a> {
    name: &'a str,
    email: Option<&'a str>,
}

fn agent(entry: &str) -> Option<Agent<'_>> {
    let rest = entry
        .strip_prefix("Person:")
        .or_else(|| entry.strip_prefix("Organization:"))?
        .trim();
    if rest.is_empty() || rest.eq_ignore_ascii_case("NOASSERTION") {
        return None;
    }
    if let (Some(open), true) = (rest.rfind('('), rest.ends_with(')')) {
        let email = rest[open + 1..rest.len() - 1].trim();
        if email.contains('@') {
            return Some(Agent {
                name: rest[..open].trim(),
                email: Some(email),
            });
        }
    }
    Some(Agent {
        name: rest,
        email: None,
    })
}

fn document_checks(
    document: &Document,
    info: Option<&CreationInfo>,
    version: &str,
    tally: &mut Tally,
) {
    let creators = info.map_or(&[][..], |info| info.creators.as_slice());
    let agents: Vec<Agent> = creators.iter().filter_map(|entry| agent(entry)).collect();
    let tools: Vec<&str> = creators
        .iter()
        .filter_map(|entry| entry.strip_prefix("Tool:"))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    let filled = |text: Option<&String>| text.is_some_and(|text| !text.trim().is_empty());
    tally.document(
        Check::SbomAuthor,
        agents
            .iter()
            .any(|agent| !agent.name.is_empty() || agent.email.is_some()),
    );
    tally.document(
        Check::SbomAuthorContact,
        agents.iter().any(|agent| agent.email.is_some()),
    );
    tally.document(
        Check::SbomTimestamp,
        filled(info.and_then(|info| info.created.as_ref())),
    );
    tally.document(Check::SbomToolName, !tools.is_empty());
    tally.document(
        Check::SbomToolVersion,
        !tools.is_empty() && tools.iter().all(|name| tool_has_version(name)),
    );
    // SPDX 2 has no lifecycle phase and no signature. It can say that a package has no
    // dependency (`NONE`) or that they are unknown (`NOASSERTION`), which is only a part of the
    // completeness of the relationships: nanobom does not read it and counts the element as
    // not met.
    tally.document(Check::SbomGenerationContext, false);
    // SPDX 2 has no version field for the document. The namespace is unique to one document, so
    // it names one version of it; this is the reading of "an identifier such as a serial number".
    tally.document(
        Check::SbomVersion,
        filled(document.document_namespace.as_ref()),
    );
    tally.document(
        Check::SbomFormatVersion,
        version_at_least(
            version.strip_prefix("SPDX-").unwrap_or(version),
            MINIMUM_SPDX_VERSION,
        ),
    );
    tally.document(Check::SbomDependencyCompleteness, false);
    tally.document(Check::SbomSignature, false);
}

/// The component checks that SPDX 2 can express. The `executable`, `archive` and `structured`
/// properties of TR-03183-2 have no SPDX 2 field.
fn package_checks(
    package: &Package,
    id: Option<Id>,
    fields: &PackageFields,
    relations: &Relations,
) -> Vec<Check> {
    let mut met = Vec::new();
    let mut check = |check: Check, condition: bool| {
        if condition {
            met.push(check);
        }
    };
    let filled = |text: Option<&str>| text.is_some_and(|text| !text.trim().is_empty());
    let agents: Vec<Agent> = [fields.supplier.as_deref(), fields.originator.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(agent)
        .collect();
    check(
        Check::ComponentVersion,
        filled(package.version_info.as_deref())
            && package.version_info.as_deref().map(str::trim) != Some("NOASSERTION"),
    );
    check(
        Check::ComponentProducer,
        agents.iter().any(|agent| !agent.name.is_empty()),
    );
    check(
        Check::ComponentCreatorContact,
        agents.iter().any(|agent| agent.email.is_some()),
    );
    check(
        Check::ComponentIdentifier,
        package.external_refs.iter().any(|reference| {
            matches!(
                reference.reference_type.as_deref(),
                Some("purl" | "cpe22Type" | "cpe23Type" | "swid" | "swh" | "gitoid")
            ) && filled(reference.reference_locator.as_deref())
        }),
    );
    let hashes = || {
        fields.checksums.iter().filter(|checksum| {
            filled(checksum.checksum_value.as_deref()) && filled(checksum.algorithm.as_deref())
        })
    };
    check(Check::ComponentHash, hashes().next().is_some());
    check(
        Check::ComponentHashSha512,
        hashes().any(|checksum| checksum.algorithm.as_deref() == Some("SHA512")),
    );
    let license = license(package);
    check(Check::ComponentLicense, license.is_some());
    check(
        Check::ComponentLicenseValid,
        license.as_deref().is_some_and(is_valid_license_expression),
    );
    check(
        Check::ComponentDependencies,
        id.is_some_and(|id| relations.linked.contains(&id)),
    );
    check(
        Check::ComponentDependencyEntry,
        id.is_some_and(|id| relations.entries.contains(&id)),
    );
    check(
        Check::ComponentFilename,
        filled(fields.package_file_name.as_deref()),
    );
    met
}
