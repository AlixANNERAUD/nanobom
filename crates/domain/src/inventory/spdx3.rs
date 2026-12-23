//! SPDX 3.0 JSON-LD documents (3.0.0 and 3.0.1), mapped onto the same inventory as CycloneDX and
//! SPDX 2.
//!
//! An SPDX 3 document is a JSON-LD file whose `@graph` lists elements of many types, linked by
//! identifiers: a package does not hold its licence or its dependencies, relationships and
//! licence elements elsewhere in the graph do. The [`reader`] keeps only what nanobom uses, in
//! one structure for every element type, and ignores the rest, for the reasons given in
//! [`super::spdx`]: a `null` or missing field is absent, and a relationship missing one of its
//! ends is ignored. Names are those of the 3.0.1 JSON schema, which 3.0.0 shares for these
//! fields. A property that holds a list may be written as a single value, as JSON-LD compaction
//! does.
//!
//! Limits of the reader, which refuse a document instead of reading it wrong:
//!
//! - The elements must be in the `@graph` list. A document without one is refused, because it
//!   would give an empty inventory that looks like a valid one.
//! - A reference must be an identifier. An element embedded in place of an identifier, in
//!   `rootElement`, `element`, `from`, `to`, `subject` or `security_assessedElement`, is refused
//!   for the same reason. An embedded `creationInfo` is accepted.
//! - A relationship has one `from`. A relationship with several is ignored, because the
//!   specification allows one.
//! - Prefixes of the `@context` are not expanded: `spdxId` and the other identifiers are read as
//!   written.
//!
//! A document can mention a long text many times, and many of its elements can share an
//! identifier. So that such a document does not multiply the work, an identifier is a number once
//! it is read, and what a mention leads to is worked out once for each identifier.
//!
//! - **Components** are the packages with a package URL: `software_packageUrl`, or an external
//!   identifier of type `packageUrl`. A package is a `software_Package`, an `ai_AIPackage` or a
//!   `dataset_DatasetPackage`. Packages without a package URL are skipped and counted. Packages
//!   whose primary purpose is `file` or `operatingSystem` are not packages. Other element types
//!   (files, snippets) are ignored.
//! - **The project** is what the document describes: the root elements of the `SpdxDocument`,
//!   those of the collections among them, and what the document `describes`. Without an
//!   `SpdxDocument`, it is the root elements of each `software_Sbom`. A single root package is not
//!   a component. Of several root packages, those with a package URL are components and not the
//!   project, and the others are the project and are counted as skipped.
//! - **Licences** are the `simplelicensing_LicenseExpression` elements and the listed licences
//!   (`expandedlicensing_ListedLicense`, or a bare identifier of the form
//!   `https://spdx.org/licenses/<identifier>`) that a package reaches with a
//!   `hasConcludedLicense` relationship, or a `hasDeclaredLicense` one when the document
//!   concludes nothing. Several licences are joined as for CycloneDX. The special elements
//!   `NoAssertionElement` and `NoneElement`, and the expressions `NOASSERTION` and `NONE`, are no
//!   licence. The custom licences, the licence sets and the operators of the expanded licensing
//!   profile are not read: a package that reaches one has no licence.
//! - **Dependencies** are `dependsOn`, `hasOptionalDependency`, `hasProvidedDependency`,
//!   `hasStaticLink` and `hasDynamicLink` relationships (a `LifecycleScopedRelationship` of any
//!   scope too), and `contains` between two packages. The special elements `NoneElement` and
//!   `NoAssertionElement` stand for `NONE` and `NOASSERTION`. The rules of [`super::spdx`] for
//!   the project's own edges and for ambiguous identifiers apply.

use std::collections::{BTreeSet, HashMap, HashSet};

use self::reader::{Creation, Element, Facts, Kind, Relation};
use super::{
    Collector, MAXIMUM_LICENSE_LENGTH, ParsedSbom, SUPPORTED_SPDX3_VERSIONS, capped, join_licenses,
    known_license,
    quality::{MINIMUM_SPDX_VERSION, is_valid_license_expression, version_at_least},
    spdx::{Id, Link, References, Relations, Texts, dependency_edges},
};
use crate::{
    error::{Error, Result},
    problem::Problem,
    quality::{Check, Tally},
};

mod reader;

/// The elements of a document, by identifier, and what its relationships say about them.
struct Graph<'g> {
    elements: &'g [Element<'g>],
    texts: Texts<'g>,
    by_id: HashMap<Id, &'g Element<'g>>,
    /// The identifiers that each element leads to with each type of relationship.
    targets: HashMap<(Id, Relation), Vec<Id>>,
}

/// What a licence relationship leads to.
#[derive(Clone, Copy)]
enum License<'g> {
    /// An expression or the identifier of a listed licence, within
    /// [`MAXIMUM_LICENSE_LENGTH`].
    Known(&'g str),
    /// `NONE` or `NOASSERTION`, in any form: there is no licence, or it is not known.
    Absent,
    /// A licence that nanobom cannot read.
    Unreadable,
}

impl<'g> Graph<'g> {
    fn new(document: &'g reader::Document<'g>) -> Self {
        let elements = &document.elements;
        let mut targets: HashMap<(Id, Relation), Vec<Id>> = HashMap::new();
        for (relation, from, relationship) in relationships(elements) {
            targets
                .entry((from, relation))
                .or_default()
                .extend(&relationship.to);
        }
        Self {
            elements,
            texts: document.identifiers.texts(),
            by_id: elements
                .iter()
                .filter_map(|element| Some((element.id?, element)))
                .collect(),
            targets,
        }
    }

    fn get(&self, id: Id) -> Option<&'g Element<'g>> {
        self.by_id.get(&id).copied()
    }

    /// The identifiers that `from` leads to with a relationship of this type.
    fn reached(&self, from: Id, relation: Relation) -> &[Id] {
        self.targets
            .get(&(from, relation))
            .map_or(&[], Vec::as_slice)
    }

    fn of_kind(&self, kind: Kind) -> impl Iterator<Item = &'g Element<'g>> {
        self.elements
            .iter()
            .filter(move |element| element.kind == kind)
    }

    /// The elements that the document is about, collections unfolded. The walk starts from the
    /// `SpdxDocument`: a software BOM that the document only contains, such as that of a
    /// library, describes a part of the project. Each identifier is looked at once, however
    /// many elements share it or name it.
    fn described(&self) -> HashSet<Id> {
        let start = if self.of_kind(Kind::Document).next().is_some() {
            Kind::Document
        } else {
            Kind::SoftwareBom
        };
        let mut pending: Vec<Id> = Vec::new();
        for element in self.of_kind(start) {
            pending.extend(element.id);
            pending.extend(&element.root_elements);
        }
        let mut described = HashSet::new();
        let mut visited = HashSet::new();
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            let Some(element) = self.get(id) else {
                continue;
            };
            match element.kind {
                Kind::Document => pending.extend(self.reached(id, Relation::Describes)),
                Kind::SoftwareBom | Kind::Collection => {}
                _ => {
                    described.insert(id);
                }
            }
            pending.extend(&element.root_elements);
        }
        described
    }

    /// The elements that are the project, whose dependencies are direct ones, and the root
    /// package when there is only one, which is not a component. Several root packages are
    /// listed like the other packages, because leaving them out would lose them without a word:
    /// those with a package URL are components and not the project, and the others are the
    /// project and count as skipped. Packages that share an identifier are one root.
    fn projects(&self) -> (HashSet<Id>, Option<Id>) {
        let mut projects = self.described();
        let packages = || {
            self.of_kind(Kind::Package)
                .filter_map(|package| Some((package.id?, package)))
        };
        let roots: HashSet<Id> = packages()
            .map(|(id, _)| id)
            .filter(|id| projects.contains(id))
            .collect();
        if roots.len() > 1 {
            for (id, _) in packages().filter(|(_, package)| package.package_url.is_some()) {
                projects.remove(&id);
            }
            return (projects, None);
        }
        (projects, roots.into_iter().next())
    }

    /// The licence that an identifier names: the expression of a
    /// `simplelicensing_LicenseExpression`, or the identifier at the end of the address of a
    /// listed licence, which can have an element or not.
    fn license(&self, id: Id) -> License<'g> {
        if id.is_special() {
            return License::Absent;
        }
        let element = self.get(id);
        let expression = element.and_then(|element| element.license_expression.as_deref());
        let listed = || {
            element
                .is_none_or(|element| element.kind == Kind::ListedLicense)
                .then(|| self.texts.get(id).strip_prefix(LISTED_LICENSES))
                .flatten()
                .filter(|identifier| !identifier.contains(['/', ' ']))
        };
        let Some(license) = expression.or_else(listed) else {
            return License::Unreadable;
        };
        match known_license(license) {
            None => License::Absent,
            Some(license) if license.chars().nth(MAXIMUM_LICENSE_LENGTH).is_some() => {
                License::Unreadable
            }
            Some(license) => License::Known(license),
        }
    }
}

/// The address of the SPDX licence list. The identifier of a listed licence follows it.
const LISTED_LICENSES: &str = "https://spdx.org/licenses/";

/// The relationships with one origin, each with its type and its origin. The specification gives
/// one `from`, and a relationship with several is ignored.
fn relationships<'g>(
    elements: &'g [Element<'g>],
) -> impl Iterator<Item = (Relation, Id, &'g Element<'g>)> {
    elements
        .iter()
        .filter(|element| element.kind == Kind::Relationship)
        .filter_map(|element| match element.from.as_slice() {
            [from] => Some((element.relation?, *from, element)),
            _ => None,
        })
}

/// The licences of the packages. Each licence and each package identifier is worked out once: a
/// document can name a licence many times, and many packages can share an identifier.
struct Licenses<'g> {
    graph: &'g Graph<'g>,
    licenses: HashMap<Id, License<'g>>,
    /// The licence of a package, and whether it is a valid expression.
    packages: HashMap<Id, Option<(String, bool)>>,
}

impl<'g> Licenses<'g> {
    fn new(graph: &'g Graph<'g>) -> Self {
        Self {
            graph,
            licenses: HashMap::new(),
            packages: HashMap::new(),
        }
    }

    fn of_package(&mut self, package: Id) -> Option<&(String, bool)> {
        if !self.packages.contains_key(&package) {
            let license = self.read(package).map(|license| {
                let valid = is_valid_license_expression(&license);
                (license, valid)
            });
            self.packages.insert(package, license);
        }
        self.packages[&package].as_ref()
    }

    /// The concluded licence, or the declared one when the document concludes `NONE`,
    /// `NOASSERTION` or nothing. `None` when a licence cannot be read, because the others would
    /// give a wrong idea of it: the declared licence is not the concluded one.
    fn read(&mut self, package: Id) -> Option<String> {
        let mut terms = self.terms(package, Relation::ConcludedLicense)?;
        if terms.is_empty() {
            terms = self.terms(package, Relation::DeclaredLicense)?;
        }
        join_licenses(terms.into_iter().map(str::to_owned).collect())
    }

    /// The licences that `package` reaches with a relationship of this type. `None` when one
    /// cannot be read, or when they are together longer than [`MAXIMUM_LICENSE_LENGTH`].
    fn terms(&mut self, package: Id, relation: Relation) -> Option<BTreeSet<&'g str>> {
        let mut terms = BTreeSet::new();
        let mut length = 0;
        for id in self.graph.reached(package, relation) {
            let license = self
                .licenses
                .entry(*id)
                .or_insert_with(|| self.graph.license(*id));
            match license {
                License::Unreadable => return None,
                License::Known(term) if !terms.contains(term) => {
                    length += term.chars().count();
                    if length > MAXIMUM_LICENSE_LENGTH {
                        return None;
                    }
                    terms.insert(*term);
                }
                License::Known(_) | License::Absent => {}
            }
        }
        Some(terms)
    }
}

/// The dependency and containment links between the elements.
fn links(elements: &[Element]) -> Vec<Link> {
    let mut links = Vec::new();
    for (relation, parent, relationship) in relationships(elements) {
        let containment = match relation {
            Relation::Dependency => false,
            Relation::Contains => true,
            _ => continue,
        };
        // A complete relationship without a target says that the element has no dependency, as
        // `NONE` does in SPDX 2.
        let none = relationship.to.is_empty() && relationship.complete == Some(true);
        links.extend(
            relationship
                .to
                .iter()
                .copied()
                .chain(none.then_some(Id::NONE))
                .map(|child| Link {
                    parent,
                    child,
                    containment,
                }),
        );
    }
    links
}

/// Parses an SPDX 3 JSON-LD document whose version is `version`, spelled `SPDX-3.0.1`.
pub(super) fn parse(document: &[u8], version: String) -> Result<ParsedSbom> {
    if !SUPPORTED_SPDX3_VERSIONS.contains(&version.as_str()) {
        return Err(Error::invalid(Problem::UnsupportedSpdxVersion { version }));
    }
    let mut document = reader::read(document).map_err(|error| {
        Error::invalid(Problem::InvalidSpdx {
            detail: capped(&error.to_string()),
        })
    })?;
    if !document.has_graph {
        return Err(Error::invalid(Problem::Spdx3WithoutGraph));
    }
    if let Some(property) = document.embedded.take() {
        return Err(Error::invalid(Problem::Spdx3EmbeddedElement { property }));
    }
    let graph = Graph::new(&document);
    let (projects, only_root) = graph.projects();
    let links = links(graph.elements);
    let relations = Relations::new(&links);

    let mut tally = Tally::default();
    document_checks(&graph, &version, &mut tally);

    let mut collector = Collector::default();
    let mut references = References::default();
    let mut licenses = Licenses::new(&graph);
    let mut distributions = HashMap::new();
    for package in graph.elements {
        let id = package.id;
        if id.is_some() && id == only_root {
            continue;
        }
        match package.kind {
            Kind::Package => {}
            Kind::IgnoredPackage => {
                if let Some(id) = id {
                    references.discard(id, false);
                }
                continue;
            }
            _ => continue,
        }
        let license = id.and_then(|id| licenses.of_package(id));
        let distribution = id.map_or_else(Facts::default, |id| {
            *distributions
                .entry(id)
                .or_insert_with(|| distribution(&graph, id))
        });
        tally.component(package_checks(
            &graph,
            package,
            distribution,
            license,
            &relations,
        ));
        let kept = collector.add(
            package.name.as_deref().unwrap_or_default(),
            package.version.as_deref().map(str::to_owned),
            package.package_url.as_deref(),
            license.map(|(license, _)| license.clone()),
        );
        match (id, kept) {
            (Some(id), Some(purl)) => references.keep(id, purl),
            (Some(id), None) => references.discard(id, true),
            (None, _) => {}
        }
    }
    references.forget_ambiguous();
    let (dependencies, partial) = dependency_edges(links, &projects, &references);
    let serial_number = graph
        .of_kind(Kind::Document)
        .next()
        .and_then(|document| document.id)
        .map(|id| graph.texts.get(id).to_owned());
    Ok(collector.finish(
        version,
        serial_number,
        dependencies,
        partial,
        Some(tally.finish()),
    ))
}

/// The facts of the files that a package is distributed as, together.
fn distribution(graph: &Graph, package: Id) -> Facts {
    let mut facts = Facts::default();
    for file in graph
        .reached(package, Relation::DistributionArtifact)
        .iter()
        .filter_map(|id| graph.get(*id))
    {
        facts.named |= file.facts.named;
        facts.hash |= file.facts.hash;
        facts.sha512 |= file.facts.sha512;
        facts.structured |= file.facts.structured;
    }
    facts
}

fn document_checks(graph: &Graph, version: &str, tally: &mut Tally) {
    let document = graph.of_kind(Kind::Document).next();
    // The creation information of the document: the one it writes out or names. A document that
    // gives none uses the first `CreationInfo` of the graph, as a tool that writes the document
    // and its information apart does.
    let info: Option<&Creation> = match document {
        Some(document) if document.embedded_creation.is_some() => {
            document.embedded_creation.as_deref()
        }
        Some(document) if !document.creation_ids.is_empty() => document
            .creation_ids
            .iter()
            .find_map(|id| graph.get(*id))
            .map(|element| &element.creation),
        _ => graph
            .of_kind(Kind::CreationInfo)
            .next()
            .map(|element| &element.creation),
    };
    let facts = |ids: fn(&Creation) -> &[Id]| {
        info.map_or(&[][..], ids)
            .iter()
            .filter_map(|id| graph.get(*id))
            .map(|element| element.facts)
    };
    let creators = || facts(|info| &info.created_by);
    let tools = || facts(|info| &info.created_using).filter(|tool| tool.named);
    tally.document(Check::SbomAuthor, creators().any(|agent| agent.named));
    tally.document(
        Check::SbomAuthorContact,
        creators().any(|agent| agent.contact),
    );
    tally.document(Check::SbomTimestamp, info.is_some_and(|info| info.dated));
    tally.document(Check::SbomToolName, tools().next().is_some());
    tally.document(
        Check::SbomToolVersion,
        tools().next().is_some() && tools().all(|tool| tool.versioned),
    );
    tally.document(
        Check::SbomGenerationContext,
        graph
            .of_kind(Kind::SoftwareBom)
            .any(|bom| bom.facts.sbom_type),
    );
    // The identifier of the document names one version of it, as for SPDX 2, unless it is a
    // blank node, which is not stable.
    tally.document(
        Check::SbomVersion,
        document
            .and_then(|document| document.id)
            .is_some_and(|id| !graph.texts.get(id).starts_with("_:")),
    );
    tally.document(
        Check::SbomFormatVersion,
        version_at_least(
            version.strip_prefix("SPDX-").unwrap_or(version),
            MINIMUM_SPDX_VERSION,
        ),
    );
    // `noAssertion` says nothing about the completeness.
    tally.document(
        Check::SbomDependencyCompleteness,
        graph.elements.iter().any(|element| {
            matches!(
                element.relation,
                Some(Relation::Dependency | Relation::Contains)
            ) && element.complete.is_some()
        }),
    );
    tally.document(Check::SbomSignature, false);
}

/// The checks that a package meets. `distribution` is the facts of the files that it is
/// distributed as: they carry its name, its hashes and the properties of TR-03183-2.
fn package_checks(
    graph: &Graph,
    package: &Element,
    distribution: Facts,
    license: Option<&(String, bool)>,
    relations: &Relations,
) -> Vec<Check> {
    let mut met = Vec::new();
    let mut check = |check: Check, condition: bool| {
        if condition {
            met.push(check);
        }
    };
    let producers = || {
        package
            .producers
            .iter()
            .filter_map(|id| graph.get(*id))
            .map(|agent| agent.facts)
    };
    check(
        Check::ComponentVersion,
        package
            .version
            .as_deref()
            .is_some_and(|version| !version.trim().is_empty()),
    );
    check(
        Check::ComponentProducer,
        producers().any(|agent| agent.named),
    );
    check(
        Check::ComponentCreatorContact,
        producers().any(|agent| agent.contact),
    );
    check(Check::ComponentIdentifier, package.facts.identifier);
    // The hashes of the package itself count too.
    check(
        Check::ComponentHash,
        package.facts.hash || distribution.hash,
    );
    check(
        Check::ComponentHashSha512,
        package.facts.sha512 || distribution.sha512,
    );
    check(Check::ComponentLicense, license.is_some());
    check(
        Check::ComponentLicenseValid,
        license.is_some_and(|(_, valid)| *valid),
    );
    let related = |ids: &HashSet<Id>| package.id.is_some_and(|id| ids.contains(&id));
    check(Check::ComponentDependencies, related(&relations.linked));
    check(Check::ComponentDependencyEntry, related(&relations.entries));
    check(Check::ComponentFilename, distribution.named);
    check(Check::ComponentBsiProperties, distribution.structured);
    met
}
