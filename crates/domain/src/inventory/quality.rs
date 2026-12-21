//! The quality tally ([`crate::quality`]) of a CycloneDX document, read from the model the
//! parser already built.
//!
//! The fields come from the BSI TR-03183-2 mapping of its data fields to CycloneDX (tables 8
//! to 11) and from the CycloneDX specification, for versions 1.3 to 1.7. Where a field exists in
//! some versions only, a document of an older version simply does not have it: the lifecycle
//! phases (`metadata.lifecycles`) are 1.5, and `metadata.manufacturer`, the entity that created
//! the BOM, is 1.6. Before 1.6 only `metadata.authors` names the creator. The older
//! `metadata.manufacture` is the manufacturer of the described component, not the creator of the
//! SBOM, so it is not read.
//!
//! Some readings are wider than the sources, and the reference page of the guide lists them. The
//! producer of a component may be its supplier, publisher or author, and the contact of a
//! component may come from its supplier when it has no manufacturer: the sources keep the
//! supplier apart from the manufacturer, but generators seldom fill `manufacturer`. The contact
//! of an SBOM or of a component may be the email of an author. A hash on the component counts
//! next to the hash of its `distribution` reference, and a composition that covers one
//! component is enough to say that the dependencies are complete.

use std::collections::HashSet;

use cyclonedx_bom::models::{
    bom::Bom,
    component::{Classification, Component},
    composition::AggregateType,
    external_reference::ExternalReferenceType,
    hash::{HashAlgorithm, Hashes},
    organization::OrganizationalEntity,
    tool::Tools,
};

use crate::quality::{Check, Report, Tally};

/// The lowest CycloneDX version that BSI TR-03183-2 accepts.
const MINIMUM_CYCLONEDX_VERSION: (u32, u32, u32) = (1, 6, 0);

/// Whether a dotted version (`1.6`, `3.0.1`) is at least `minimum`. Missing parts are zero; a
/// version that is not numbers separated by dots is not.
pub(super) fn version_at_least(version: &str, minimum: (u32, u32, u32)) -> bool {
    let mut parts = [0_u32; 3];
    for (slot, part) in parts.iter_mut().zip(version.split('.')) {
        match part.parse() {
            Ok(number) => *slot = number,
            Err(_) => return false,
        }
    }
    (parts[0], parts[1], parts[2]) >= minimum
}

/// Whether a license is a valid SPDX license expression. Deprecated identifiers (`GPL-2.0`,
/// `LGPL-2.1`) stay valid: they are on the SPDX list and generators write them. The case and the
/// operators are strict, which is what TR-03183-2 asks for.
pub(super) fn is_valid_license_expression(license: &str) -> bool {
    let mode = spdx::ParseMode {
        allow_deprecated: true,
        allow_postfix_plus_on_gpl: true,
        ..spdx::ParseMode::STRICT
    };
    spdx::Expression::parse_mode(license, mode).is_ok()
}

/// Whether a tool name written `name-version` gives a version: a hyphen, an optional `v` and a
/// digit, as in the specification's example `Tool: LicenseFind-1.0`, in `scanner-v1.2.0` and in
/// `scanner-1.2.0-rc1`. A name with only a hyphen followed by a letter has none.
pub(super) fn tool_has_version(name: &str) -> bool {
    name.match_indices('-').any(|(index, _)| {
        let version = &name[index + 1..];
        let version = version.strip_prefix(['v', 'V']).unwrap_or(version);
        version.starts_with(|character: char| character.is_ascii_digit())
    })
}

/// The lowest SPDX version that BSI TR-03183-2 accepts.
pub(super) const MINIMUM_SPDX_VERSION: (u32, u32, u32) = (3, 0, 1);

fn filled(text: Option<&impl AsRef<str>>) -> bool {
    text.is_some_and(|text| !text.as_ref().trim().is_empty())
}

fn has_name(entity: Option<&OrganizationalEntity>) -> bool {
    entity.is_some_and(|entity| filled(entity.name.as_ref()))
}

/// Whether an entity has a web address or the email of a contact.
fn has_contact(entity: Option<&OrganizationalEntity>) -> bool {
    entity.is_some_and(|entity| {
        entity
            .url
            .iter()
            .flatten()
            .any(|url| !url.as_ref().trim().is_empty())
            || entity
                .contact
                .iter()
                .flatten()
                .any(|contact| filled(contact.email.as_ref()))
    })
}

fn has_hash(hashes: Option<&Hashes>, only: Option<HashAlgorithm>) -> bool {
    hashes.is_some_and(|hashes| {
        hashes.0.iter().any(|hash| {
            !hash.content.0.trim().is_empty() && only.as_ref().is_none_or(|alg| *alg == hash.alg)
        })
    })
}

/// The tally of a CycloneDX document of version `specification_version`.
pub(super) fn cyclonedx(bom: &Bom, specification_version: &str) -> Report {
    let mut tally = Tally::default();
    let metadata = bom.metadata.as_ref();

    let manufacturer = metadata.and_then(|metadata| metadata.manufacturer.as_ref());
    let authors = metadata
        .and_then(|metadata| metadata.authors.as_ref())
        .map_or(&[][..], Vec::as_slice);
    tally.document(
        Check::SbomAuthor,
        has_name(manufacturer)
            || authors
                .iter()
                .any(|author| filled(author.name.as_ref()) || filled(author.email.as_ref())),
    );
    tally.document(
        Check::SbomAuthorContact,
        has_contact(manufacturer) || authors.iter().any(|author| filled(author.email.as_ref())),
    );
    tally.document(
        Check::SbomTimestamp,
        metadata.is_some_and(|metadata| {
            metadata
                .timestamp
                .as_ref()
                .is_some_and(|timestamp| !timestamp.to_string().trim().is_empty())
        }),
    );

    // Each tool is its name and whether it has a version.
    let tools: Vec<(bool, bool)> = match metadata.and_then(|metadata| metadata.tools.as_ref()) {
        Some(Tools::List(tools)) => tools
            .iter()
            .map(|tool| (filled(tool.name.as_ref()), filled(tool.version.as_ref())))
            .collect(),
        Some(Tools::Object {
            components,
            services,
        }) => {
            let components = components.iter().flat_map(|components| &components.0);
            let services = services.iter().flat_map(|services| &services.0);
            components
                .map(|tool| (filled(Some(&tool.name)), filled(tool.version.as_ref())))
                .chain(
                    services.map(|tool| (filled(Some(&tool.name)), filled(tool.version.as_ref()))),
                )
                .collect()
        }
        None => Vec::new(),
    };
    let named = || tools.iter().filter(|(name, _)| *name);
    tally.document(Check::SbomToolName, named().next().is_some());
    tally.document(
        Check::SbomToolVersion,
        named().next().is_some() && named().all(|(_, version)| *version),
    );
    tally.document(
        Check::SbomGenerationContext,
        metadata
            .and_then(|metadata| metadata.lifecycles.as_ref())
            .is_some_and(|lifecycles| !lifecycles.0.is_empty()),
    );
    // The `version` of the BOM is a number that the schema defaults to 1: a CycloneDX document
    // always says which version it is.
    tally.document(Check::SbomVersion, true);
    tally.document(
        Check::SbomFormatVersion,
        version_at_least(specification_version, MINIMUM_CYCLONEDX_VERSION),
    );
    tally.document(
        Check::SbomDependencyCompleteness,
        bom.compositions.as_ref().is_some_and(|compositions| {
            compositions.0.iter().any(|composition| {
                composition.aggregate != AggregateType::NotSpecified
                    && (composition.dependencies.iter().flatten().next().is_some()
                        || composition.assemblies.iter().flatten().next().is_some())
            })
        }),
    );
    tally.document(Check::SbomSignature, bom.signature.is_some());

    // `entries` are the components with an entry of their own, even an empty one: the
    // specification asks for one per component. `graph` adds the components that only another
    // entry names.
    let mut entries: HashSet<&str> = HashSet::new();
    let mut graph: HashSet<&str> = HashSet::new();
    for dependency in bom
        .dependencies
        .iter()
        .flat_map(|dependencies| &dependencies.0)
    {
        entries.insert(&dependency.dependency_ref);
        // An entry that lists nothing links nothing: it is an entry, not a relationship.
        if !dependency.dependencies.is_empty() {
            graph.insert(&dependency.dependency_ref);
            graph.extend(dependency.dependencies.iter().map(String::as_str));
        }
    }
    let graphs = Graphs { entries, graph };
    if let Some(components) = &bom.components {
        walk(&components.0, &graphs, false, &mut tally);
    }
    tally.finish()
}

/// The components that the `dependencies` of a BOM name.
struct Graphs<'a> {
    entries: HashSet<&'a str>,
    graph: HashSet<&'a str>,
}

/// Walks the components. `nested` is whether the components belong to another one: TR-03183-2
/// maps "contains" to this nesting, so a component and the ones it holds are linked.
fn walk(components: &[Component], graphs: &Graphs, nested: bool, tally: &mut Tally) {
    for component in components {
        // The components that the inventory keeps or skips: files and the operating system
        // describe what was scanned, not what was built from.
        if !matches!(
            component.component_type,
            Classification::File | Classification::OperatingSystem
        ) {
            let holds = component
                .components
                .as_ref()
                .is_some_and(|children| !children.0.is_empty());
            tally.component(component_checks(component, graphs, nested, holds));
        }
        if let Some(children) = &component.components {
            walk(&children.0, graphs, true, tally);
        }
    }
}

fn component_checks(
    component: &Component,
    graphs: &Graphs,
    nested: bool,
    holds: bool,
) -> Vec<Check> {
    let mut met = Vec::new();
    let mut check = |check: Check, condition: bool| {
        if condition {
            met.push(check);
        }
    };
    let supplier = component.supplier.as_ref();
    let manufacturer = component.manufacturer.as_ref();
    check(Check::ComponentVersion, filled(component.version.as_ref()));
    check(
        Check::ComponentProducer,
        has_name(supplier)
            || has_name(manufacturer)
            || filled(component.publisher.as_ref())
            || filled(component.author.as_ref())
            || component
                .authors
                .iter()
                .flatten()
                .any(|author| filled(author.name.as_ref())),
    );
    check(
        Check::ComponentCreatorContact,
        has_contact(manufacturer)
            || (manufacturer.is_none() && has_contact(supplier))
            || component
                .authors
                .iter()
                .flatten()
                .any(|author| filled(author.email.as_ref())),
    );
    let intrinsic = |ids: &Option<Vec<String>>| {
        ids.iter()
            .flatten()
            .any(|identifier| !identifier.trim().is_empty())
    };
    check(
        Check::ComponentIdentifier,
        component
            .purl
            .as_ref()
            .is_some_and(|purl| !purl.to_string().trim().is_empty())
            || component
                .cpe
                .as_ref()
                .is_some_and(|cpe| !cpe.to_string().trim().is_empty())
            || component.swid.is_some()
            || intrinsic(&component.omnibor_id)
            || intrinsic(&component.swhid),
    );
    // Hashes sit on the component, or, as TR-03183-2 maps the hash of the deployable
    // component, on its `distribution` external reference.
    let distribution_hashes = || {
        component
            .external_references
            .iter()
            .flat_map(|references| &references.0)
            .filter(|reference| {
                reference.external_reference_type == ExternalReferenceType::Distribution
            })
            .map(|reference| reference.hashes.as_ref())
    };
    check(
        Check::ComponentHash,
        has_hash(component.hashes.as_ref(), None)
            || distribution_hashes().any(|hashes| has_hash(hashes, None)),
    );
    check(
        Check::ComponentHashSha512,
        has_hash(component.hashes.as_ref(), Some(HashAlgorithm::SHA_512))
            || distribution_hashes().any(|hashes| has_hash(hashes, Some(HashAlgorithm::SHA_512))),
    );
    // `NOASSERTION` and `NONE` say that nothing is known: they are no licence, as in SPDX.
    let license = super::cyclonedx_license_of(component.licenses.as_ref(), |term| {
        super::known_license(term).is_some()
    });
    check(Check::ComponentLicense, license.is_some());
    check(
        Check::ComponentLicenseValid,
        license.as_deref().is_some_and(is_valid_license_expression),
    );
    let reference = component.bom_ref.as_deref();
    check(
        Check::ComponentDependencies,
        nested || holds || reference.is_some_and(|reference| graphs.graph.contains(reference)),
    );
    check(
        Check::ComponentDependencyEntry,
        holds || reference.is_some_and(|reference| graphs.entries.contains(reference)),
    );
    let property = |name: &str| {
        component
            .properties
            .iter()
            .flat_map(|properties| &properties.0)
            .any(|property| property.name == name && filled(Some(&property.value)))
    };
    check(Check::ComponentFilename, property("bsi:component:filename"));
    check(
        Check::ComponentBsiProperties,
        property("bsi:component:executable")
            && property("bsi:component:archive")
            && property("bsi:component:structured"),
    );
    met
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_by_number() {
        assert!(version_at_least("1.6", (1, 6, 0)));
        assert!(version_at_least("1.10", (1, 6, 0)));
        assert!(version_at_least("2", (1, 6, 0)));
        assert!(!version_at_least("1.5", (1, 6, 0)));
        assert!(version_at_least("3.0.1", (3, 0, 1)));
        assert!(!version_at_least("3.0.0", (3, 0, 1)));
        assert!(!version_at_least("2.3", (3, 0, 1)));
        assert!(!version_at_least("one", (1, 6, 0)));
    }
}
