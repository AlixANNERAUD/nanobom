//! SPDX 3.0 documents: the inventory they give.

use std::{sync::mpsc, thread, time::Duration};

use nanobom_domain::{documents::SPDX_MEDIA_TYPE, error::Error, inventory, problem::Problem};
use serde_json::{Value, json};

use crate::dependencies::assert_package_urls_are_shared;

const BASE: &str = "https://example.org/spdx/web-1.0";
const CONTEXT: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";

/// A project `web` that depends on `express`, which depends on `lodash`, `debug` and `left-pad`.
/// `left-pad` has no package URL. The licence of `lodash` is concluded, that of `debug` is only
/// declared, and its concluded one is `NOASSERTION`.
fn document() -> Value {
    let id = |name: &str| format!("{BASE}/{name}");
    let package = |name: &str, extra: Value| {
        let mut package = json!({
            "type": "software_Package", "spdxId": id(name), "name": name,
            "software_packageVersion": "1.0.0"
        });
        package
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        package
    };
    let relationship = |name: &str, kind: &str, from: &str, to: &[&str]| {
        json!({
            "type": "Relationship", "spdxId": id(name), "relationshipType": kind,
            "from": id(from), "to": to.iter().map(|to| id(to)).collect::<Vec<_>>()
        })
    };
    let expression = |name: &str, text: &str| {
        json!({
            "type": "simplelicensing_LicenseExpression", "spdxId": id(name),
            "simplelicensing_licenseExpression": text
        })
    };
    json!({
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {"type": "SpdxDocument", "spdxId": id("document"), "rootElement": [id("web")]},
            package("web", json!({})),
            package("express", json!({"externalIdentifier": [{
                "type": "ExternalIdentifier", "externalIdentifierType": "packageUrl",
                "identifier": "pkg:npm/express@4.18.2"
            }]})),
            package("lodash", json!({"software_packageUrl": "pkg:npm/lodash@4.17.20"})),
            package("debug", json!({"software_packageUrl": "pkg:npm/debug@2.6.8"})),
            package("left-pad", json!({})),
            expression("license-mit", "MIT"),
            expression("license-unknown", "NOASSERTION"),
            relationship("dependency-web", "dependsOn", "web", &["express"]),
            relationship(
                "dependency-express", "dependsOn", "express", &["lodash", "debug", "left-pad"]
            ),
            relationship("license-lodash", "hasConcludedLicense", "lodash", &["license-mit"]),
            relationship("license-debug", "hasConcludedLicense", "debug", &["license-unknown"]),
            relationship("declared-debug", "hasDeclaredLicense", "debug", &["license-mit"]),
        ]
    })
}

fn parse(document: &Value) -> inventory::ParsedSbom {
    inventory::parse(document.to_string().as_bytes()).unwrap()
}

/// Parses a document made to multiply the work, which takes about a second. The sizes in the
/// tests are such that work for each pair of two parts of the document takes many minutes.
pub fn parse_in_time(document: &Value) -> inventory::ParsedSbom {
    let document = document.to_string();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        // Nobody listens any more when the time is over.
        let _ = sender.send(inventory::parse(document.as_bytes()).unwrap());
    });
    receiver
        .recv_timeout(Duration::from_secs(60))
        .expect("the work grows with the size of the document")
}

#[test]
fn edges_share_package_urls() {
    assert_package_urls_are_shared(&parse(&document()));
}

#[test]
fn packages_licenses_and_dependencies_are_read() {
    let sbom = parse(&document());
    assert_eq!(sbom.specification_version, "SPDX-3.0.1");
    assert_eq!(
        sbom.serial_number.as_deref(),
        Some("https://example.org/spdx/web-1.0/document")
    );
    let found: Vec<(&str, Option<&str>)> = sbom
        .components
        .iter()
        .map(|component| (component.purl.as_str(), component.license.as_deref()))
        .collect();
    assert_eq!(
        found,
        [
            ("pkg:npm/debug@2.6.8", Some("MIT")),
            ("pkg:npm/express@4.18.2", None),
            ("pkg:npm/lodash@4.17.20", Some("MIT")),
        ]
    );
    // `left-pad` has no package URL; the root package is the project, not a component.
    assert_eq!(sbom.skipped_count, 1);
    assert_eq!(sbom.skipped[0].name, "left-pad");
    let edges: Vec<(Option<&str>, &str)> = sbom
        .dependencies
        .iter()
        .map(|edge| (edge.parent.as_deref(), &*edge.child))
        .collect();
    assert_eq!(
        edges,
        [
            (None, "pkg:npm/express@4.18.2"),
            (Some("pkg:npm/express@4.18.2"), "pkg:npm/debug@2.6.8"),
            (Some("pkg:npm/express@4.18.2"), "pkg:npm/lodash@4.17.20"),
        ]
    );
    // `left-pad` is a leaf: no path went through it, so no link is lost.
    assert!(!sbom.dependencies_partial);
}

#[test]
fn the_stored_document_has_the_spdx_media_type() {
    let sbom = parse(&document());
    assert_eq!(sbom.document.unwrap().media_type, SPDX_MEDIA_TYPE);
}

#[test]
fn both_supported_versions_are_read_and_others_are_not() {
    for (context, accepted) in [("3.0.0", true), ("3.0.1", true), ("3.1.0", false)] {
        let mut document = document();
        document["@context"] = json!(format!(
            "https://spdx.org/rdf/{context}/spdx-context.jsonld"
        ));
        let result = inventory::parse(document.to_string().as_bytes());
        assert_eq!(result.is_ok(), accepted, "{context}");
        if accepted {
            assert_eq!(
                result.unwrap().specification_version,
                format!("SPDX-{context}")
            );
        }
    }
}

#[test]
fn single_values_replace_lists_and_odd_entries_are_ignored() {
    let document = json!({
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": "urn:root"},
            {"type": "software_Package", "spdxId": "urn:root", "name": "app"},
            {
                "type": "software_Package", "spdxId": "urn:lib", "name": "lib",
                "software_packageUrl": "pkg:cargo/lib@1.0.0",
                "suppliedBy": {"type": "Organization", "name": "embedded, not a reference"}
            },
            {"type": "software_Package", "spdxId": "urn:dep", "name": "dep", "software_packageUrl": "pkg:cargo/dep@1.0.0"},
            {
                "type": "Relationship", "spdxId": "urn:rel", "from": "urn:root",
                "relationshipType": "dependsOn", "to": "urn:lib"
            },
            {
                "type": "Relationship", "spdxId": "urn:rel2", "from": "urn:lib",
                "relationshipType": "dependsOn", "to": "urn:dep"
            },
            {"type": "Relationship", "relationshipType": "dependsOn", "to": ["urn:lib"]},
            {"type": "software_Package", "spdxId": "urn:odd", "name": 7, "software_packageUrl": null},
            null
        ]
    });
    let sbom = parse(&document);
    assert_eq!(sbom.components.len(), 2);
    assert_eq!(sbom.skipped_count, 1);
    // Both relationships give single values: the project depends on `lib`, which depends on
    // `dep`. The project's edge is kept because `lib` is linked to another package.
    assert_eq!(sbom.dependencies.len(), 2);
    assert_eq!(sbom.dependencies[0].parent, None);
}

#[test]
fn a_malformed_graph_is_an_invalid_document() {
    let error = inventory::parse(
        br#"{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": 3}"#,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("invalid SPDX document"),
        "{error}"
    );
}

fn problem(document: &Value) -> Problem {
    match inventory::parse(document.to_string().as_bytes()) {
        Err(Error::Invalid(problem)) => problem,
        other => panic!("expected a problem, got {other:?}"),
    }
}

/// A document whose graph is `elements`, preceded by a document that has `urn:root` as root.
fn graph(elements: Vec<Value>) -> Value {
    let mut graph = vec![
        json!({"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": ["urn:root"]}),
        json!({"type": "software_Package", "spdxId": "urn:root", "name": "app"}),
    ];
    graph.extend(elements);
    json!({"@context": CONTEXT, "@graph": graph})
}

fn package(id: &str, purl: Option<&str>) -> Value {
    json!({
        "type": "software_Package", "spdxId": id, "name": id,
        "software_packageUrl": purl
    })
}

fn relationship(kind: &str, from: Value, to: Value) -> Value {
    json!({"type": "Relationship", "relationshipType": kind, "from": from, "to": to})
}

fn edges(sbom: &inventory::ParsedSbom) -> Vec<(Option<&str>, &str)> {
    sbom.dependencies
        .iter()
        .map(|edge| (edge.parent.as_deref(), &*edge.child))
        .collect()
}

#[test]
fn a_document_without_a_graph_is_refused_and_not_read_as_empty() {
    let without = json!({"@context": CONTEXT});
    assert_eq!(problem(&without), Problem::Spdx3WithoutGraph);
    let null = json!({"@context": CONTEXT, "@graph": null});
    assert_eq!(problem(&null), Problem::Spdx3WithoutGraph);
    // An empty graph is a valid document with no component.
    let empty = json!({"@context": CONTEXT, "@graph": []});
    assert!(parse(&empty).components.is_empty());
    assert!(
        Problem::Spdx3WithoutGraph.to_string().contains("@graph"),
        "{}",
        Problem::Spdx3WithoutGraph
    );
}

#[test]
fn an_element_written_where_an_identifier_belongs_is_refused() {
    let embedded = json!({"type": "software_Package", "spdxId": "urn:lib", "name": "lib"});
    let cases = [
        (
            "rootElement",
            json!({"type": "SpdxDocument", "spdxId": "urn:other", "rootElement": [embedded]}),
        ),
        (
            "element",
            json!({"type": "Bom", "spdxId": "urn:bom", "element": embedded}),
        ),
        (
            "from",
            json!({"type": "Relationship", "relationshipType": "dependsOn",
                   "from": embedded, "to": ["urn:root"]}),
        ),
        (
            "to",
            json!({"type": "Relationship", "relationshipType": "dependsOn",
                   "from": "urn:root", "to": [embedded]}),
        ),
        (
            "subject",
            json!({"type": "Annotation", "spdxId": "urn:note", "subject": embedded}),
        ),
        (
            "security_assessedElement",
            json!({"type": "security_VexFixedVulnAssessmentRelationship",
                   "security_assessedElement": embedded}),
        ),
    ];
    for (property, element) in cases {
        let found = problem(&graph(vec![element]));
        assert_eq!(
            found,
            Problem::Spdx3EmbeddedElement {
                property: property.to_owned()
            }
        );
        assert!(found.to_string().contains(property), "{found}");
    }
    // The creation information may be embedded, and is not read here.
    let sbom = parse(&graph(vec![json!({
        "type": "software_Package", "spdxId": "urn:lib", "name": "lib",
        "software_packageUrl": "pkg:cargo/lib@1.0.0",
        "creationInfo": {"type": "CreationInfo", "created": "2026-12-01T10:00:00Z"}
    })]));
    assert_eq!(sbom.components.len(), 1);
}

#[test]
fn entries_of_the_graph_that_are_not_objects_are_ignored() {
    // A list would be read as the fields of an element, in order: type, then `spdxId`.
    let document = graph(vec![
        json!(["software_Package", "urn:list"]),
        json!("software_Package"),
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
    ]);
    let sbom = parse(&document);
    assert_eq!(sbom.components.len(), 1);
    assert_eq!(sbom.skipped_count, 0);
}

#[test]
fn a_relationship_has_one_origin() {
    let document = graph(vec![
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
        package("urn:dep", Some("pkg:cargo/dep@1.0.0")),
        package("urn:other", Some("pkg:cargo/other@1.0.0")),
        // Several origins: ignored, and not expanded into one link for each pair.
        relationship(
            "dependsOn",
            json!(["urn:lib", "urn:dep"]),
            json!(["urn:other"]),
        ),
        relationship("dependsOn", json!("urn:root"), json!(["urn:lib"])),
        relationship("dependsOn", json!("urn:lib"), json!(["urn:dep"])),
    ]);
    let sbom = parse(&document);
    assert_eq!(
        edges(&sbom),
        [
            (None, "pkg:cargo/lib@1.0.0"),
            (Some("pkg:cargo/lib@1.0.0"), "pkg:cargo/dep@1.0.0"),
        ]
    );
}

fn expression(id: &str, text: &str) -> Value {
    json!({
        "type": "simplelicensing_LicenseExpression", "spdxId": id,
        "simplelicensing_licenseExpression": text
    })
}

fn licenses(sbom: &inventory::ParsedSbom) -> Vec<Option<&str>> {
    sbom.components
        .iter()
        .map(|component| component.license.as_deref())
        .collect()
}

#[test]
fn a_software_bom_that_the_document_only_contains_is_not_the_project() {
    let mut document = json!({"@context": CONTEXT, "@graph": [
        {"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": ["urn:sbom-app"],
         "element": ["urn:app", "urn:sbom-lib", "urn:lib"]},
        {"type": "software_Sbom", "spdxId": "urn:sbom-app", "rootElement": ["urn:app"]},
        package("urn:app", Some("pkg:npm/app@1.0.0")),
        {"type": "software_Sbom", "spdxId": "urn:sbom-lib", "rootElement": ["urn:lib"]},
        package("urn:lib", Some("pkg:npm/lodash@4.17.20")),
    ]});
    let sbom = parse(&document);
    assert_eq!(sbom.components.len(), 1);
    assert_eq!(sbom.components[0].purl, "pkg:npm/lodash@4.17.20");
    // Without an `SpdxDocument`, a software BOM gives the project.
    document["@graph"].as_array_mut().unwrap().drain(..1);
    document["@graph"].as_array_mut().unwrap().remove(2);
    let sbom = parse(&document);
    assert_eq!(sbom.components.len(), 1);
    assert_eq!(sbom.components[0].purl, "pkg:npm/lodash@4.17.20");
}

#[test]
fn several_root_packages_are_components_when_they_have_a_package_url() {
    let document = json!({"@context": CONTEXT, "@graph": [
        {"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": ["urn:a", "urn:b", "urn:c"]},
        package("urn:a", Some("pkg:cargo/a@1.0.0")),
        package("urn:b", Some("pkg:cargo/b@1.0.0")),
        package("urn:c", None),
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
        relationship("dependsOn", json!("urn:a"), json!(["urn:lib"])),
        // The one without a package URL is still the project.
        relationship("dependsOn", json!("urn:c"), json!(["urn:a"])),
    ]});
    let sbom = parse(&document);
    assert_eq!(sbom.components.len(), 3);
    assert_eq!(sbom.skipped_count, 1);
    assert_eq!(sbom.skipped[0].name, "urn:c");
    assert_eq!(
        edges(&sbom),
        [
            (None, "pkg:cargo/a@1.0.0"),
            (Some("pkg:cargo/a@1.0.0"), "pkg:cargo/lib@1.0.0"),
        ]
    );
}

/// Without an edge from the project, no component would have a path.
#[test]
fn root_packages_that_are_components_are_direct_dependencies() {
    let document = json!({"@context": CONTEXT, "@graph": [
        {"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": ["urn:a", "urn:b"]},
        package("urn:a", Some("pkg:cargo/a@1.0.0")),
        package("urn:b", Some("pkg:cargo/b@1.0.0")),
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
        relationship("dependsOn", json!("urn:a"), json!(["urn:lib"])),
    ]});
    assert_eq!(
        edges(&parse(&document)),
        [
            (None, "pkg:cargo/a@1.0.0"),
            (Some("pkg:cargo/a@1.0.0"), "pkg:cargo/lib@1.0.0"),
        ]
    );
}

#[test]
fn a_root_package_with_an_invalid_package_url_is_the_project() {
    let document = json!({"@context": CONTEXT, "@graph": [
        {"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": ["urn:a", "urn:b"]},
        package("urn:a", Some("not a package URL")),
        package("urn:b", Some("pkg:cargo/b@1.0.0")),
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
        package("urn:dep", Some("pkg:cargo/dep@1.0.0")),
        relationship("dependsOn", json!("urn:a"), json!(["urn:lib"])),
        relationship("dependsOn", json!("urn:lib"), json!(["urn:dep"])),
    ]});
    let sbom = parse(&document);
    assert_eq!(sbom.skipped_count, 1);
    assert_eq!(
        edges(&sbom),
        [
            (None, "pkg:cargo/lib@1.0.0"),
            (Some("pkg:cargo/lib@1.0.0"), "pkg:cargo/dep@1.0.0"),
        ]
    );
}

#[test]
fn several_root_packages_without_a_package_url_are_counted_as_skipped() {
    let document = json!({"@context": CONTEXT, "@graph": [
        {"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": ["urn:a", "urn:b"]},
        package("urn:a", None),
        package("urn:b", None),
    ]});
    let sbom = parse(&document);
    assert!(sbom.components.is_empty());
    assert_eq!(sbom.skipped_count, 2);
}

#[test]
fn root_packages_that_share_an_identifier_are_one_root() {
    let document = graph(vec![
        package("urn:root", Some("pkg:cargo/app@1.0.0")),
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
    ]);
    let sbom = parse(&document);
    assert_eq!(sbom.components.len(), 1);
    assert_eq!(sbom.components[0].purl, "pkg:cargo/lib@1.0.0");
    assert_eq!(sbom.skipped_count, 0);
}

#[test]
fn only_the_special_elements_of_spdx_stand_for_none() {
    let link = |to: &str| {
        let document = graph(vec![
            package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
            package(to, Some("pkg:cargo/dep@1.0.0")),
            relationship("dependsOn", json!("urn:lib"), json!([to])),
        ]);
        parse(&document).dependencies.len()
    };
    assert_eq!(link("https://example.org/NoneElement"), 1);
    assert_eq!(link("https://spdx.org/rdf/3.0.1/terms/Core/NoneElement"), 0);
    assert_eq!(link("NoAssertionElement"), 0);
}

#[test]
fn a_long_identifier_is_not_read_again_for_each_target() {
    let long = "x".repeat(1024 * 1024);
    let document = graph(vec![
        package(&long, Some("pkg:cargo/lib@1.0.0")),
        package("b", Some("pkg:cargo/dep@1.0.0")),
        relationship("dependsOn", json!(long), json!(vec!["b"; 400_000])),
    ]);
    assert_eq!(
        edges(&parse_in_time(&document)),
        [(Some("pkg:cargo/lib@1.0.0"), "pkg:cargo/dep@1.0.0")]
    );
}

#[test]
fn a_long_license_is_not_read_again_for_each_mention() {
    let document = graph(vec![
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
        expression("a", &" ".repeat(1024 * 1024)),
        expression("urn:mit", "MIT"),
        relationship(
            "hasConcludedLicense",
            json!("urn:lib"),
            json!(vec!["a"; 400_000]),
        ),
        relationship("hasDeclaredLicense", json!("urn:lib"), json!("urn:mit")),
    ]);
    assert_eq!(licenses(&parse_in_time(&document)), [Some("MIT")]);
}

#[test]
fn elements_that_share_an_identifier_do_not_repeat_its_relationships() {
    let targets = vec!["a"; 400_000];
    let mut elements = vec![json!({"type": "SpdxDocument", "spdxId": "urn:doc"}); 10_000];
    elements.push(relationship("describes", json!("urn:doc"), json!(targets)));
    elements.extend(vec![
        package("urn:lib", Some("pkg:cargo/lib@1.0.0"));
        10_000
    ]);
    elements.push(expression("a", "NOASSERTION"));
    elements.push(relationship(
        "hasConcludedLicense",
        json!("urn:lib"),
        json!(targets),
    ));
    // Packages with one package URL are one component.
    assert_eq!(licenses(&parse_in_time(&graph(elements))), [None]);
}

#[test]
fn a_lifecycle_scoped_relationship_is_a_dependency() {
    let mut scoped = relationship("dependsOn", json!("urn:lib"), json!(["urn:dep"]));
    scoped["type"] = json!("LifecycleScopedRelationship");
    scoped["scope"] = json!("build");
    let document = graph(vec![
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
        package("urn:dep", Some("pkg:cargo/dep@1.0.0")),
        relationship("dependsOn", json!("urn:root"), json!(["urn:lib"])),
        scoped,
    ]);
    assert_eq!(
        edges(&parse(&document)),
        [
            (None, "pkg:cargo/lib@1.0.0"),
            (Some("pkg:cargo/lib@1.0.0"), "pkg:cargo/dep@1.0.0"),
        ]
    );
}

#[test]
fn contains_links_two_packages_and_the_project_contains_without_depending() {
    let document = graph(vec![
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
        package("urn:dep", Some("pkg:cargo/dep@1.0.0")),
        // The project contains every package, which says nothing about its dependencies.
        relationship("contains", json!("urn:root"), json!(["urn:lib", "urn:dep"])),
        relationship("contains", json!("urn:lib"), json!(["urn:dep"])),
    ]);
    assert_eq!(
        edges(&parse(&document)),
        [(Some("pkg:cargo/lib@1.0.0"), "pkg:cargo/dep@1.0.0")]
    );
}

#[test]
fn the_root_of_a_software_bom_is_the_project() {
    let document = json!({
        "@context": CONTEXT,
        "@graph": [
            {"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": ["urn:sbom"]},
            {"type": "software_Sbom", "spdxId": "urn:sbom", "rootElement": ["urn:root"]},
            package("urn:root", Some("pkg:cargo/app@1.0.0")),
            package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
            package("urn:dep", Some("pkg:cargo/dep@1.0.0")),
            relationship("dependsOn", json!("urn:root"), json!(["urn:lib"])),
            relationship("dependsOn", json!("urn:lib"), json!(["urn:dep"])),
        ]
    });
    let sbom = parse(&document);
    assert_eq!(sbom.components.len(), 2);
    assert_eq!(
        edges(&sbom),
        [
            (None, "pkg:cargo/lib@1.0.0"),
            (Some("pkg:cargo/lib@1.0.0"), "pkg:cargo/dep@1.0.0"),
        ]
    );
}

#[test]
fn an_identifier_given_to_two_packages_is_ambiguous() {
    let document = graph(vec![
        package("urn:twin", Some("pkg:cargo/one@1.0.0")),
        package("urn:twin", Some("pkg:cargo/two@1.0.0")),
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
        relationship("dependsOn", json!("urn:lib"), json!(["urn:twin"])),
    ]);
    let sbom = parse(&document);
    assert_eq!(sbom.components.len(), 3);
    assert!(sbom.dependencies.is_empty());
    assert!(sbom.dependencies_partial);
}

#[test]
fn references_to_missing_elements_and_cycles_are_harmless() {
    let document = graph(vec![
        package("urn:a", Some("pkg:cargo/a@1.0.0")),
        package("urn:b", Some("pkg:cargo/b@1.0.0")),
        relationship(
            "dependsOn",
            json!("urn:root"),
            json!(["urn:a", "urn:missing"]),
        ),
        relationship("dependsOn", json!("urn:a"), json!(["urn:b"])),
        relationship("dependsOn", json!("urn:b"), json!(["urn:a"])),
        relationship("dependsOn", json!("urn:missing"), json!(["urn:b"])),
    ]);
    assert_eq!(
        edges(&parse(&document)),
        [
            (None, "pkg:cargo/a@1.0.0"),
            (Some("pkg:cargo/a@1.0.0"), "pkg:cargo/b@1.0.0"),
            (Some("pkg:cargo/b@1.0.0"), "pkg:cargo/a@1.0.0"),
        ]
    );
}

#[test]
fn blank_nodes_identify_elements_without_a_spdx_id() {
    let document = json!({
        "@context": CONTEXT,
        "@graph": [
            {"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": ["_:root"]},
            {"type": "software_Package", "@id": "_:root", "name": "app"},
            {"type": "software_Package", "@id": "_:lib", "name": "lib",
             "software_packageUrl": "pkg:cargo/lib@1.0.0"},
            {"type": "software_Package", "@id": "_:dep", "name": "dep",
             "software_packageUrl": "pkg:cargo/dep@1.0.0"},
            {"type": "Relationship", "@id": "_:link", "relationshipType": "dependsOn",
             "from": "_:root", "to": ["_:lib"]},
            {"type": "Relationship", "@id": "_:link2", "relationshipType": "dependsOn",
             "from": "_:lib", "to": ["_:dep"]},
        ]
    });
    let sbom = parse(&document);
    assert_eq!(sbom.components.len(), 2);
    assert_eq!(
        edges(&sbom),
        [
            (None, "pkg:cargo/lib@1.0.0"),
            (Some("pkg:cargo/lib@1.0.0"), "pkg:cargo/dep@1.0.0"),
        ]
    );
}

#[test]
fn ai_and_dataset_packages_are_packages() {
    let document = graph(vec![
        json!({"type": "ai_AIPackage", "spdxId": "urn:model", "name": "model",
               "software_packageUrl": "pkg:huggingface/acme/model@1.0.0"}),
        json!({"type": "dataset_DatasetPackage", "spdxId": "urn:data", "name": "data",
               "software_packageUrl": "pkg:generic/data@2.0.0"}),
    ]);
    assert_eq!(parse(&document).components.len(), 2);
}

#[test]
fn listed_licenses_are_read_from_an_element_or_from_their_address() {
    let listed = |name: &str| {
        json!({
            "type": "expandedlicensing_ListedLicense",
            "spdxId": format!("https://spdx.org/licenses/{name}"), "name": name
        })
    };
    let document = graph(vec![
        package("urn:one", Some("pkg:cargo/one@1.0.0")),
        package("urn:two", Some("pkg:cargo/two@1.0.0")),
        package("urn:three", Some("pkg:cargo/three@1.0.0")),
        listed("Apache-2.0"),
        relationship(
            "hasConcludedLicense",
            json!("urn:one"),
            json!(["https://spdx.org/licenses/Apache-2.0"]),
        ),
        // Only the address, with no element for it.
        relationship(
            "hasDeclaredLicense",
            json!("urn:two"),
            json!(["https://spdx.org/licenses/MIT"]),
        ),
        // An address that does not name a licence of the list.
        relationship(
            "hasDeclaredLicense",
            json!("urn:three"),
            json!(["https://example.org/licenses/MIT"]),
        ),
    ]);
    let sbom = parse(&document);
    let licenses: Vec<(&str, Option<&str>)> = sbom
        .components
        .iter()
        .map(|component| (component.purl.as_str(), component.license.as_deref()))
        .collect();
    assert_eq!(
        licenses,
        [
            ("pkg:cargo/one@1.0.0", Some("Apache-2.0")),
            ("pkg:cargo/three@1.0.0", None),
            ("pkg:cargo/two@1.0.0", Some("MIT")),
        ]
    );
}

#[test]
fn a_licence_longer_than_the_bound_is_dropped_whatever_its_form() {
    let long = "A".repeat(1_500);
    let document = graph(vec![
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
        expression("urn:long", &long),
        expression("urn:mit", "MIT"),
        relationship(
            "hasConcludedLicense",
            json!("urn:lib"),
            json!(["urn:long", "urn:mit"]),
        ),
    ]);
    assert_eq!(licenses(&parse(&document)), [None]);
    // The bound counts characters, and a licence named twice once.
    let name = "é".repeat(600);
    let document = graph(vec![
        package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
        expression("urn:one", &name),
        expression("urn:two", &name),
        relationship(
            "hasConcludedLicense",
            json!("urn:lib"),
            json!(["urn:one", "urn:two", "urn:one"]),
        ),
    ]);
    assert_eq!(licenses(&parse(&document)), [Some(name.as_str())]);
}

/// The declared licence does not replace a concluded one that nanobom cannot read, and neither
/// does a part of the concluded licences.
#[test]
fn a_concluded_licence_that_cannot_be_read_gives_no_licence() {
    let with = |concluded: Value| {
        let document = graph(vec![
            package("urn:lib", Some("pkg:cargo/lib@1.0.0")),
            expression("urn:mit", "MIT"),
            expression("urn:apache", "Apache-2.0"),
            json!({"type": "expandedlicensing_CustomLicense", "spdxId": "urn:custom",
                   "simplelicensing_licenseText": "All rights reserved"}),
            json!({"type": "expandedlicensing_DisjunctiveLicenseSet", "spdxId": "urn:set",
                   "expandedlicensing_member": ["urn:mit", "urn:apache"]}),
            relationship("hasConcludedLicense", json!("urn:lib"), concluded),
            relationship("hasDeclaredLicense", json!("urn:lib"), json!("urn:apache")),
        ]);
        parse(&document).components[0].license.clone()
    };
    assert_eq!(with(json!("urn:mit")).as_deref(), Some("MIT"));
    for unreadable in ["urn:custom", "urn:set", "urn:not-in-the-document"] {
        assert_eq!(with(json!(unreadable)), None, "{unreadable}");
        assert_eq!(with(json!(["urn:mit", unreadable])), None, "{unreadable}");
    }
    for absent in [
        "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement",
        "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoneLicense",
        "expandedlicensing_NoAssertionLicense",
    ] {
        assert_eq!(
            with(json!(absent)).as_deref(),
            Some("Apache-2.0"),
            "{absent}"
        );
    }
}

/// `NONE` as a leaf says that a package has no dependency: it is no path through the package.
#[test]
fn a_package_without_dependencies_does_not_make_the_graph_partial() {
    let document = graph(vec![
        // `urn:lib` has no package URL, so nanobom skips it.
        package("urn:lib", None),
        package("urn:dep", Some("pkg:cargo/dep@1.0.0")),
        relationship(
            "dependsOn",
            json!("urn:root"),
            json!(["urn:lib", "urn:dep"]),
        ),
        relationship(
            "dependsOn",
            json!("urn:lib"),
            json!(["https://spdx.org/rdf/3.0.1/terms/Core/NoneElement"]),
        ),
    ]);
    assert!(!parse(&document).dependencies_partial);
    // A skipped package that leads to a component loses a path.
    let lost = graph(vec![
        package("urn:lib", None),
        package("urn:dep", Some("pkg:cargo/dep@1.0.0")),
        relationship("dependsOn", json!("urn:root"), json!(["urn:lib"])),
        relationship("dependsOn", json!("urn:lib"), json!(["urn:dep"])),
    ]);
    assert!(parse(&lost).dependencies_partial);
}

#[test]
fn a_repeated_property_keeps_the_last_text_and_all_the_entries() {
    let document = format!(
        r#"{{"@context": "{CONTEXT}", "@graph": [
            {{"type": "software_Package", "spdxId": "urn:a", "name": "a",
              "software_packageUrl": "pkg:cargo/old@1.0.0",
              "software_packageUrl": "pkg:cargo/a@1.0.0"}},
            {{"type": "software_Package", "spdxId": "urn:b", "name": "b",
              "software_packageUrl": "pkg:cargo/b@1.0.0"}},
            {{"type": "Relationship", "relationshipType": "dependsOn", "from": "urn:a",
              "to": ["urn:b"], "to": []}}
        ]}}"#
    );
    let sbom = inventory::parse(document.as_bytes()).unwrap();
    assert_eq!(
        edges(&sbom),
        [(Some("pkg:cargo/a@1.0.0"), "pkg:cargo/b@1.0.0")]
    );
}
