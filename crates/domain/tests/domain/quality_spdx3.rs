//! The quality check ([`nanobom_domain::quality`]) on SPDX 3.0 documents.

use nanobom_domain::{
    inventory::{self, ParsedSbom},
    quality::{Assessment, Check},
};
use serde_json::{Value, json};

use crate::spdx3::parse_in_time;

fn sbom_document(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/sboms/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {path}: {error}"))
}

fn parse(document: &Value) -> ParsedSbom {
    inventory::parse(document.to_string().as_bytes()).unwrap()
}

fn assess(document: &Value) -> Assessment {
    parse(document).quality.unwrap().assess()
}

/// The coverage of a check as `(met, total)`.
fn coverage(assessment: &Assessment, check: Check) -> (u64, u64) {
    let result = assessment
        .checks
        .iter()
        .find(|result| result.check == check)
        .unwrap();
    (result.met, result.total)
}

fn fixture() -> Value {
    serde_json::from_slice(&sbom_document("spdx3-npm.json")).unwrap()
}

#[test]
fn the_fixture_meets_what_it_gives() {
    let assessment = assess(&fixture());
    assert_eq!(assessment.components, 4);
    let expected = [
        (Check::SbomAuthor, (1, 1)),
        (Check::SbomAuthorContact, (1, 1)),
        (Check::SbomTimestamp, (1, 1)),
        (Check::SbomToolName, (1, 1)),
        (Check::SbomToolVersion, (1, 1)),
        (Check::SbomGenerationContext, (1, 1)),
        (Check::SbomVersion, (1, 1)),
        (Check::SbomFormatVersion, (1, 1)),
        (Check::SbomDependencyCompleteness, (1, 1)),
        (Check::SbomSignature, (0, 1)),
        (Check::ComponentVersion, (4, 4)),
        // express, lodash and debug have a supplier; left-pad has none.
        (Check::ComponentProducer, (3, 4)),
        (Check::ComponentCreatorContact, (3, 4)),
        (Check::ComponentIdentifier, (3, 4)),
        // Only lodash, with a hash of its own and one of its distribution file.
        (Check::ComponentHash, (1, 4)),
        (Check::ComponentHashSha512, (1, 4)),
        (Check::ComponentLicense, (3, 4)),
        (Check::ComponentLicenseValid, (3, 4)),
        (Check::ComponentDependencies, (4, 4)),
        // Only express, which depends on others, has an entry of its own.
        (Check::ComponentDependencyEntry, (1, 4)),
        (Check::ComponentFilename, (1, 4)),
        (Check::ComponentBsiProperties, (1, 4)),
    ];
    for (check, counts) in expected {
        assert_eq!(coverage(&assessment, check), counts, "{check:?}");
    }
}

#[test]
fn a_version_before_3_0_1_does_not_meet_the_format_check() {
    let mut document = fixture();
    document["@context"] = json!("https://spdx.org/rdf/3.0.0/spdx-context.jsonld");
    assert_eq!(
        coverage(&assess(&document), Check::SbomFormatVersion),
        (0, 1)
    );
}

#[test]
fn a_document_with_an_empty_graph_has_no_component_and_fails_every_document_check() {
    let sbom = parse(&json!({
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": []
    }));
    assert!(sbom.components.is_empty());
    let assessment = sbom.quality.unwrap().assess();
    assert_eq!(assessment.components, 0);
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (0, 1));
    assert_eq!(coverage(&assessment, Check::SbomFormatVersion), (1, 1));
}

/// The project is not a component, but several root packages are packages of the SBOM.
#[test]
fn several_root_packages_are_counted() {
    let mut document = fixture();
    find(&mut document, "document")["rootElement"] =
        json!([format!("{BASE}/web"), format!("{BASE}/left-pad")]);
    let sbom = parse(&document);
    assert_eq!((sbom.components.len(), sbom.skipped_count), (3, 2));
    assert_eq!(sbom.quality.unwrap().assess().components, 5);
}

/// A complete relationship without target, or to the special `NoneElement`, gives its element an
/// entry in the graph. A relationship to `NoAssertionElement` says nothing.
#[test]
fn a_leaf_with_a_complete_empty_relationship_has_an_entry() {
    let mut document = fixture();
    let graph = document["@graph"].as_array_mut().unwrap();
    graph.push(json!({
        "type": "Relationship",
        "spdxId": "https://example.org/spdx/web-1.0/leaf-none",
        "relationshipType": "dependsOn",
        "from": "https://example.org/spdx/web-1.0/lodash",
        "to": [],
        "completeness": "complete"
    }));
    graph.push(json!({
        "type": "Relationship",
        "spdxId": "https://example.org/spdx/web-1.0/leaf-none-element",
        "relationshipType": "dependsOn",
        "from": "https://example.org/spdx/web-1.0/debug",
        "to": ["https://spdx.org/rdf/3.0.1/terms/Core/NoneElement"]
    }));
    graph.push(json!({
        "type": "Relationship",
        "spdxId": "https://example.org/spdx/web-1.0/leaf-unknown",
        "relationshipType": "dependsOn",
        "from": "https://example.org/spdx/web-1.0/left-pad",
        "to": ["https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement"]
    }));
    let assessment = assess(&document);
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencyEntry),
        (3, 4)
    );
    assert_eq!(coverage(&assessment, Check::ComponentDependencies), (4, 4));
}

/// A hash without an algorithm is not a hash.
#[test]
fn a_hash_needs_an_algorithm() {
    let mut document = fixture();
    for element in document["@graph"].as_array_mut().unwrap() {
        if let Some(hashes) = element
            .get_mut("verifiedUsing")
            .and_then(Value::as_array_mut)
        {
            for hash in hashes {
                hash.as_object_mut().unwrap().remove("algorithm");
            }
        }
    }
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::ComponentHash), (0, 4));
}

const BASE: &str = "https://example.org/spdx/web-1.0";

fn push(document: &mut Value, element: Value) {
    document["@graph"].as_array_mut().unwrap().push(element);
}

fn find<'a>(document: &'a mut Value, name: &str) -> &'a mut Value {
    let id = format!("{BASE}/{name}");
    document["@graph"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|element| element["spdxId"] == id)
        .unwrap()
}

/// A `LifecycleScopedRelationship` is a relationship: its completeness counts.
#[test]
fn a_lifecycle_scoped_relationship_can_say_that_the_dependencies_are_complete() {
    let mut document = fixture();
    let graph = document["@graph"].as_array_mut().unwrap();
    for element in graph.iter_mut() {
        if element.get("completeness").is_some() {
            element.as_object_mut().unwrap().remove("completeness");
        }
    }
    assert_eq!(
        coverage(&assess(&document), Check::SbomDependencyCompleteness),
        (0, 1)
    );
    push(
        &mut document,
        json!({
            "type": "LifecycleScopedRelationship", "spdxId": format!("{BASE}/scoped"),
            "relationshipType": "dependsOn", "scope": "build",
            "from": format!("{BASE}/express"), "to": [format!("{BASE}/lodash")],
            "completeness": "complete"
        }),
    );
    assert_eq!(
        coverage(&assess(&document), Check::SbomDependencyCompleteness),
        (1, 1)
    );
}

/// `noAssertion` says that nothing is known about the completeness: it is no statement.
#[test]
fn an_unknown_completeness_does_not_meet_the_check() {
    let mut document = fixture();
    for element in document["@graph"].as_array_mut().unwrap() {
        if element.get("completeness").is_some() {
            element["completeness"] = json!("noAssertion");
        }
    }
    assert_eq!(
        coverage(&assess(&document), Check::SbomDependencyCompleteness),
        (0, 1)
    );
}

/// TR-03183-2 gives a web address as an external identifier of the type `other` that starts
/// with `https://`.
#[test]
fn a_web_address_of_the_type_other_is_a_contact() {
    let mut document = fixture();
    find(&mut document, "agent-npm")["externalIdentifier"] = json!([
        {"type": "ExternalIdentifier", "externalIdentifierType": "other", "identifier": "npm"}
    ]);
    assert_eq!(
        coverage(&assess(&document), Check::ComponentCreatorContact),
        (0, 4)
    );
    find(&mut document, "agent-npm")["externalIdentifier"] = json!([
        {"type": "ExternalIdentifier", "externalIdentifierType": "other",
         "identifier": "https://www.npmjs.com"}
    ]);
    assert_eq!(
        coverage(&assess(&document), Check::ComponentCreatorContact),
        (3, 4)
    );
}

#[test]
fn an_empty_identifier_is_not_an_identifier() {
    let mut document = fixture();
    find(&mut document, "lodash")["software_packageUrl"] = json!("");
    find(&mut document, "express")["externalIdentifier"] = json!([
        {"type": "ExternalIdentifier", "externalIdentifierType": "cpe23"}
    ]);
    find(&mut document, "express")["software_packageUrl"] = json!("  ");
    let assessment = assess(&document);
    // Only `debug` is left, with its package URL as an external identifier.
    assert_eq!(coverage(&assessment, Check::ComponentIdentifier), (1, 4));
    // A content identifier is an identifier too.
    find(&mut document, "lodash")["software_contentIdentifier"] = json!([{
        "type": "software_ContentIdentifier",
        "software_contentIdentifierType": "gitoid",
        "software_contentIdentifierValue": "gitoid:blob:sha1:0000"
    }]);
    assert_eq!(
        coverage(&assess(&document), Check::ComponentIdentifier),
        (2, 4)
    );
}

/// The creation information that the document writes out is read, and a `CreationInfo` of the
/// graph that belongs to another element is not taken instead.
#[test]
fn embedded_creation_information_is_read() {
    let mut document = fixture();
    let info = json!({
        "type": "CreationInfo", "created": "2026-12-02T10:00:00Z",
        "createdBy": [format!("{BASE}/agent-acme")]
    });
    let element = find(&mut document, "document");
    element["creationInfo"] = info;
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomTimestamp), (1, 1));
    // The embedded information has no tool, and the one of the graph is not used.
    assert_eq!(coverage(&assessment, Check::SbomToolName), (0, 1));
}

/// Only the first level of the information written out is read, so its depth is no limit and
/// what it holds is not kept.
#[test]
fn creation_information_nested_in_creation_information_is_skipped() {
    let mut nested = json!({"x": vec![0; 10_000]});
    for _ in 0..150 {
        nested = json!({"creationInfo": nested});
    }
    let mut document = fixture();
    find(&mut document, "document")["creationInfo"] = json!([
        {"created": "2026-12-02T10:00:00Z", "creationInfo": nested, "createdBy": []},
        {"createdBy": [format!("{BASE}/agent-acme")]}
    ]);
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::SbomTimestamp), (1, 1));
    // The reader uses the first object only.
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (0, 1));
}

/// A tool that many mentions name is read once.
#[test]
fn a_long_tool_name_is_not_read_again_for_each_mention() {
    let mut document = fixture();
    for element in document["@graph"].as_array_mut().unwrap() {
        if element["type"] == "CreationInfo" {
            element["createdUsing"] = json!(vec!["t"; 400_000]);
        }
    }
    let name = format!("{}1", "-".repeat(1024 * 1024));
    push(
        &mut document,
        json!({"type": "Tool", "spdxId": "t", "name": name}),
    );
    let assessment = parse_in_time(&document).quality.unwrap().assess();
    assert_eq!(coverage(&assessment, Check::SbomToolVersion), (1, 1));
}

/// The agents, the files and the packages that share an identifier are read once.
#[test]
fn repeated_mentions_do_not_multiply_the_work() {
    let mut document = fixture();
    let agent = "urn:crowd";
    push(
        &mut document,
        json!({
            "type": "Organization", "spdxId": agent, "name": "Crowd",
            "externalIdentifier": (0..20_000)
                .map(|index| json!({
                    "type": "ExternalIdentifier", "externalIdentifierType": "other",
                    "identifier": format!("note-{index}")
                }))
                .collect::<Vec<_>>()
        }),
    );
    // Many packages name the agent many times.
    let mentions = vec![agent; 2_000];
    for index in 0..200 {
        push(
            &mut document,
            json!({
                "type": "software_Package", "spdxId": format!("{BASE}/crowded-{index}"),
                "name": "crowded", "software_packageUrl": format!("pkg:npm/crowded-{index}@1.0.0"),
                "originatedBy": mentions
            }),
        );
    }
    // Many packages share an identifier that leads many times to a file that does not exist.
    push(
        &mut document,
        json!({
            "type": "Relationship", "spdxId": format!("{BASE}/distributions"),
            "relationshipType": "hasDistributionArtifact",
            "from": "urn:twin", "to": vec!["f"; 400_000]
        }),
    );
    for _ in 0..10_000 {
        push(
            &mut document,
            json!({
                "type": "software_Package", "spdxId": "urn:twin", "name": "twin",
                "software_packageUrl": "pkg:npm/twin@1.0.0"
            }),
        );
    }
    let assessment = parse_in_time(&document).quality.unwrap().assess();
    // 4 of the fixture, 200 crowded packages, and 10000 packages with one package URL that the
    // inventory merges but the quality check counts once for each entry.
    assert_eq!(assessment.components, 4 + 200 + 10_000);
    assert_eq!(
        coverage(&assessment, Check::ComponentProducer),
        (3 + 200, 4 + 200 + 10_000)
    );
    assert_eq!(
        coverage(&assessment, Check::ComponentCreatorContact),
        (3, 4 + 200 + 10_000)
    );
}
