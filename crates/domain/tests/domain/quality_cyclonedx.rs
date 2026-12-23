//! The quality check ([`nanobom_domain::quality`]) on CycloneDX documents.

use nanobom_domain::{
    inventory,
    quality::{Assessment, Check, Profile},
};
use serde_json::{Value, json};

fn sbom_document(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/sboms/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {path}: {error}"))
}

fn assess(document: &Value) -> Assessment {
    inventory::parse(document.to_string().as_bytes())
        .unwrap()
        .quality
        .unwrap()
        .assess()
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

/// A CycloneDX 1.6 document that meets every check of both profiles.
fn complete_cyclonedx() -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-01T10:00:00Z",
            "lifecycles": [{"phase": "build"}],
            "tools": {"components": [{"type": "application", "name": "syft", "version": "1.57.0"}]},
            "manufacturer": {"name": "Acme", "url": ["https://acme.example"]},
            "component": {"type": "application", "name": "app", "version": "1.0.0", "bom-ref": "app"}
        },
        "components": [{
            "type": "library",
            "bom-ref": "lib",
            "name": "lib",
            "version": "2.0.0",
            "purl": "pkg:cargo/lib@2.0.0",
            "manufacturer": {"name": "Lib Authors", "contact": [{"email": "security@lib.example"}]},
            "hashes": [{"alg": "SHA-512", "content": "a".repeat(128)}],
            "licenses": [{"expression": "MIT OR Apache-2.0"}],
            "properties": [
                {"name": "bsi:component:filename", "value": "lib-2.0.0.crate"},
                {"name": "bsi:component:executable", "value": "non-executable"},
                {"name": "bsi:component:archive", "value": "archive"},
                {"name": "bsi:component:structured", "value": "structured"}
            ]
        }],
        "dependencies": [{"ref": "app", "dependsOn": ["lib"]}, {"ref": "lib", "dependsOn": []}],
        "compositions": [{"aggregate": "complete", "dependencies": ["app", "lib"]}]
    })
}

#[test]
fn a_complete_cyclonedx_document_meets_every_check_but_the_signature() {
    let assessment = assess(&complete_cyclonedx());
    for result in &assessment.checks {
        if result.check == Check::SbomSignature {
            assert_eq!(result.met, 0);
        } else {
            assert!(result.is_fully_met(), "{:?}", result.check);
        }
    }
    assert_eq!(assessment.components, 1);
    assert_eq!(assessment.score(Profile::MinimumElements), 100);
    assert_eq!(assessment.score(Profile::Tr03183), 100);
    assert_eq!(assessment.missing(Profile::Tr03183).count(), 0);
}

#[test]
fn a_bare_cyclonedx_document_lacks_nearly_everything() {
    let assessment = assess(&json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "components": [
            {"type": "library", "name": "a", "version": "1", "purl": "pkg:cargo/a@1"},
            {"type": "library", "name": "b", "purl": "pkg:cargo/b"},
            {"type": "file", "name": "ignored"}
        ]
    }));
    assert_eq!(assessment.components, 2);
    assert_eq!(coverage(&assessment, Check::ComponentVersion), (1, 2));
    assert_eq!(coverage(&assessment, Check::ComponentIdentifier), (2, 2));
    assert_eq!(coverage(&assessment, Check::ComponentHash), (0, 2));
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (0, 1));
    assert_eq!(coverage(&assessment, Check::SbomTimestamp), (0, 1));
    assert_eq!(coverage(&assessment, Check::SbomFormatVersion), (0, 1));
    // The version of the document, and the version and identifier of the components: three of
    // twelve checks, met for the document, half and all of the components.
    assert_eq!(coverage(&assessment, Check::SbomVersion), (1, 1));
    assert_eq!(assessment.score(Profile::MinimumElements), 20);
    assert!(
        assessment
            .missing(Profile::MinimumElements)
            .any(|result| result.check == Check::ComponentHash)
    );
}

#[test]
fn cyclonedx_fields_are_read_in_every_form() {
    let mut document = complete_cyclonedx();
    // 1.5 has no `manufacturer` for the BOM: tools are a list, the hash is on the component, and
    // a free-text licence name stands for an expression. `manufacture` is the manufacturer of the
    // described component, so it never names the creator of the SBOM.
    document["specVersion"] = json!("1.5");
    let manufacturer = document["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("manufacturer");
    document["metadata"]["manufacture"] = manufacturer.unwrap();
    document["metadata"]["tools"] = json!([{"vendor": "Anchore", "name": "syft"}]);
    document["metadata"]["authors"] = json!([{"name": "Jane", "email": "jane@acme.example"}]);
    document["components"][0]["licenses"] = json!([{"license": {"name": "Some licence"}}]);
    document["components"][0]["supplier"] = json!({"name": "Lib Authors"});
    document["components"][0]
        .as_object_mut()
        .unwrap()
        .remove("manufacturer");
    let without_authors = {
        let mut document = document.clone();
        document["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("authors");
        assess(&document)
    };
    assert_eq!(coverage(&without_authors, Check::SbomAuthor), (0, 1));
    assert_eq!(coverage(&without_authors, Check::SbomAuthorContact), (0, 1));
    let assessment = assess(&document);
    // Names a tool, but gives no version.
    assert_eq!(coverage(&assessment, Check::SbomToolName), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomToolVersion), (0, 1));
    // The author's email makes the creator reachable, and 1.5 is too old for TR-03183-2.
    assert_eq!(coverage(&assessment, Check::SbomAuthorContact), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomFormatVersion), (0, 1));
    // A name is a licence but not an SPDX expression.
    assert_eq!(coverage(&assessment, Check::ComponentLicense), (1, 1));
    assert_eq!(coverage(&assessment, Check::ComponentLicenseValid), (0, 1));
    // The supplier names the producer, and stands for the manufacturer's contact only when
    // the component has no manufacturer: it has no address here.
    assert_eq!(coverage(&assessment, Check::ComponentProducer), (1, 1));
    assert_eq!(
        coverage(&assessment, Check::ComponentCreatorContact),
        (0, 1)
    );
}

#[test]
fn an_empty_dependency_entry_is_an_entry_and_not_a_relation() {
    let mut document = complete_cyclonedx();
    document["dependencies"] = json!([{"ref": "lib", "dependsOn": []}]);
    let assessment = assess(&document);
    // The document links nothing, which the minimum elements define as a relationship between
    // two components, but the component has its own entry, as TR-03183-2 asks.
    assert_eq!(coverage(&assessment, Check::ComponentDependencies), (0, 1));
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencyEntry),
        (1, 1)
    );
    document["dependencies"] = json!([]);
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::ComponentDependencies), (0, 1));
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencyEntry),
        (0, 1)
    );
}

#[test]
fn a_component_that_another_names_has_no_entry_of_its_own() {
    // TR-03183-2 asks for the dependencies of each component, so a component that only appears
    // in the `dependsOn` of another meets the relation of the minimum elements, not this.
    let mut document = complete_cyclonedx();
    document["dependencies"] = json!([{"ref": "app", "dependsOn": ["lib"]}]);
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::ComponentDependencies), (1, 1));
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencyEntry),
        (0, 1)
    );
}

#[test]
fn nested_components_are_a_containment_relation() {
    let assessment = assess(&json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [{
            "type": "library", "name": "outer", "version": "1",
            "components": [
                {"type": "library", "name": "inner", "version": "1"},
                {"type": "file", "name": "ignored"}
            ]
        }]
    }));
    // The file is not counted; the library holds a component and the inner one is held.
    assert_eq!(assessment.components, 2);
    assert_eq!(coverage(&assessment, Check::ComponentDependencies), (2, 2));
    // Only the holder has an entry, as the specification maps "contains" to the nesting.
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencyEntry),
        (1, 2)
    );
}

#[test]
fn no_assertion_is_no_licence_and_deprecated_identifiers_are_valid() {
    let mut document = complete_cyclonedx();
    document["components"][0]["licenses"] = json!([{"expression": "NOASSERTION"}]);
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::ComponentLicense), (0, 1));
    assert_eq!(coverage(&assessment, Check::ComponentLicenseValid), (0, 1));
    for identifier in ["GPL-2.0", "GPL-2.0+", "LGPL-2.1+"] {
        document["components"][0]["licenses"] = json!([{"license": {"id": identifier}}]);
        let assessment = assess(&document);
        assert_eq!(
            coverage(&assessment, Check::ComponentLicenseValid),
            (1, 1),
            "{identifier}"
        );
    }
    // Two entries that say nothing are no licence either, however they are joined.
    document["components"][0]["licenses"] =
        json!([{"expression": "NOASSERTION"}, {"expression": "NONE"}]);
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::ComponentLicense), (0, 1));
}

#[test]
fn an_empty_timestamp_or_cpe_is_not_given() {
    let mut document = complete_cyclonedx();
    document["metadata"]["timestamp"] = json!("");
    document["components"][0]["purl"] = json!("");
    document["components"][0]["cpe"] = json!(" ");
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::SbomTimestamp), (0, 1));
    assert_eq!(coverage(&assessment, Check::ComponentIdentifier), (0, 1));
}

#[test]
fn identifiers_contacts_and_tools_are_read_in_their_other_forms() {
    let mut document = complete_cyclonedx();
    document["specVersion"] = json!("1.7");
    // A tool given as a service.
    document["metadata"]["tools"] = json!({"services": [{"name": "scanner", "version": "2.0"}]});
    // A Software Heritage identifier alone identifies a component.
    let component = &mut document["components"][0];
    component["purl"] = json!("");
    component["swhid"] = json!(["swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2"]);
    // The email of a component author is the contact, as the email of a BOM author is.
    component["manufacturer"] = json!({"name": "Lib Authors"});
    component["authors"] = json!([{"name": "Jane", "email": "jane@lib.example"}]);
    // A file inside a library is not counted.
    component["components"] = json!([{"type": "file", "name": "lib.c"}]);
    let assessment = assess(&document);
    assert_eq!(assessment.components, 1);
    assert_eq!(coverage(&assessment, Check::ComponentIdentifier), (1, 1));
    assert_eq!(
        coverage(&assessment, Check::ComponentCreatorContact),
        (1, 1)
    );
    assert_eq!(coverage(&assessment, Check::SbomToolName), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomToolVersion), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomFormatVersion), (1, 1));
    document["components"][0]["swhid"] = json!([]);
    assert_eq!(
        coverage(&assess(&document), Check::ComponentIdentifier),
        (0, 1)
    );
}

#[test]
fn hashes_of_the_distribution_reference_count() {
    let mut document = complete_cyclonedx();
    let component = &mut document["components"][0];
    component["hashes"] = json!([{"alg": "SHA-256", "content": "b".repeat(64)}]);
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::ComponentHash), (1, 1));
    assert_eq!(coverage(&assessment, Check::ComponentHashSha512), (0, 1));

    document["components"][0]["externalReferences"] = json!([{
        "type": "distribution",
        "url": "https://crates.example/lib-2.0.0.crate",
        "hashes": [{"alg": "SHA-512", "content": "c".repeat(128)}]
    }]);
    assert_eq!(
        coverage(&assess(&document), Check::ComponentHashSha512),
        (1, 1)
    );
}

#[test]
fn an_embedded_signature_is_reported() {
    let mut document = complete_cyclonedx();
    document["signature"] = json!({"algorithm": "ES256", "value": "abcdef"});
    assert_eq!(coverage(&assess(&document), Check::SbomSignature), (1, 1));
}

#[test]
fn syft_cyclonedx_output_is_measured() {
    let sbom = inventory::parse(&sbom_document("syft.json")).unwrap();
    let assessment = sbom.quality.unwrap().assess();
    assert_eq!(assessment.components, 15);
    assert_eq!(coverage(&assessment, Check::SbomToolName), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomToolVersion), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomTimestamp), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomVersion), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomFormatVersion), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (0, 1));
    assert_eq!(coverage(&assessment, Check::ComponentHash), (0, 15));
    assert_eq!(coverage(&assessment, Check::ComponentProducer), (15, 15));
    assert_eq!(coverage(&assessment, Check::ComponentLicense), (15, 15));
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencies),
        (14, 15)
    );
    // `musl`, `ca-certificates-bundle`, `alpine-baselayout-data` and `alpine-keys` have no entry
    // of their own.
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencyEntry),
        (11, 15)
    );
}
