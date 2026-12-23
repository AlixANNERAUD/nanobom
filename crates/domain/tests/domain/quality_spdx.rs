//! The quality check ([`nanobom_domain::quality`]) on SPDX 2 documents.

use nanobom_domain::{
    inventory,
    quality::{Assessment, Check},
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

/// An SPDX 2.3 document that gives everything SPDX 2 can express.
fn complete_spdx() -> Value {
    json!({
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "app",
        "documentNamespace": "https://acme.example/spdx/app-1.0.0",
        "creationInfo": {
            "created": "2026-12-01T10:00:00Z",
            "creators": ["Organization: Acme (security@acme.example)", "Tool: syft-1.57.0"]
        },
        "packages": [
            {"SPDXID": "SPDXRef-app", "name": "app"},
            {
                "SPDXID": "SPDXRef-lib",
                "name": "lib",
                "versionInfo": "2.0.0",
                "supplier": "Organization: Lib Authors (security@lib.example)",
                "packageFileName": "lib-2.0.0.crate",
                "checksums": [{"algorithm": "SHA512", "checksumValue": "a".repeat(128)}],
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "MIT",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:cargo/lib@2.0.0"
                }]
            }
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-app"},
            {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-lib"},
            {"spdxElementId": "SPDXRef-lib", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "NONE"}
        ]
    })
}

#[test]
fn spdx_2_fields_are_read() {
    let assessment = assess(&complete_spdx());
    assert_eq!(assessment.components, 1);
    for check in [
        Check::SbomAuthor,
        Check::SbomAuthorContact,
        Check::SbomTimestamp,
        Check::SbomToolName,
        Check::SbomToolVersion,
        Check::SbomVersion,
        Check::ComponentVersion,
        Check::ComponentProducer,
        Check::ComponentCreatorContact,
        Check::ComponentIdentifier,
        Check::ComponentHash,
        Check::ComponentHashSha512,
        Check::ComponentLicense,
        Check::ComponentLicenseValid,
        Check::ComponentDependencies,
        Check::ComponentDependencyEntry,
        Check::ComponentFilename,
    ] {
        assert_eq!(coverage(&assessment, check), (1, 1), "{check:?}");
    }
    // What SPDX 2 cannot say, and its version.
    for check in [
        Check::SbomGenerationContext,
        Check::SbomDependencyCompleteness,
        Check::SbomSignature,
        Check::SbomFormatVersion,
        Check::ComponentBsiProperties,
    ] {
        assert_eq!(coverage(&assessment, check), (0, 1), "{check:?}");
    }
}

#[test]
fn spdx_without_creator_details_lacks_them() {
    let mut document = complete_spdx();
    document["creationInfo"]["creators"] = json!(["Tool: scanner", "Person: NOASSERTION"]);
    document["packages"][1]["supplier"] = json!("NOASSERTION");
    document["packages"][1]["licenseDeclared"] = json!("Some Licence");
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (0, 1));
    assert_eq!(coverage(&assessment, Check::SbomToolName), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomToolVersion), (0, 1));
    assert_eq!(coverage(&assessment, Check::ComponentProducer), (0, 1));
    assert_eq!(coverage(&assessment, Check::ComponentLicenseValid), (0, 1));
}

#[test]
fn syft_spdx_output_is_measured() {
    let sbom = inventory::parse(&sbom_document("syft-spdx.json")).unwrap();
    let assessment = sbom.quality.unwrap().assess();
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomToolVersion), (1, 1));
    assert_eq!(
        coverage(&assessment, Check::ComponentLicense),
        (assessment.components, assessment.components)
    );
}

/// This SPDX 2.2 document gives its root as the target of a `DESCRIBES` relationship.
/// The fixture lists six components and the described directory, which nanobom does not count.
#[test]
fn syft_spdx_2_2_output_is_measured() {
    let sbom = inventory::parse(&sbom_document("syft-cargo-spdx-2.2.json")).unwrap();
    let assessment = sbom.quality.unwrap().assess();
    assert_eq!(assessment.components, 6);
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomToolVersion), (1, 1));
    assert_eq!(coverage(&assessment, Check::ComponentVersion), (6, 6));
    assert_eq!(coverage(&assessment, Check::ComponentIdentifier), (6, 6));
    // Syft writes `NOASSERTION` for the licence and the supplier, and gives no checksum.
    assert_eq!(coverage(&assessment, Check::ComponentLicense), (0, 6));
    assert_eq!(coverage(&assessment, Check::ComponentProducer), (0, 6));
    assert_eq!(coverage(&assessment, Check::ComponentHash), (0, 6));
    // Every package is the dependency of another one, or is contained in the directory. Three
    // packages are the dependent one of a `DEPENDENCY_OF` relationship.
    assert_eq!(coverage(&assessment, Check::ComponentDependencies), (6, 6));
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencyEntry),
        (3, 6)
    );
}

/// A tool name gives a version after a hyphen, with an optional `v`.
#[test]
fn tool_versions_are_read_from_the_name() {
    for (creator, expected) in [
        ("Tool: scanner-v1.2.0", 1),
        ("Tool: scanner-1.2.0-rc1", 1),
        ("Tool: LicenseFind-1.0", 1),
        ("Tool: spdx-sbom-generator", 0),
        ("Tool: scanner", 0),
    ] {
        let mut document = complete_spdx();
        document["creationInfo"]["creators"] = json!([creator]);
        assert_eq!(
            coverage(&assess(&document), Check::SbomToolVersion),
            (expected, 1),
            "{creator}"
        );
    }
}

/// A relationship to `NOASSERTION` says nothing. A relationship to `NONE` gives the package an
/// entry in the graph but links it to nothing.
#[test]
fn unknown_and_absent_dependencies_are_told_apart() {
    let mut document = complete_spdx();
    document["relationships"] = json!([
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-app"},
        {"spdxElementId": "SPDXRef-lib", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "NOASSERTION"}
    ]);
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::ComponentDependencies), (0, 1));
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencyEntry),
        (0, 1)
    );

    document["relationships"] = json!([
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-app"},
        {"spdxElementId": "SPDXRef-lib", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "NONE"}
    ]);
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::ComponentDependencies), (0, 1));
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencyEntry),
        (1, 1)
    );
}

/// A package that only the others depend on has no entry of its own, and a version of
/// `NOASSERTION` is not a version.
#[test]
fn leaf_packages_and_unknown_versions() {
    let mut document = complete_spdx();
    document["packages"][1]["versionInfo"] = json!("NOASSERTION");
    document["relationships"].as_array_mut().unwrap().pop();
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::ComponentDependencies), (1, 1));
    assert_eq!(
        coverage(&assessment, Check::ComponentDependencyEntry),
        (0, 1)
    );
    assert_eq!(coverage(&assessment, Check::ComponentVersion), (0, 1));
}

/// A checksum needs an algorithm, and `swh` and `gitoid` references are identifiers.
#[test]
fn checksums_and_identifier_types() {
    let mut document = complete_spdx();
    document["packages"][1]["checksums"] = json!([{"checksumValue": "a".repeat(128)}]);
    document["packages"][1]["externalRefs"] = json!([{
        "referenceCategory": "PERSISTENT-ID",
        "referenceType": "swh",
        "referenceLocator": "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2"
    }]);
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::ComponentHash), (0, 1));
    assert_eq!(coverage(&assessment, Check::ComponentIdentifier), (1, 1));
}

/// A field of the wrong type is absent, as before the quality check. The document is accepted.
#[test]
fn fields_of_the_wrong_type_are_ignored() {
    let mut document = complete_spdx();
    document["creationInfo"]["creators"] = json!("Tool: x");
    let assessment = assess(&document);
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (0, 1));

    document["creationInfo"]["creators"] = json!([null, "Tool: x-1"]);
    assert_eq!(coverage(&assess(&document), Check::SbomToolVersion), (1, 1));

    document["creationInfo"] = json!("2026-12-01");
    assert_eq!(coverage(&assess(&document), Check::SbomTimestamp), (0, 1));

    let mut document = complete_spdx();
    document["packages"][1]["checksums"] = json!({"algorithm": "SHA1"});
    assert_eq!(coverage(&assess(&document), Check::ComponentHash), (0, 1));
}

/// A document that was accepted before the quality check stays accepted, whatever its quality
/// fields hold: a field that cannot be decoded counts as absent.
#[test]
fn fields_that_cannot_be_decoded_never_refuse_a_document() {
    let mut document = complete_spdx();
    document["packages"][0]["supplier"] = json!("Organization: MARKER");
    document["packages"][1]["supplier"] = json!("Organization: Lib Authors (security@lib.example)");
    let text = document.to_string();

    // A lone surrogate, as a generator writes it when it cuts a name inside an emoji. Only the
    // fields of that package are lost.
    let broken = text.replace("MARKER", "Caf\\ud83d");
    assert_ne!(broken, text);
    let sbom = inventory::parse(broken.as_bytes()).expect("the document is accepted");
    let assessment = sbom.quality.unwrap().assess();
    assert_eq!(assessment.components, 1);
    assert_eq!(coverage(&assessment, Check::ComponentProducer), (1, 1));
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (1, 1));

    // The supplier of the counted package is the one that breaks.
    let broken = text.replace("Lib Authors (security@lib.example)", "Caf\\ud83d");
    let sbom = inventory::parse(broken.as_bytes()).expect("the document is accepted");
    let assessment = sbom.quality.unwrap().assess();
    assert_eq!(coverage(&assessment, Check::ComponentProducer), (0, 1));
    assert_eq!(coverage(&assessment, Check::ComponentVersion), (1, 1));

    // A field written twice.
    let twice = text.replace(
        r#""supplier":"Organization: Lib Authors (security@lib.example)""#,
        r#""supplier":"Organization: A","supplier":"Organization: B""#,
    );
    assert_ne!(twice, text);
    let sbom = inventory::parse(twice.as_bytes()).expect("the document is accepted");
    assert_eq!(sbom.components.len(), 1);
    assert_eq!(
        coverage(&sbom.quality.unwrap().assess(), Check::ComponentProducer),
        (0, 1)
    );

    // A byte that is not UTF-8, in a field that nanobom does not read, costs no other field.
    let mut document = complete_spdx();
    document["packages"][1]["description"] = json!("Caf#");
    let mut latin = document.to_string().into_bytes();
    let position = latin.windows(4).position(|bytes| bytes == b"Caf#").unwrap();
    latin[position + 3] = 0xE9;
    let sbom = inventory::parse(&latin).expect("the document is accepted");
    assert_eq!(sbom.quality.unwrap().assess(), assess(&complete_spdx()));

    // The creation information twice: the last one is read.
    let twice = text.replacen(
        r#""creationInfo":"#,
        r#""creationInfo":{},"creationInfo":"#,
        1,
    );
    assert_ne!(twice, text);
    let sbom = inventory::parse(twice.as_bytes()).expect("the document is accepted");
    let assessment = sbom.quality.unwrap().assess();
    assert_eq!(coverage(&assessment, Check::SbomAuthor), (1, 1));
    assert_eq!(coverage(&assessment, Check::ComponentProducer), (1, 1));
}

/// With several described packages, none is the project alone: all of them are counted.
#[test]
fn several_described_packages_are_counted() {
    let mut document = complete_spdx();
    let relationships = document["relationships"].as_array_mut().unwrap();
    relationships.push(json!({"spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-lib"}));
    assert_eq!(assess(&document).components, 2);
}
