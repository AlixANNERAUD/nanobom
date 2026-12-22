//! CSAF: the document model and the naming rules of documents.

use nanobom_domain::csaf;
use serde_json::{Value, json};

use crate::{csaf_mandatory, json_schema::Validator};

const SCHEMA: &str = include_str!("../fixtures/csaf/csaf_json_schema.json");

/// Fails with every schema error and every failed mandatory test of `document`.
fn assert_valid(document: &Value) {
    let mut errors = Validator::new(&[SCHEMA]).errors(document);
    errors.extend(csaf_mandatory::errors(document));
    assert!(errors.is_empty(), "{errors:#?}\n{document:#}");
}

/// A small VEX document built field by field: one version, one component that is not affected.
fn sample() -> csaf::Document {
    let note = |category: &str, text: &str| csaf::Note {
        category: category.to_owned(),
        text: text.to_owned(),
    };
    let product = |name: &str, id: &str, purl: Option<&str>| csaf::FullProductName {
        name: name.to_owned(),
        product_id: id.to_owned(),
        product_identification_helper: purl.map(|purl| csaf::ProductIdentificationHelper {
            purl: purl.to_owned(),
        }),
    };
    let component = "version:pkg:npm/lodash@4.17.20".to_owned();
    csaf::Document {
        document: csaf::DocumentMetadata {
            category: "csaf_vex".to_owned(),
            csaf_version: csaf::CSAF_VERSION.to_owned(),
            distribution: None,
            lang: "en".to_owned(),
            notes: vec![note("summary", "The status of lodash in Web shop 2.4.")],
            publisher: csaf::DocumentPublisher {
                category: "vendor".to_owned(),
                name: "Example Software".to_owned(),
                namespace: "https://example.com".to_owned(),
            },
            title: "Vulnerability status of Web shop 2.4".to_owned(),
            tracking: csaf::Tracking {
                current_release_date: "2026-02-03T15:30:00Z".to_owned(),
                generator: csaf::Generator {
                    engine: csaf::Engine {
                        name: "nanobom".to_owned(),
                        version: None,
                    },
                },
                id: csaf::tracking_id(1, 2),
                initial_release_date: "2026-01-10T08:00:00Z".to_owned(),
                revision_history: vec![csaf::Revision {
                    date: "2026-01-10T08:00:00Z".to_owned(),
                    number: "1".to_owned(),
                    summary: "Initial release.".to_owned(),
                }],
                status: "final".to_owned(),
                version: "1".to_owned(),
            },
        },
        product_tree: csaf::ProductTree {
            full_product_names: vec![
                product("Web shop 2.4", "version", None),
                product(
                    "lodash 4.17.20",
                    "pkg:npm/lodash@4.17.20",
                    Some("pkg:npm/lodash@4.17.20"),
                ),
            ],
            relationships: vec![csaf::Relationship {
                category: "default_component_of".to_owned(),
                full_product_name: product(
                    "lodash 4.17.20 as a component of Web shop 2.4",
                    &component,
                    None,
                ),
                product_reference: "pkg:npm/lodash@4.17.20".to_owned(),
                relates_to_product_reference: "version".to_owned(),
            }],
        },
        vulnerabilities: vec![csaf::Vulnerability {
            cve: Some("CVE-2021-23337".to_owned()),
            ids: vec![csaf::Identifier {
                system_name: "GHSA".to_owned(),
                text: "GHSA-35jh-r3h4-6jhm".to_owned(),
            }],
            notes: vec![note("summary", "Command Injection in lodash")],
            references: vec![csaf::Reference {
                category: "external".to_owned(),
                summary: "CVE-2021-23337 at NVD".to_owned(),
                url: "https://nvd.nist.gov/vuln/detail/CVE-2021-23337".to_owned(),
            }],
            release_date: Some("2021-02-15T00:00:00Z".to_owned()),
            product_status: csaf::ProductStatus {
                known_not_affected: vec![component.clone()],
                ..Default::default()
            },
            flags: vec![csaf::Flag {
                label: "vulnerable_code_not_in_execute_path".to_owned(),
                product_ids: vec![component.clone()],
            }],
            threats: vec![csaf::Threat {
                category: "impact".to_owned(),
                details: "The vulnerable code is not invoked at runtime.".to_owned(),
                product_ids: vec![component.clone()],
            }],
            scores: vec![csaf::Score {
                cvss_v2: None,
                cvss_v3: Some(csaf::CvssV3 {
                    version: "3.1".to_owned(),
                    vector_string: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H".to_owned(),
                    base_score: 7.2,
                    base_severity: "HIGH".to_owned(),
                }),
                products: vec![component],
            }],
        }],
    }
}

#[test]
fn the_model_writes_documents_of_the_schema() {
    let document = serde_json::to_value(sample()).unwrap();
    assert_valid(&document);
    // Empty optional fields are left out, CVSS fields use FIRST's names.
    assert!(document["document"].get("distribution").is_none());
    assert!(
        document["document"]["tracking"]["generator"]["engine"]
            .get("version")
            .is_none()
    );
    assert!(
        document["vulnerabilities"][0]["product_status"]
            .get("fixed")
            .is_none()
    );
    assert_eq!(
        document["vulnerabilities"][0]["scores"][0]["cvss_v3"]["vectorString"],
        "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
    );
    let round_trip: csaf::Document = serde_json::from_value(document).unwrap();
    assert_eq!(round_trip, sample());
}

#[test]
fn the_validator_reports_schema_errors() {
    let mut document = serde_json::to_value(sample()).unwrap();
    document["document"]["tracking"]
        .as_object_mut()
        .unwrap()
        .remove("id");
    document["document"]["tracking"]["version"] = json!("01");
    document["vulnerabilities"][0]["cve"] = json!("CVE-21-1");
    document["vulnerabilities"][0]["flags"][0]["label"] = json!("not_a_flag");
    let errors = Validator::new(&[SCHEMA]).errors(&document);
    for path in [
        "/document/tracking: lacks the required property id",
        "/document/tracking/version: \"01\" does not match",
        "/vulnerabilities/0/cve: \"CVE-21-1\" does not match",
        "/vulnerabilities/0/flags/0/label: \"not_a_flag\" is not one of",
    ] {
        assert!(
            errors.iter().any(|error| error.starts_with(path)),
            "{path} in {errors:#?}"
        );
    }
}

#[test]
fn the_mandatory_tests_report_errors() {
    let mut document = serde_json::to_value(sample()).unwrap();
    let vulnerability = &mut document["vulnerabilities"][0];
    vulnerability["product_status"]["fixed"] = json!(["version:pkg:npm/lodash@4.17.20", "missing"]);
    let score = vulnerability["scores"][0].clone();
    vulnerability["scores"].as_array_mut().unwrap().push(score);
    document["document"]["tracking"]["version"] = json!("2");
    let errors = csaf_mandatory::errors(&document);
    for error in [
        "6.1.6: 0: version:pkg:npm/lodash@4.17.20 is fixed and known_not_affected",
        "6.1.7: 0: version:pkg:npm/lodash@4.17.20 has two 3.1 scores",
        "6.1.1: missing is not defined",
        "6.1.16: the last revision is not the version of the document",
    ] {
        assert!(
            errors.iter().any(|found| found == error),
            "{error} in {errors:#?}"
        );
    }
}

#[test]
fn file_names_follow_the_specification() {
    assert_eq!(csaf::file_name("NANOBOM-1-2"), "nanobom-1-2.json");
    // The example of section 5.1.
    assert_eq!(csaf::file_name("2022_#01-A"), "2022_01-a.json");
}
