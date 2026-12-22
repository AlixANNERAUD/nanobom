//! The mandatory tests of section 6.1 of CSAF 2.0 that the JSON schema cannot express, for the
//! fields that nanobom writes:
//!
//! - 6.1.1 and 6.1.2: every referenced product identifier is defined, and only once;
//! - 6.1.6: the product statuses of one vulnerability are disjoint;
//! - 6.1.7: one score per product and CVSS version in one vulnerability;
//! - 6.1.14, 6.1.16, 6.1.21 and 6.1.22: the revisions are numbered 1, 2, 3 and so on in
//!   ascending order of date, and the last number is `/document/tracking/version`;
//! - for the VEX profile, 6.1.27.4, 6.1.27.5, 6.1.27.7, 6.1.27.8, 6.1.27.9 and 6.1.27.11.
//!
//! Branches, groups, remediations and the affected statuses are not checked: nanobom does not
//! write them.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// The strings of an array, or nothing.
fn strings(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

/// The failed mandatory tests of `document`, each with the number of its section.
pub fn errors(document: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let tree = &document["product_tree"];

    // 6.1.1 and 6.1.2.
    let mut defined = BTreeSet::new();
    let definitions = items(&tree["full_product_names"]).chain(
        items(&tree["relationships"]).map(|relationship| &relationship["full_product_name"]),
    );
    for product in definitions {
        let id = product["product_id"].as_str().unwrap_or_default();
        if !defined.insert(id) {
            errors.push(format!("6.1.2: {id} is defined twice"));
        }
    }
    let mut referenced: Vec<&str> = items(&tree["relationships"])
        .flat_map(|relationship| {
            [
                &relationship["product_reference"],
                &relationship["relates_to_product_reference"],
            ]
        })
        .filter_map(Value::as_str)
        .collect();

    let vulnerabilities = &document["vulnerabilities"];
    if document["document"]["category"] == "csaf_vex" {
        if tree.is_null() {
            errors.push("6.1.27.4: no product tree".to_owned());
        }
        if items(vulnerabilities).next().is_none() {
            errors.push("6.1.27.11: no vulnerability".to_owned());
        }
    }
    for (index, vulnerability) in items(vulnerabilities).enumerate() {
        let status = &vulnerability["product_status"];
        let mut statuses: BTreeMap<&str, &str> = BTreeMap::new();
        for list in ["fixed", "known_not_affected", "under_investigation"] {
            for product in strings(&status[list]) {
                referenced.push(product);
                if let Some(other) = statuses.insert(product, list) {
                    errors.push(format!("6.1.6: {index}: {product} is {other} and {list}"));
                }
            }
        }
        let mut versions = BTreeSet::new();
        for score in items(&vulnerability["scores"]) {
            for product in strings(&score["products"]) {
                referenced.push(product);
                for kind in ["cvss_v2", "cvss_v3"] {
                    if let Some(version) = score[kind]["version"].as_str()
                        && !versions.insert((product, version))
                    {
                        errors.push(format!(
                            "6.1.7: {index}: {product} has two {version} scores"
                        ));
                    }
                }
            }
        }
        let flagged: BTreeSet<&str> = items(&vulnerability["flags"])
            .flat_map(|flag| strings(&flag["product_ids"]))
            .collect();
        let impacts: BTreeSet<&str> = items(&vulnerability["threats"])
            .filter(|threat| threat["category"] == "impact")
            .flat_map(|threat| strings(&threat["product_ids"]))
            .collect();
        referenced.extend(flagged.iter().chain(&impacts));

        if document["document"]["category"] == "csaf_vex" {
            if vulnerability["cve"].is_null() && items(&vulnerability["ids"]).next().is_none() {
                errors.push(format!("6.1.27.8: {index}: neither cve nor ids"));
            }
            if items(&vulnerability["notes"]).next().is_none() {
                errors.push(format!("6.1.27.5: {index}: no notes"));
            }
            if statuses.is_empty() {
                errors.push(format!("6.1.27.7: {index}: no product status"));
            }
            for product in strings(&status["known_not_affected"]) {
                if !flagged.contains(product) && !impacts.contains(product) {
                    errors.push(format!(
                        "6.1.27.9: {index}: {product} has no impact statement"
                    ));
                }
            }
        }
    }
    for product in referenced {
        if !defined.contains(product) {
            errors.push(format!("6.1.1: {product} is not defined"));
        }
    }

    // 6.1.14, 6.1.16, 6.1.21 and 6.1.22.
    let tracking = &document["document"]["tracking"];
    let revisions: Vec<&Value> = items(&tracking["revision_history"]).collect();
    for (index, revision) in revisions.iter().enumerate() {
        let expected = (index + 1).to_string();
        if revision["number"].as_str() != Some(expected.as_str()) {
            errors.push(format!("6.1.21: revision {index} is not number {expected}"));
        }
        // The dates are UTC in one format, so they compare as text.
        if index > 0 && revision["date"].as_str() < revisions[index - 1]["date"].as_str() {
            errors.push(format!(
                "6.1.14: revision {expected} is older than the one before"
            ));
        }
    }
    if revisions.last().map(|revision| &revision["number"]) != Some(&tracking["version"]) {
        errors.push("6.1.16: the last revision is not the version of the document".to_owned());
    }
    errors
}
