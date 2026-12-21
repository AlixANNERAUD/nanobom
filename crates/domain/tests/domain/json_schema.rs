//! A JSON Schema (draft 2020-12) validator for the keywords of the vendored CSAF 2.0 schemas
//! in `tests/fixtures/csaf`, since no validator crate is a
//! dependency.
//!
//! It knows `type`, `required`, `properties`, `items`, `enum`, `pattern`, `format`
//! (`date-time`, `uri`), `minLength`, `minItems`, `uniqueItems`, `minProperties`,
//! `maxProperties`, `oneOf` and `$ref` to the schemas it holds. A `$ref` to another schema
//! (the FIRST CVSS schemas) is not followed: the tests check those objects themselves. Any
//! other keyword fails the validation, so a new schema cannot be checked by halves.
//!
//! No regular expression crate is a dependency, so [`matches_pattern`] checks each `pattern` of
//! the schemas by hand. Some checks accept less than the pattern (a subset is enough for what
//! nanobom writes), never more; a pattern it does not know fails the test.

use chrono::DateTime;
use serde_json::Value;

/// Keywords that only document a schema.
const ANNOTATIONS: [&str; 6] = [
    "$schema",
    "$id",
    "title",
    "description",
    "examples",
    "default",
];

pub struct Validator {
    /// The schemas by their `$id`; the first is the one validated against.
    schemas: Vec<(String, Value)>,
}

impl Validator {
    /// A validator against the first schema, which may refer to the others.
    pub fn new(schemas: &[&str]) -> Self {
        Self {
            schemas: schemas
                .iter()
                .map(|text| {
                    let schema: Value = serde_json::from_str(text).unwrap();
                    (schema["$id"].as_str().unwrap().to_owned(), schema)
                })
                .collect(),
        }
    }

    /// The errors of `instance`, each with its JSON pointer; empty when it is valid.
    pub fn errors(&self, instance: &Value) -> Vec<String> {
        let mut errors = Vec::new();
        let (base, root) = &self.schemas[0];
        self.check(base, root, instance, "", &mut errors);
        errors
    }

    /// The schema a `$ref` names, with the `$id` that its own references are relative to;
    /// `None` for a schema this validator does not hold.
    fn resolve<'a>(&'a self, base: &'a str, reference: &str) -> Option<(&'a str, &'a Value)> {
        let (document, pointer) = reference.split_once('#').unwrap_or((reference, ""));
        let (id, schema) = if document.is_empty() {
            self.schemas.iter().find(|(id, _)| id == base)?
        } else {
            self.schemas.iter().find(|(id, _)| id == document)?
        };
        Some((id, schema.pointer(pointer)?))
    }

    fn check(
        &self,
        base: &str,
        schema: &Value,
        instance: &Value,
        path: &str,
        errors: &mut Vec<String>,
    ) {
        let schema = schema.as_object().expect("a schema is an object");
        for (keyword, value) in schema {
            let mut fail = |message: String| errors.push(format!("{path}: {message}"));
            match keyword.as_str() {
                keyword if ANNOTATIONS.contains(&keyword) || keyword == "$defs" => {}
                "$ref" => {
                    if let Some((base, target)) = self.resolve(base, value.as_str().unwrap()) {
                        self.check(base, target, instance, path, errors);
                    }
                }
                "type" => {
                    let matches = match value.as_str().unwrap() {
                        "object" => instance.is_object(),
                        "array" => instance.is_array(),
                        "string" => instance.is_string(),
                        "boolean" => instance.is_boolean(),
                        "number" => instance.is_number(),
                        "integer" => instance.is_i64() || instance.is_u64(),
                        other => panic!("unknown type {other}"),
                    };
                    if !matches {
                        fail(format!("is not of type {value}"));
                    }
                }
                "required" => {
                    for name in value.as_array().unwrap() {
                        let name = name.as_str().unwrap();
                        if instance
                            .as_object()
                            .is_some_and(|object| !object.contains_key(name))
                        {
                            fail(format!("lacks the required property {name}"));
                        }
                    }
                }
                "properties" => {
                    if let Some(object) = instance.as_object() {
                        for (name, property) in value.as_object().unwrap() {
                            if let Some(child) = object.get(name) {
                                self.check(
                                    base,
                                    property,
                                    child,
                                    &format!("{path}/{name}"),
                                    errors,
                                );
                            }
                        }
                    }
                }
                "items" => {
                    for (index, item) in instance.as_array().into_iter().flatten().enumerate() {
                        self.check(base, value, item, &format!("{path}/{index}"), errors);
                    }
                }
                "enum" => {
                    if !value.as_array().unwrap().contains(instance) {
                        fail(format!("{instance} is not one of {value}"));
                    }
                }
                "pattern" => {
                    if let Some(text) = instance.as_str()
                        && !matches_pattern(value.as_str().unwrap(), text)
                    {
                        fail(format!("{text:?} does not match {value}"));
                    }
                }
                "format" => {
                    if let Some(text) = instance.as_str() {
                        let valid = match value.as_str().unwrap() {
                            "date-time" => DateTime::parse_from_rfc3339(text).is_ok(),
                            "uri" => reqwest::Url::parse(text).is_ok(),
                            other => panic!("unknown format {other}"),
                        };
                        if !valid {
                            fail(format!("{text:?} is not a valid {value}"));
                        }
                    }
                }
                "minLength" => {
                    if let Some(text) = instance.as_str()
                        && (text.chars().count() as u64) < value.as_u64().unwrap()
                    {
                        fail(format!("is shorter than {value}"));
                    }
                }
                "minItems" => {
                    if let Some(items) = instance.as_array()
                        && (items.len() as u64) < value.as_u64().unwrap()
                    {
                        fail(format!("has fewer than {value} items"));
                    }
                }
                "uniqueItems" => {
                    if let Some(items) = instance.as_array()
                        && value.as_bool().unwrap()
                    {
                        for (index, item) in items.iter().enumerate() {
                            if items[..index].contains(item) {
                                fail(format!("repeats {item}"));
                            }
                        }
                    }
                }
                "minProperties" | "maxProperties" => {
                    if let Some(object) = instance.as_object() {
                        let limit = value.as_u64().unwrap();
                        let count = object.len() as u64;
                        if (keyword == "minProperties" && count < limit)
                            || (keyword == "maxProperties" && count > limit)
                        {
                            fail(format!("has {count} properties, {keyword} is {limit}"));
                        }
                    }
                }
                "oneOf" => {
                    let branches = value.as_array().unwrap();
                    // The CVSS branches refer to FIRST's schemas, which are not vendored.
                    let followed = branches.iter().all(|branch| {
                        branch["$ref"]
                            .as_str()
                            .is_none_or(|reference| self.resolve(base, reference).is_some())
                    });
                    if followed {
                        let matching = branches
                            .iter()
                            .filter(|branch| {
                                let mut branch_errors = Vec::new();
                                self.check(base, branch, instance, path, &mut branch_errors);
                                branch_errors.is_empty()
                            })
                            .count();
                        if matching != 1 {
                            fail(format!("matches {matching} branches of oneOf"));
                        }
                    }
                }
                other => panic!("the validator does not know the keyword {other}"),
            }
        }
    }
}

/// Whether `text` matches `pattern`, one of the patterns of the CSAF 2.0 schema. See the module
/// documentation for the subsets.
fn matches_pattern(pattern: &str, text: &str) -> bool {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match pattern {
        // The CVE identifier.
        "^CVE-[0-9]{4}-[0-9]{4,}$" => text
            .strip_prefix("CVE-")
            .and_then(|rest| rest.split_once('-'))
            .is_some_and(|(year, number)| {
                year.len() == 4 && digits(year) && number.len() >= 4 && digits(number)
            }),
        // The package URL: `pkg:`, a type, a slash, then anything.
        "^pkg:[A-Za-z\\.\\-\\+][A-Za-z0-9\\.\\-\\+]*/.+" => text
            .strip_prefix("pkg:")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(kind, path)| {
                let mut characters = kind.chars();
                characters
                    .next()
                    .is_some_and(|first| first.is_ascii_alphabetic() || ".-+".contains(first))
                    && characters.all(|character| {
                        character.is_ascii_alphanumeric() || ".-+".contains(character)
                    })
                    && !path.is_empty()
            }),
        // No white space at either end. The second form also forbids `-`, `_` and `.` there.
        "^[\\S](.*[\\S])?$" => {
            !text.is_empty()
                && !text.starts_with(char::is_whitespace)
                && !text.ends_with(char::is_whitespace)
        }
        "^[^\\s\\-_\\.](.*[^\\s\\-_\\.])?$" => {
            let edge = |character: char| character.is_whitespace() || "-_.".contains(character);
            !text.is_empty() && !text.starts_with(edge) && !text.ends_with(edge)
        }
        // A version: subset, the integer form only (no semantic versioning).
        pattern if pattern.starts_with("^(0|[1-9][0-9]*)$|") => {
            digits(text) && (text == "0" || !text.starts_with('0'))
        }
        // A language tag: subset, a primary language subtag alone.
        pattern if pattern.starts_with("^(([A-Za-z]{2,3}(-[A-Za-z]{3}") => {
            (2..=3).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_alphabetic())
        }
        other => panic!("the validator does not know the pattern {other}"),
    }
}
