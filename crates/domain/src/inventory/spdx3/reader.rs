//! Reads the `@graph` of an SPDX 3 document into the elements that the [parser](super) works on.
//!
//! The visitors keep what nanobom uses and skip the rest as it comes, so a value costs memory
//! only when it is kept. An untagged enum of serde copies a whole value to try its variants,
//! once for each level of nesting, and a structure for each object makes a few bytes of JSON
//! cost hundreds. An [`Element`] holds the texts that the inventory stores, and [`Facts`] about
//! the others, so that a mention of an element never reads its texts again. An identifier
//! becomes a number when it is read ([`Identifiers`]).

use std::{borrow::Cow, fmt};

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::super::{
    quality::tool_has_version,
    spdx::{Id, Identifiers},
};

/// What the reader keeps of a document.
#[derive(Default)]
pub(super) struct Document<'a> {
    /// Whether the document has a `@graph`.
    pub(super) has_graph: bool,
    pub(super) elements: Vec<Element<'a>>,
    pub(super) identifiers: Identifiers<'a>,
    /// The first property that holds an element written out instead of its identifier.
    pub(super) embedded: Option<String>,
}

/// The types of element that nanobom tells apart.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Kind {
    Document,
    SoftwareBom,
    /// Another collection of elements: `Bom` or `Bundle`.
    Collection,
    Package,
    /// A package that is none for nanobom, with the primary purpose `file` or
    /// `operatingSystem`.
    IgnoredPackage,
    /// A `Relationship`, or a `LifecycleScopedRelationship`, which is one with a scope.
    Relationship,
    ListedLicense,
    CreationInfo,
    #[default]
    Other,
}

/// The types of relationship that nanobom reads.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Relation {
    /// `from` depends on each of `to`.
    Dependency,
    Contains,
    Describes,
    ConcludedLicense,
    DeclaredLicense,
    DistributionArtifact,
}

/// An element of any type: the fields of every type that nanobom reads.
#[derive(Default)]
pub(super) struct Element<'a> {
    pub(super) kind: Kind,
    /// The `spdxId`, or the `@id` of an element without one, such as a `CreationInfo`.
    pub(super) id: Option<Id>,
    pub(super) name: Option<Cow<'a, str>>,
    pub(super) version: Option<Cow<'a, str>>,
    /// `software_packageUrl`, or the first external identifier of the type `packageUrl`.
    pub(super) package_url: Option<Cow<'a, str>>,
    pub(super) license_expression: Option<Cow<'a, str>>,
    pub(super) root_elements: Vec<Id>,
    /// The type of a relationship.
    pub(super) relation: Option<Relation>,
    pub(super) from: Vec<Id>,
    pub(super) to: Vec<Id>,
    /// Whether a relationship says that it is complete; `None` when it does not say.
    pub(super) complete: Option<bool>,
    /// The agents of `suppliedBy` and `originatedBy`.
    pub(super) producers: Vec<Id>,
    pub(super) facts: Facts,
    /// The fields of a `CreationInfo`.
    pub(super) creation: Creation,
    /// The `creationInfo` of the `SpdxDocument`: the information written out, or identifiers.
    pub(super) embedded_creation: Option<Box<Creation>>,
    pub(super) creation_ids: Vec<Id>,
}

/// What the quality check asks about an element.
#[derive(Clone, Copy, Default)]
pub(super) struct Facts {
    pub(super) named: bool,
    /// The name gives a version, as the name of a tool can.
    pub(super) versioned: bool,
    /// The element has an email address or a web address. TR-03183-2 gives a web address as an
    /// external identifier of the type `other` that starts with `https://`; table 8 of the same
    /// document uses `urlScheme`.
    pub(super) contact: bool,
    /// The element has an identifier that a database can look up.
    pub(super) identifier: bool,
    /// A hash needs an algorithm and a value.
    pub(super) hash: bool,
    pub(super) sha512: bool,
    /// The structured property of TR-03183-2, which is always written, as `container` or
    /// `firmware`. Executable and archive are written only when they apply.
    pub(super) structured: bool,
    /// A `software_Sbom` gives its type.
    pub(super) sbom_type: bool,
}

/// The creation information that an element gives.
#[derive(Default)]
pub(super) struct Creation {
    pub(super) dated: bool,
    pub(super) created_by: Vec<Id>,
    pub(super) created_using: Vec<Id>,
}

impl Creation {
    /// Reads the value of `property`, and skips it when it is not creation information.
    fn read<'a, A: MapAccess<'a>>(
        &mut self,
        property: &str,
        map: &mut A,
        identifiers: &mut Identifiers<'a>,
    ) -> Result<(), A::Error> {
        match property {
            "created" => self.dated = text(map)?.is_some_and(|created| present(&created)),
            "createdBy" => {
                ids(map, identifiers, Some(&mut self.created_by))?;
            }
            "createdUsing" => {
                ids(map, identifiers, Some(&mut self.created_using))?;
            }
            _ => skip(map)?,
        }
        Ok(())
    }
}

impl<'a> Element<'a> {
    fn new<A: MapAccess<'a>>(
        map: &mut A,
        identifiers: &mut Identifiers<'a>,
        embedded: &mut Option<String>,
    ) -> Result<Option<Self>, A::Error> {
        let mut element = Self::default();
        let mut facts = Facts::default();
        let (mut kind, mut ignored) = (None, false);
        let (mut node_id, mut external_url) = (None, None);
        while let Some(property) = key(map)? {
            match &*property {
                // The context of SPDX names `@type` `type`. JSON-LD accepts both.
                "type" | "@type" => kind = text(map)?.map(|kind| Kind::from_type(&kind)),
                "spdxId" => element.id = text(map)?.map(|id| identifier(identifiers, id)),
                "@id" => node_id = text(map)?.map(|id| identifier(identifiers, id)),
                "name" => element.name = text(map)?,
                "software_packageVersion" => element.version = text(map)?,
                "software_packageUrl" => element.package_url = text(map)?,
                "software_primaryPurpose" => {
                    ignored = matches!(text(map)?.as_deref(), Some("file" | "operatingSystem"));
                }
                "externalIdentifier" => {
                    pairs(
                        map,
                        ["externalIdentifierType", "identifier"],
                        |kind, value| {
                            facts.external_identifier(kind, &value);
                            if kind == "packageUrl" && external_url.is_none() {
                                external_url = Some(value);
                            }
                        },
                    )?;
                }
                "software_contentIdentifier" => {
                    let names = [
                        "software_contentIdentifierType",
                        "software_contentIdentifierValue",
                    ];
                    pairs(map, names, |kind, value| {
                        facts.identifier |= matches!(kind, "gitoid" | "swhid") && present(&value);
                    })?;
                }
                "verifiedUsing" => pairs(map, ["algorithm", "hashValue"], |algorithm, value| {
                    let hash = present(algorithm) && present(&value);
                    facts.hash |= hash;
                    facts.sha512 |= hash && algorithm == "sha512";
                })?,
                "software_additionalPurpose" => texts(map, |purpose| {
                    facts.structured |= matches!(&*purpose, "container" | "firmware");
                })?,
                "software_sbomType" => texts(map, |_| facts.sbom_type = true)?,
                "suppliedBy" | "originatedBy" => {
                    ids(map, identifiers, Some(&mut element.producers))?;
                }
                "creationInfo" => map.next_value_seed(Value::list(&mut CreationInfo {
                    identifiers,
                    ids: &mut element.creation_ids,
                    embedded: &mut element.embedded_creation,
                }))?,
                "rootElement"
                | "from"
                | "to"
                | "element"
                | "subject"
                | "security_assessedElement" => {
                    let list = match &*property {
                        "rootElement" => Some(&mut element.root_elements),
                        "from" => Some(&mut element.from),
                        "to" => Some(&mut element.to),
                        // Read only to find an element written out in it.
                        _ => None,
                    };
                    if ids(map, identifiers, list)? && embedded.is_none() {
                        *embedded = Some(property.into_owned());
                    }
                }
                "relationshipType" => {
                    element.relation = text(map)?.and_then(|kind| Relation::from_type(&kind));
                }
                "completeness" => {
                    element.complete = match text(map)?.as_deref() {
                        Some("complete") => Some(true),
                        Some("incomplete") => Some(false),
                        _ => None,
                    };
                }
                "simplelicensing_licenseExpression" => element.license_expression = text(map)?,
                property => element.creation.read(property, map, identifiers)?,
            }
        }
        let Some(kind) = kind else { return Ok(None) };
        element.kind = match kind {
            Kind::Package if ignored => Kind::IgnoredPackage,
            kind => kind,
        };
        element.id = element.id.or(node_id);
        element.package_url = element.package_url.or(external_url);
        facts.identifier |= element.package_url.as_deref().is_some_and(present);
        if let Some(name) = element.name.as_deref() {
            facts.named = present(name);
            facts.versioned = tool_has_version(name);
        }
        element.facts = facts;
        if kind != Kind::Document {
            element.embedded_creation = None;
            element.creation_ids = Vec::new();
        }
        // The others say nothing: a relationship of a type that is not read, and an element of
        // another type that nothing can name.
        let useful = match kind {
            Kind::Relationship => element.relation.is_some(),
            Kind::Other => element.id.is_some(),
            _ => true,
        };
        Ok(useful.then_some(element))
    }
}

impl Kind {
    fn from_type(name: &str) -> Self {
        match name {
            "SpdxDocument" => Self::Document,
            "software_Sbom" => Self::SoftwareBom,
            "Bom" | "Bundle" => Self::Collection,
            // The other two extend `software_Package`, so they have its package URL and its
            // relationships.
            "software_Package" | "ai_AIPackage" | "dataset_DatasetPackage" => Self::Package,
            "Relationship" | "LifecycleScopedRelationship" => Self::Relationship,
            "expandedlicensing_ListedLicense" => Self::ListedLicense,
            "CreationInfo" => Self::CreationInfo,
            _ => Self::Other,
        }
    }
}

impl Relation {
    fn from_type(name: &str) -> Option<Self> {
        Some(match name {
            "dependsOn"
            | "hasOptionalDependency"
            | "hasProvidedDependency"
            | "hasStaticLink"
            | "hasDynamicLink" => Self::Dependency,
            "contains" => Self::Contains,
            "describes" => Self::Describes,
            "hasConcludedLicense" => Self::ConcludedLicense,
            "hasDeclaredLicense" => Self::DeclaredLicense,
            "hasDistributionArtifact" => Self::DistributionArtifact,
            _ => return None,
        })
    }
}

impl Facts {
    fn external_identifier(&mut self, kind: &str, value: &str) {
        let value = value.trim();
        match kind {
            "packageUrl" | "cpe22" | "cpe23" | "swid" | "swhid" | "gitoid" => {
                self.identifier |= !value.is_empty();
            }
            "email" | "urlScheme" => self.contact |= !value.is_empty(),
            "other" => {
                self.contact |= value.starts_with("https://") || value.starts_with("http://");
            }
            _ => {}
        }
    }
}

fn present(text: &str) -> bool {
    !text.trim().is_empty()
}

/// The number of an identifier. The special elements get those of `NONE` and `NOASSERTION`, the
/// names that SPDX 2 gives them. A document writes a special element as its address in the SPDX
/// vocabulary, or as its name in the JSON-LD context.
fn identifier<'a>(identifiers: &mut Identifiers<'a>, text: Cow<'a, str>) -> Id {
    let name = match text.strip_prefix("https://spdx.org/rdf/") {
        Some(path) => path.rsplit('/').next().unwrap_or_default(),
        None => text.strip_prefix("expandedlicensing_").unwrap_or(&text),
    };
    match name {
        "NoneElement" | "NoneLicense" => Id::NONE,
        "NoAssertionElement" | "NoAssertionLicense" => Id::NOASSERTION,
        _ => identifiers.id(text),
    }
}

/// Reads a document. The error is that of JSON that does not have the shape of one.
pub(super) fn read(document: &[u8]) -> serde_json::Result<Document<'_>> {
    let mut read = Document::default();
    let mut deserializer = serde_json::Deserializer::from_slice(document);
    deserializer.deserialize_map(TopLevel(&mut read))?;
    deserializer.end()?;
    Ok(read)
}

struct TopLevel<'r, 'a>(&'r mut Document<'a>);

impl<'a> Visitor<'a> for TopLevel<'_, 'a> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'a>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(property) = key(&mut map)? {
            if property == "@graph" {
                map.next_value_seed(Graph(&mut *self.0))?;
            } else {
                skip(&mut map)?;
            }
        }
        Ok(())
    }
}

/// The value of `@graph`: a list, or `null`, which is no graph.
struct Graph<'r, 'a>(&'r mut Document<'a>);

impl<'a> DeserializeSeed<'a> for Graph<'_, 'a> {
    type Value = ();

    fn deserialize<D: Deserializer<'a>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'a> Visitor<'a> for Graph<'_, 'a> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a list of elements")
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'a>>(self, mut sequence: A) -> Result<(), A::Error> {
        self.0.has_graph = true;
        while sequence
            .next_element_seed(Value::single(&mut *self.0))?
            .is_some()
        {}
        Ok(())
    }
}

/// What to do with the entries of a property. An entry of another type is skipped.
trait Entries<'a> {
    fn text(&mut self, _text: Cow<'a, str>) {}

    fn object<A: MapAccess<'a>>(&mut self, mut map: A) -> Result<(), A::Error> {
        skip_object(&mut map)
    }
}

/// The value of a property, given to its [`Entries`].
struct Value<'r, E> {
    entries: &'r mut E,
    list: bool,
}

impl<'r, E> Value<'r, E> {
    /// One value: a list is of another type.
    fn single(entries: &'r mut E) -> Self {
        Self {
            entries,
            list: false,
        }
    }

    /// A list, or its only entry, as JSON-LD compaction writes a list of one.
    fn list(entries: &'r mut E) -> Self {
        Self {
            entries,
            list: true,
        }
    }
}

impl<'a, E: Entries<'a>> DeserializeSeed<'a> for Value<'_, E> {
    type Value = ();

    fn deserialize<D: Deserializer<'a>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'a, P: Entries<'a>> Visitor<'a> for Value<'_, P> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_borrowed_str<E>(self, text: &'a str) -> Result<(), E> {
        self.entries.text(Cow::Borrowed(text));
        Ok(())
    }

    fn visit_str<E>(self, text: &str) -> Result<(), E> {
        self.entries.text(Cow::Owned(text.to_owned()));
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'a>>(self, mut sequence: A) -> Result<(), A::Error> {
        if self.list {
            while sequence
                .next_element_seed(Value::single(&mut *self.entries))?
                .is_some()
            {}
        } else {
            while sequence.next_element::<IgnoredAny>()?.is_some() {}
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'a>>(self, map: A) -> Result<(), A::Error> {
        self.entries.object(map)
    }
}

/// The entries of the `@graph`.
impl<'a> Entries<'a> for Document<'a> {
    fn object<A: MapAccess<'a>>(&mut self, mut map: A) -> Result<(), A::Error> {
        let element = Element::new(&mut map, &mut self.identifiers, &mut self.embedded)?;
        self.elements.extend(element);
        Ok(())
    }
}

/// Keeps the text.
impl<'a> Entries<'a> for Option<Cow<'a, str>> {
    fn text(&mut self, text: Cow<'a, str>) {
        *self = Some(text);
    }
}

/// Gives each text of a property to a function.
struct Texts<F>(F);

impl<'a, F: FnMut(Cow<'a, str>)> Entries<'a> for Texts<F> {
    fn text(&mut self, text: Cow<'a, str>) {
        self.0(text);
    }
}

/// Gives two texts of each object of a property to a function, by the names of the texts.
struct Pairs<F> {
    names: [&'static str; 2],
    keep: F,
}

impl<'a, F: FnMut(&str, Cow<'a, str>)> Entries<'a> for Pairs<F> {
    fn object<A: MapAccess<'a>>(&mut self, mut map: A) -> Result<(), A::Error> {
        let (mut first, mut second) = (None, None);
        while let Some(property) = key(&mut map)? {
            if property == self.names[0] {
                first = text(&mut map)?;
            } else if property == self.names[1] {
                second = text(&mut map)?;
            } else {
                skip(&mut map)?;
            }
        }
        if let (Some(first), Some(second)) = (first, second) {
            (self.keep)(&first, second);
        }
        Ok(())
    }
}

/// The identifiers that a property holds, and whether it holds an element written out instead.
struct Ids<'r, 'a> {
    identifiers: &'r mut Identifiers<'a>,
    list: Option<&'r mut Vec<Id>>,
    embedded: bool,
}

impl<'a> Entries<'a> for Ids<'_, 'a> {
    fn text(&mut self, text: Cow<'a, str>) {
        if let Some(list) = &mut self.list {
            list.push(identifier(self.identifiers, text));
        }
    }

    fn object<A: MapAccess<'a>>(&mut self, mut map: A) -> Result<(), A::Error> {
        self.embedded = true;
        skip_object(&mut map)
    }
}

/// The value of `creationInfo`. Of the information written out, only the first object is read,
/// and what is nested in it is skipped.
struct CreationInfo<'r, 'a> {
    identifiers: &'r mut Identifiers<'a>,
    ids: &'r mut Vec<Id>,
    embedded: &'r mut Option<Box<Creation>>,
}

impl<'a> Entries<'a> for CreationInfo<'_, 'a> {
    fn text(&mut self, text: Cow<'a, str>) {
        self.ids.push(identifier(self.identifiers, text));
    }

    fn object<A: MapAccess<'a>>(&mut self, mut map: A) -> Result<(), A::Error> {
        if self.embedded.is_some() {
            return skip_object(&mut map);
        }
        let creation = self.embedded.insert(Box::default());
        while let Some(property) = key(&mut map)? {
            creation.read(&property, &mut map, self.identifiers)?;
        }
        Ok(())
    }
}

fn key<'a, A: MapAccess<'a>>(map: &mut A) -> Result<Option<Cow<'a, str>>, A::Error> {
    let mut key = None;
    map.next_key_seed(Value::single(&mut key))?;
    Ok(key)
}

/// The value of a property that holds one text.
fn text<'a, A: MapAccess<'a>>(map: &mut A) -> Result<Option<Cow<'a, str>>, A::Error> {
    let mut text = None;
    map.next_value_seed(Value::single(&mut text))?;
    Ok(text)
}

fn texts<'a, A: MapAccess<'a>>(
    map: &mut A,
    keep: impl FnMut(Cow<'a, str>),
) -> Result<(), A::Error> {
    map.next_value_seed(Value::list(&mut Texts(keep)))
}

fn pairs<'a, A: MapAccess<'a>>(
    map: &mut A,
    names: [&'static str; 2],
    keep: impl FnMut(&str, Cow<'a, str>),
) -> Result<(), A::Error> {
    map.next_value_seed(Value::list(&mut Pairs { names, keep }))
}

/// Adds the identifiers of a property to `list`. Returns whether the property holds an element
/// written out instead of its identifier.
fn ids<'a, A: MapAccess<'a>>(
    map: &mut A,
    identifiers: &mut Identifiers<'a>,
    list: Option<&mut Vec<Id>>,
) -> Result<bool, A::Error> {
    let mut ids = Ids {
        identifiers,
        list,
        embedded: false,
    };
    map.next_value_seed(Value::list(&mut ids))?;
    Ok(ids.embedded)
}

fn skip<'a, A: MapAccess<'a>>(map: &mut A) -> Result<(), A::Error> {
    map.next_value::<IgnoredAny>()?;
    Ok(())
}

fn skip_object<'a, A: MapAccess<'a>>(map: &mut A) -> Result<(), A::Error> {
    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_that_nothing_can_use_are_not_kept() {
        let document = br#"{"@graph": [
            {}, {"spdxId": "urn:untyped"}, {"type": null, "spdxId": "urn:null"},
            {"type": "software_File"}, {"type": "Relationship", "from": "urn:a", "to": "urn:b"},
            {"type": "software_File", "spdxId": "urn:file"}
        ]}"#;
        assert_eq!(read(document).unwrap().elements.len(), 1);
    }

    #[test]
    fn the_type_of_an_element_can_have_its_json_ld_name() {
        let document = br#"{"@graph": [{"@type": "software_Package", "@id": "_:lib"}]}"#;
        assert!(read(document).unwrap().elements[0].kind == Kind::Package);
    }
}
