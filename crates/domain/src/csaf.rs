//! CSAF (OASIS Common Security Advisory Framework) 2.0: the findings of a project version as a
//! security advisory with the VEX profile (section 4.5 of the specification), for the CSAF tools
//! that vendors and authorities use in Europe.
//!
//! # One document per version
//!
//! [`export`] describes one project version: the version is the product, each component with a
//! finding is a product joined to it by a `default_component_of` relationship, and every status
//! names the relationship product, "this component as a part of this version". A component and
//! its relationship product have the package URL as `product_identification_helper` when the
//! URL parses.
//!
//! The statuses follow the CycloneDX export ([`crate::vex`]): only a justification makes "not
//! affected".
//!
//! | Finding | `product_status` | Also |
//! | --- | --- | --- |
//! | open | `under_investigation` | |
//! | ignored with a justification | `known_not_affected` | a flag, and an `impact` threat that states the justification |
//! | ignored without a justification | `under_investigation` | members: an `impact` threat with the reason |
//! | fixed | `fixed` | |
//!
//! `known_affected` is never stated: an open finding is not yet an analysis of the product.
//! CSAF has five flags for the ten justifications of nanobom ([`flag`]); the `impact` threat
//! keeps the CycloneDX name of the justification, so no precision is lost. A false positive is
//! `vulnerable_code_not_present`: the vulnerable code is not in the component, whatever the
//! scanner matched.
//!
//! One vulnerability item covers one CVE (the smallest among a finding's identifier and
//! aliases, since CSAF forbids two items with the same CVE), or one identifier when there is no
//! CVE. Two findings of an item can be about the same component; its status is then the most
//! cautious one: under investigation, then fixed, then not affected.
//!
//! The VEX profile requires at least one vulnerability, so the document of a version without
//! findings is a `csaf_base` one that says so. When the version gets a finding, its document
//! becomes `csaf_vex` under the same tracking identifier.
//!
//! # Tracking
//!
//! nanobom stores no document, so the tracking is derived from the findings: one revision per
//! UTC day on which the version was created, a finding was first seen, or a finding changed
//! (an event of [`crate::findings::EventKind`]). Each revision is dated by the latest change of
//! its day; the initial and current release dates are those of the first and last revisions.
//! A finding inherited from an older version keeps its first sight: a change older than the
//! version counts as its creation, so no revision predates the version. An active version is
//! `interim`, since runs keep changing it; an inactive one is `final`. The document has no
//! generation time and no random identifier, so exporting the same state twice gives the same
//! bytes. Only the findings make revisions: a change to an OSV record (summary, score), to the
//! project or the version (names, activity, end of support), to the publisher or, for members,
//! to the nanobom release changes the bytes under the same revision.
//!
//! # Audiences
//!
//! Members ([`export`]) read the reason of each ignore in the `impact` threats and the nanobom
//! release in the generator, and the document has no TLP label: the organization decides whom
//! to give it to. A public document ([`crate::public_pages::csaf`]) has neither, and is labeled
//! TLP:WHITE, the CSAF 2.0 name of TLP:CLEAR. Its revision summaries count neither an ignore
//! without a justification nor its end, since it shows that finding as under investigation.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use chrono::{DateTime, FixedOffset, NaiveDate, Utc};
use nanobom_entity::{finding_events, findings as finding_rows, project_versions, projects};
use packageurl::PackageUrl;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use serde::{Deserialize, Serialize};

use crate::{
    access::Reader,
    error::Result,
    exploitation::QUERY_CHUNK,
    findings::{Finding, Justification, Status},
    vex::{self, RecordFacts, timestamp},
};

/// The CSAF version of exported documents.
pub const CSAF_VERSION: &str = "2.0";

/// The product identifier of the version a document is about.
const VERSION_PRODUCT: &str = "version";

/// Who publishes documents: the CSAF `document.publisher`, always of category `vendor`. The
/// functions that make documents take the publisher of the instance as `instance`, which an
/// organization can replace by its own ([`crate::csaf_publisher`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publisher {
    pub name: String,
    /// A URL that identifies the publisher, such as its website.
    pub namespace: String,
}

/// A CSAF 2.0 document, as exported. Field names follow the CSAF JSON schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Document {
    pub document: DocumentMetadata,
    pub product_tree: ProductTree,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vulnerabilities: Vec<Vulnerability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentMetadata {
    pub category: String,
    pub csaf_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<Distribution>,
    pub lang: String,
    pub notes: Vec<Note>,
    pub publisher: DocumentPublisher,
    pub title: String,
    pub tracking: Tracking,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Distribution {
    pub tlp: Tlp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tlp {
    pub label: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub category: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentPublisher {
    pub category: String,
    pub name: String,
    pub namespace: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tracking {
    pub current_release_date: String,
    pub generator: Generator,
    pub id: String,
    pub initial_release_date: String,
    pub revision_history: Vec<Revision>,
    pub status: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Generator {
    pub engine: Engine,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Engine {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revision {
    pub date: String,
    pub number: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductTree {
    pub full_product_names: Vec<FullProductName>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationships: Vec<Relationship>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullProductName {
    pub name: String,
    pub product_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_identification_helper: Option<ProductIdentificationHelper>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductIdentificationHelper {
    pub purl: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relationship {
    pub category: String,
    pub full_product_name: FullProductName,
    pub product_reference: String,
    pub relates_to_product_reference: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vulnerability {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ids: Vec<Identifier>,
    pub notes: Vec<Note>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<Reference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_date: Option<String>,
    pub product_status: ProductStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<Flag>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub threats: Vec<Threat>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scores: Vec<Score>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identifier {
    pub system_name: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reference {
    pub category: String,
    pub summary: String,
    pub url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductStatus {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_not_affected: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub under_investigation: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flag {
    pub label: String,
    pub product_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Threat {
    pub category: String,
    pub details: String,
    pub product_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Score {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss_v2: Option<CvssV2>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss_v3: Option<CvssV3>,
    pub products: Vec<String>,
}

/// The required fields of FIRST's CVSS 2.0 JSON schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CvssV2 {
    pub version: String,
    pub vector_string: String,
    pub base_score: f64,
}

/// The required fields of FIRST's CVSS 3.0 and 3.1 JSON schemas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CvssV3 {
    pub version: String,
    pub vector_string: String,
    pub base_score: f64,
    pub base_severity: String,
}

/// The CSAF form of a publisher, also used by the provider metadata.
pub(crate) fn document_publisher(publisher: &Publisher) -> DocumentPublisher {
    DocumentPublisher {
        category: "vendor".to_owned(),
        name: publisher.name.clone(),
        namespace: publisher.namespace.clone(),
    }
}

/// The tracking identifier of a version's document. It uses database identifiers rather than
/// slugs, which public documents do not show; it stays the same for the life of the version.
pub fn tracking_id(project_id: i64, version_id: i64) -> String {
    format!("NANOBOM-{project_id}-{version_id}")
}

/// The file name of a document, per section 5.1 of the specification: the tracking identifier
/// in lower case, each run of other characters than `a`-`z`, `0`-`9`, `+` and `-` replaced by
/// one underscore, then `.json`.
pub fn file_name(tracking_id: &str) -> String {
    let mut name = String::with_capacity(tracking_id.len() + 5);
    let mut replaced = false;
    for character in tracking_id.to_lowercase().chars() {
        if character.is_ascii_lowercase()
            || character.is_ascii_digit()
            || character == '+'
            || character == '-'
        {
            name.push(character);
            replaced = false;
        } else if !replaced {
            name.push('_');
            replaced = true;
        }
    }
    name.push_str(".json");
    name
}

/// The findings of a project version (`None`: the latest) as a CSAF document. Requires
/// [`crate::access::Permission::View`] in the organization; a missing organization, project or
/// version, or one outside a token's reach, is [`crate::Error::NotFound`].
pub async fn export(
    database: &impl ConnectionTrait,
    reader: impl Into<Reader>,
    organization_slug: &str,
    project_slug: &str,
    version: Option<&str>,
    instance: &Publisher,
) -> Result<Document> {
    let reader = reader.into();
    let organization = crate::organizations::find(database, reader, organization_slug).await?;
    let project = crate::projects::find(database, reader, organization.id, project_slug).await?;
    let version = crate::versions::select(database, project.id, version).await?;
    version_document(database, &project, &version, Audience::Members, instance).await
}

/// Who a document is for, which decides what it may say beyond the findings themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Audience {
    /// Readers of the project: the reasons of ignores, the nanobom release, no TLP label.
    Members,
    /// Anyone: TLP:WHITE, no reason, no release.
    Public,
}

/// The document of a version of a project, **without authorization**: [`export`] checks the
/// reader first, and a public page's key stands for its authorization.
pub(crate) async fn version_document(
    database: &impl ConnectionTrait,
    project: &projects::Model,
    version: &project_versions::Model,
    audience: Audience,
    instance: &Publisher,
) -> Result<Document> {
    let publisher =
        crate::csaf_publisher::effective(database, project.organization_id, instance).await?;
    let mut findings = crate::findings::version_findings(
        database,
        project.clone(),
        version,
        &crate::findings::Filter::default(),
    )
    .await?;
    findings.sort_by(|left, right| {
        (&left.vulnerability_id, &left.purl).cmp(&(&right.vulnerability_id, &right.purl))
    });
    let records = vex::vulnerability_records(
        database,
        findings
            .iter()
            .map(|finding| finding.vulnerability_id.as_str()),
    )
    .await?;
    let first_sights: Vec<(i64, DateTime<FixedOffset>)> = findings
        .iter()
        .map(|finding| (finding.id, finding.first_seen_at))
        .collect();
    let revisions = revisions(database, version, &first_sights, audience).await?;

    let product_name = if version.name.is_empty() {
        project.name.clone()
    } else {
        format!("{} {}", project.name, version.name)
    };
    let vulnerabilities = vulnerabilities(&findings, &records, audience);
    let first = &revisions[0];
    let last = &revisions[revisions.len() - 1];
    let (category, mut notes) = if vulnerabilities.is_empty() {
        (
            "csaf_base",
            vec![Note {
                category: "summary".to_owned(),
                text: format!(
                    "nanobom knows no vulnerability in the components of {product_name} that \
                     its SBOM lists."
                ),
            }],
        )
    } else {
        (
            "csaf_vex",
            vec![
                Note {
                    category: "summary".to_owned(),
                    text: format!(
                        "The status of the known vulnerabilities in the components of \
                         {product_name}, from the findings of nanobom on its SBOM."
                    ),
                },
                Note {
                    category: "general".to_owned(),
                    text: "Under investigation: the finding is open, or the maintainers \
                           ignored it without a justification. Known not affected: the \
                           maintainers ignored it with a VEX justification, given as a flag \
                           and an impact statement. Fixed: the version no longer has the \
                           vulnerable component."
                        .to_owned(),
                },
            ],
        )
    };
    // CSAF 2.0 has no field for the end of support (see `versions::is_supported`): a note
    // states it.
    if let Some(day) = version.support_ends_on {
        notes.push(Note {
            category: "general".to_owned(),
            text: format!("The last day of support of {product_name} is {day}."),
        });
    }
    Ok(Document {
        document: DocumentMetadata {
            category: category.to_owned(),
            csaf_version: CSAF_VERSION.to_owned(),
            distribution: (audience == Audience::Public).then(|| Distribution {
                tlp: Tlp {
                    label: "WHITE".to_owned(),
                    url: "https://www.first.org/tlp/".to_owned(),
                },
            }),
            lang: "en".to_owned(),
            notes,
            publisher: document_publisher(&publisher),
            title: format!("Vulnerability status of {product_name}"),
            tracking: Tracking {
                current_release_date: last.date.clone(),
                generator: Generator {
                    engine: Engine {
                        name: "nanobom".to_owned(),
                        // Not to the public: it would tell anyone which instances run a
                        // release with a known flaw.
                        version: (audience == Audience::Members)
                            .then(|| env!("CARGO_PKG_VERSION").to_owned()),
                    },
                },
                id: tracking_id(project.id, version.id),
                initial_release_date: first.date.clone(),
                status: if version.active { "interim" } else { "final" }.to_owned(),
                version: last.number.clone(),
                revision_history: revisions,
            },
        },
        product_tree: product_tree(&product_name, &findings),
        vulnerabilities,
    })
}

/// What a change did to findings, as a revision summary counts it.
#[derive(Debug, Clone, Copy)]
enum Tally {
    Opened,
    Inherited,
    Fixed,
    Ignored,
}

impl Tally {
    /// The tally of an event kind, as `finding_events.kind` stores it.
    fn of(kind: &str) -> Option<Self> {
        match kind {
            "opened" | "reopened" | "restored" | "ignore_expired" => Some(Tally::Opened),
            // Not opened: the copy can be ignored, like its original.
            "inherited" => Some(Tally::Inherited),
            "fixed" => Some(Tally::Fixed),
            "ignored" => Some(Tally::Ignored),
            _ => None,
        }
    }
}

/// The initial and current release dates of the document of a version, from the revision
/// history alone: no OSV record is read, so the provider lists documents cheaply. The same as
/// the dates of [`version_document`], whatever the audience.
pub(crate) async fn release_dates(
    database: &impl ConnectionTrait,
    version: &project_versions::Model,
) -> Result<(String, String)> {
    let first_sights: Vec<(i64, DateTime<FixedOffset>)> = finding_rows::Entity::find()
        .select_only()
        .columns([finding_rows::Column::Id, finding_rows::Column::FirstSeenAt])
        .filter(finding_rows::Column::VersionId.eq(version.id))
        .order_by_asc(finding_rows::Column::Id)
        .into_tuple()
        .all(database)
        .await?;
    let revisions = revisions(database, version, &first_sights, Audience::Public).await?;
    let first = revisions[0].date.clone();
    let last = revisions[revisions.len() - 1].date.clone();
    Ok((first, last))
}

/// The revision history of a version's document, per the module documentation; never empty.
/// `first_sights` has the identifier and the first sight of each finding.
async fn revisions(
    database: &impl ConnectionTrait,
    version: &project_versions::Model,
    first_sights: &[(i64, DateTime<FixedOffset>)],
    audience: Audience,
) -> Result<Vec<Revision>> {
    // Per UTC day: its latest change, and how many findings each tally counts.
    let mut days: BTreeMap<NaiveDate, (DateTime<Utc>, [u64; 4])> = BTreeMap::new();
    let mut change = |at: DateTime<FixedOffset>, tally: Option<Tally>| {
        // A finding inherited from an older version keeps its first sight: nothing is dated
        // before the version existed.
        let at = at.max(version.created_at).with_timezone(&Utc);
        let day = days.entry(at.date_naive()).or_insert((at, [0; 4]));
        day.0 = day.0.max(at);
        if let Some(tally) = tally {
            day.1[tally as usize] += 1;
        }
    };
    change(version.created_at, None);
    for (_, first_seen_at) in first_sights {
        change(*first_seen_at, None);
    }
    // The public document shows an ignore without a justification as under investigation, so
    // its summaries count neither that ignore nor its end. The justification is the one of the
    // event: that of the finding changes with the next ignore, and would rewrite the summary of
    // a released revision. This set has the findings whose current ignore, made or inherited,
    // has a justification.
    let mut justified: BTreeSet<i64> = BTreeSet::new();
    let finding_ids: Vec<i64> = first_sights.iter().map(|(id, _)| *id).collect();
    for chunk in finding_ids.chunks(QUERY_CHUNK) {
        let events: Vec<(i64, DateTime<FixedOffset>, String, Option<String>)> =
            finding_events::Entity::find()
                .select_only()
                .columns([
                    finding_events::Column::FindingId,
                    finding_events::Column::CreatedAt,
                    finding_events::Column::Kind,
                    finding_events::Column::Justification,
                ])
                .filter(finding_events::Column::FindingId.is_in(chunk.iter().copied()))
                .order_by_asc(finding_events::Column::Id)
                .into_tuple()
                .all(database)
                .await?;
        for (finding_id, at, kind, justification) in events {
            let mut tally = Tally::of(&kind);
            if audience == Audience::Public {
                let was_justified = justified.remove(&finding_id);
                let shown = match kind.as_str() {
                    "ignored" => justification.is_some(),
                    "restored" | "ignore_expired" => was_justified,
                    _ => true,
                };
                if !shown {
                    tally = None;
                }
                if matches!(kind.as_str(), "ignored" | "inherited") && justification.is_some() {
                    justified.insert(finding_id);
                }
            }
            change(at, tally);
        }
    }
    Ok(days
        .into_values()
        .enumerate()
        .map(|(index, (at, [opened, inherited, fixed, ignored]))| {
            let counts: Vec<String> = [
                (opened, "opened"),
                (inherited, "inherited"),
                (fixed, "fixed"),
                (ignored, "ignored"),
            ]
            .into_iter()
            .filter(|(count, _)| *count > 0)
            .map(|(count, verb)| format!("{count} {verb}"))
            .collect();
            let mut summary = Vec::new();
            if index == 0 {
                summary.push("Initial release.".to_owned());
            }
            if !counts.is_empty() {
                summary.push(format!("Findings: {}.", counts.join(", ")));
            } else if index > 0 {
                summary.push("Findings changed.".to_owned());
            }
            Revision {
                date: timestamp(at.fixed_offset()),
                number: (index + 1).to_string(),
                summary: summary.join(" "),
            }
        })
        .collect())
}

/// The product of a component as a part of the version.
fn component_product(purl: &str) -> String {
    format!("{VERSION_PRODUCT}:{purl}")
}

/// Whether CSAF accepts a package URL as `product_identification_helper.purl`: it must parse,
/// and the schema wants `pkg:`, a type, then a slash.
fn identifies(purl: &str) -> bool {
    PackageUrl::from_str(purl).is_ok()
        && purl.strip_prefix("pkg:").is_some_and(|rest| {
            rest.split_once('/').is_some_and(|(kind, path)| {
                !path.is_empty()
                    && kind
                        .chars()
                        .next()
                        .is_some_and(|first| !first.is_ascii_digit())
                    && kind.chars().all(|character| {
                        character.is_ascii_alphanumeric() || ".-+".contains(character)
                    })
            })
        })
}

fn product_tree(product_name: &str, findings: &[Finding]) -> ProductTree {
    let components: BTreeMap<&str, String> = findings
        .iter()
        .map(|finding| {
            let name = match &finding.component_version {
                Some(version) => format!("{} {version}", finding.component_name),
                None => finding.component_name.clone(),
            };
            (finding.purl.as_str(), name)
        })
        .collect();
    let mut full_product_names = vec![FullProductName {
        name: product_name.to_owned(),
        product_id: VERSION_PRODUCT.to_owned(),
        product_identification_helper: None,
    }];
    let mut relationships = Vec::new();
    for (purl, name) in components {
        full_product_names.push(FullProductName {
            name: name.clone(),
            product_id: purl.to_owned(),
            product_identification_helper: identifies(purl).then(|| ProductIdentificationHelper {
                purl: purl.to_owned(),
            }),
        });
        relationships.push(Relationship {
            category: "default_component_of".to_owned(),
            full_product_name: FullProductName {
                name: format!("{name} as a component of {product_name}"),
                product_id: component_product(purl),
                product_identification_helper: identifies(purl).then(|| {
                    ProductIdentificationHelper {
                        purl: purl.to_owned(),
                    }
                }),
            },
            product_reference: purl.to_owned(),
            relates_to_product_reference: VERSION_PRODUCT.to_owned(),
        });
    }
    ProductTree {
        full_product_names,
        relationships,
    }
}

/// Whether an identifier is a CVE, as the schema's `cve` pattern wants it.
fn is_cve(id: &str) -> bool {
    id.strip_prefix("CVE-")
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(year, number)| {
            year.len() == 4
                && number.len() >= 4
                && year
                    .chars()
                    .chain(number.chars())
                    .all(|c| c.is_ascii_digit())
        })
}

/// The identifier and aliases of a finding.
fn identifiers(finding: &Finding) -> impl Iterator<Item = &str> {
    std::iter::once(finding.vulnerability_id.as_str())
        .chain(finding.aliases.iter().map(String::as_str))
}

/// The CSAF flag of a justification: the flag with the same meaning. CycloneDX splits what CSAF
/// calls "cannot be controlled by adversary" and "inline mitigations" into several cases.
pub fn flag(justification: Justification) -> &'static str {
    match justification {
        Justification::CodeNotPresent | Justification::FalsePositive => {
            "vulnerable_code_not_present"
        }
        Justification::CodeNotReachable => "vulnerable_code_not_in_execute_path",
        Justification::RequiresConfiguration
        | Justification::RequiresDependency
        | Justification::RequiresEnvironment => "vulnerable_code_cannot_be_controlled_by_adversary",
        Justification::ProtectedByCompiler
        | Justification::ProtectedAtRuntime
        | Justification::ProtectedAtPerimeter
        | Justification::ProtectedByMitigatingControl => "inline_mitigations_already_exist",
    }
}

/// Why the product is not affected, in words, for the `impact` threat.
fn impact(justification: Justification) -> String {
    let statement = match justification {
        Justification::CodeNotPresent => "The vulnerable code is not present in the component.",
        Justification::CodeNotReachable => "The vulnerable code is not invoked at runtime.",
        Justification::RequiresConfiguration => {
            "Exploitation requires a configuration that the product does not have."
        }
        Justification::RequiresDependency => {
            "Exploitation requires a dependency that is not present."
        }
        Justification::RequiresEnvironment => {
            "Exploitation requires an environment that is not present."
        }
        Justification::ProtectedByCompiler => {
            "Compiler settings of the product prevent exploitation."
        }
        Justification::ProtectedAtRuntime => "Exploits are prevented at runtime.",
        Justification::ProtectedAtPerimeter => {
            "Attacks are blocked at the physical, logical or network perimeter."
        }
        Justification::ProtectedByMitigatingControl => {
            "Preventive measures reduce the likelihood or impact of the vulnerability."
        }
        Justification::FalsePositive => {
            "The vulnerability was wrongly associated with the component."
        }
    };
    format!(
        "{statement} (CycloneDX justification: {})",
        justification.as_str()
    )
}

/// The status of a product for one vulnerability item; a greater one wins when two findings
/// are about the same product.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    NotAffected,
    Fixed,
    UnderInvestigation,
}

fn class(finding: &Finding) -> Class {
    match (finding.status, finding.ignore_justification) {
        (Status::Fixed, _) => Class::Fixed,
        (Status::Ignored, Some(_)) => Class::NotAffected,
        (Status::Open | Status::Ignored, _) => Class::UnderInvestigation,
    }
}

/// The CVSS scores CSAF 2.0 has a field for: 2.0, 3.0 and 3.1.
fn score(record: &RecordFacts, products: Vec<String>) -> Option<Score> {
    let base_score = record.cvss_score?;
    let vector = record.cvss_vector.as_deref()?;
    let (cvss_v2, cvss_v3) = match record.cvss_version.as_deref()? {
        "2.0" => (
            Some(CvssV2 {
                version: "2.0".to_owned(),
                vector_string: vector
                    .strip_prefix("CVSS:2.0/")
                    .unwrap_or(vector)
                    .to_owned(),
                base_score,
            }),
            None,
        ),
        version @ ("3.0" | "3.1") if vector.starts_with(&format!("CVSS:{version}/")) => {
            let base_severity = match base_score {
                0.0 => "NONE",
                score if score < 4.0 => "LOW",
                score if score < 7.0 => "MEDIUM",
                score if score < 9.0 => "HIGH",
                _ => "CRITICAL",
            };
            (
                None,
                Some(CvssV3 {
                    version: version.to_owned(),
                    vector_string: vector.to_owned(),
                    base_score,
                    base_severity: base_severity.to_owned(),
                }),
            )
        }
        _ => return None,
    };
    Some(Score {
        cvss_v2,
        cvss_v3,
        products,
    })
}

fn vulnerabilities(
    findings: &[Finding],
    records: &std::collections::HashMap<String, RecordFacts>,
    audience: Audience,
) -> Vec<Vulnerability> {
    let mut items: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for finding in findings {
        let key = identifiers(finding)
            .filter(|id| is_cve(id))
            .min()
            .unwrap_or(finding.vulnerability_id.as_str());
        items.entry(key).or_default().push(finding);
    }
    items
        .into_iter()
        .map(|(key, findings)| {
            let cve = is_cve(key).then(|| key.to_owned());
            let others: BTreeSet<&str> = findings
                .iter()
                .flat_map(|finding| identifiers(finding))
                .filter(|id| Some(*id) != cve.as_deref())
                .collect();
            let references = cve
                .as_deref()
                .into_iter()
                .chain(others.iter().copied())
                .map(|id| {
                    let source = vex::source(id);
                    Reference {
                        category: "external".to_owned(),
                        summary: format!("{id} at {}", source.name),
                        url: source.url,
                    }
                })
                .collect();
            let notes = vec![
                match findings.iter().find_map(|finding| finding.summary.clone()) {
                    Some(text) if !text.trim().is_empty() => Note {
                        category: "summary".to_owned(),
                        text,
                    },
                    _ => Note {
                        category: "general".to_owned(),
                        text: "The advisory has no summary: see the references.".to_owned(),
                    },
                },
            ];
            let release_date = findings
                .iter()
                .filter_map(|finding| records.get(&finding.vulnerability_id)?.published)
                .min()
                .map(timestamp);

            // The finding that decides each product's status.
            let mut decisions: BTreeMap<String, (Class, &Finding)> = BTreeMap::new();
            for &finding in &findings {
                let class = class(finding);
                let decision = decisions
                    .entry(component_product(&finding.purl))
                    .or_insert((class, finding));
                if class > decision.0 {
                    *decision = (class, finding);
                }
            }
            let mut product_status = ProductStatus::default();
            let mut flags: BTreeMap<&str, Vec<String>> = BTreeMap::new();
            let mut threats = Vec::new();
            for (product, (class, finding)) in &decisions {
                let reason = finding
                    .ignore_reason
                    .as_deref()
                    .filter(|_| audience == Audience::Members && finding.status == Status::Ignored);
                let details = match (class, finding.ignore_justification) {
                    (Class::NotAffected, Some(justification)) => {
                        flags
                            .entry(flag(justification))
                            .or_default()
                            .push(product.clone());
                        let statement = impact(justification);
                        Some(match reason {
                            Some(reason) => format!("{statement} Reason: {reason}"),
                            None => statement,
                        })
                    }
                    (Class::UnderInvestigation, _) => reason.map(|reason| {
                        format!(
                            "Ignored without a justification, which does not state that the \
                             product is not affected. Reason: {reason}"
                        )
                    }),
                    _ => None,
                };
                if let Some(details) = details {
                    threats.push(Threat {
                        category: "impact".to_owned(),
                        details,
                        product_ids: vec![product.clone()],
                    });
                }
                match class {
                    Class::NotAffected => &mut product_status.known_not_affected,
                    Class::Fixed => &mut product_status.fixed,
                    Class::UnderInvestigation => &mut product_status.under_investigation,
                }
                .push(product.clone());
            }

            // Two records of the item (an advisory and its CVE) can score one product with the
            // same CVSS version, which mandatory test 6.1.7 forbids: the highest base score
            // wins, then the smallest identifier.
            let mut best: BTreeMap<(String, &str), (&str, f64)> = BTreeMap::new();
            for finding in &findings {
                let id = finding.vulnerability_id.as_str();
                let Some(record) = records.get(id) else {
                    continue;
                };
                let (Some(version), Some(base_score)) =
                    (record.cvss_version.as_deref(), record.cvss_score)
                else {
                    continue;
                };
                if score(record, Vec::new()).is_none() {
                    continue;
                }
                let chosen = best
                    .entry((component_product(&finding.purl), version))
                    .or_insert((id, base_score));
                if base_score > chosen.1 || (base_score == chosen.1 && id < chosen.0) {
                    *chosen = (id, base_score);
                }
            }
            let mut scored: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
            for ((product, _), (id, _)) in best {
                scored.entry(id).or_default().insert(product);
            }
            let scores = scored
                .into_iter()
                .filter_map(|(id, products)| {
                    score(records.get(id)?, products.into_iter().collect())
                })
                .collect();

            Vulnerability {
                cve,
                ids: others
                    .into_iter()
                    .map(|id| Identifier {
                        system_name: id
                            .split_once('-')
                            .map_or("OSV", |(prefix, _)| prefix)
                            .to_owned(),
                        text: id.to_owned(),
                    })
                    .collect(),
                notes,
                references,
                release_date,
                product_status,
                flags: flags
                    .into_iter()
                    .map(|(label, product_ids)| Flag {
                        label: label.to_owned(),
                        product_ids,
                    })
                    .collect(),
                threats,
                scores,
            }
        })
        .collect()
}
