//! The quality of an uploaded SBOM: which of the data elements that public guidance expects an
//! SBOM to carry it has, and for how many components.
//!
//! Two lists are checked, each called a profile:
//!
//! - [`Profile::MinimumElements`]: the data fields of the "2026 Minimum Elements for a Software
//!   Bill of Materials" (CISA with ANSSI, BSI and other agencies, version 2.1 of 29 July 2026);
//! - [`Profile::Tr03183`]: the required data fields and the format versions of BSI TR-03183-2
//!   version 2.1.0 (20 August 2025), a technical guideline of the German Federal Office for
//!   Information Security (BSI) that refers to the Cyber Resilience Act.
//!
//! A [`Check`] tests one element on a document ([`Scope::Document`], met or not) or on every
//! component ([`Scope::Component`], met for some of them). The parsers in [`crate::inventory`]
//! fill a [`Tally`] while they read an SBOM, so the check depends on nothing but the document.
//! Only SPDX 2 needs a second read, so that a field of the check can never refuse an upload that
//! nanobom accepted before the check existed. The tally is stored with the upload as a
//! [`Report`]: only the counts, so that titles, profiles and scores can change with the code
//! without a migration. [`Report::assess`] turns the counts into an [`Assessment`].
//!
//! The score of a profile is the mean coverage of its checks, rounded down once at the end, from
//! 0 to 100. A component check with no component to test is left out of the mean. The score judges
//! completeness of data, not truthfulness: nanobom does not verify a hash, a licence or a
//! producer against anything.
//!
//! Not checked: the practices of the minimum elements (frequency, coverage, distribution,
//! updates, unknown information), which no single document shows, and the fields of TR-03183-2
//! that apply only "if they exist" (source code address, deployable address, original licences,
//! other unique identifiers, which is why the identifier is not in that profile),
//! since a document cannot say whether they exist. The described component (the CycloneDX
//! `metadata.component`) is not counted among the components. The reference page of the guide
//! lists each check with its source.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A list of data elements that an SBOM is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// The 2026 Minimum Elements for a Software Bill of Materials.
    MinimumElements,
    /// BSI TR-03183-2 version 2.1.0.
    #[serde(rename = "tr_03183")]
    Tr03183,
}

impl Profile {
    pub const ALL: [Profile; 2] = [Profile::MinimumElements, Profile::Tr03183];

    /// The name used in the upload API (`quality_profile`) and in the read API.
    pub const fn id(self) -> &'static str {
        match self {
            Self::MinimumElements => "minimum_elements",
            Self::Tr03183 => "tr_03183",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|profile| profile.id() == id)
    }
}

/// What a check is applied to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// The SBOM as a whole: met or not, so `total` is 1.
    Document,
    /// Every component the SBOM lists: `total` is their number.
    Component,
}

/// One data element, tested on a document or on each of its components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    /// The entity that created the SBOM is named.
    SbomAuthor,
    /// The creator of the SBOM has an email address or a web address.
    SbomAuthorContact,
    /// The date and time of the SBOM.
    SbomTimestamp,
    /// The tool that generated the SBOM is named.
    SbomToolName,
    /// The tool that generated the SBOM has a version.
    SbomToolVersion,
    /// The software lifecycle phase the SBOM was generated in (before build, build, after build).
    SbomGenerationContext,
    /// The SBOM says which version of the SBOM it is: the CycloneDX `version`, or the identifier
    /// that SPDX gives to each document (the minimum elements allow it).
    SbomVersion,
    /// The format version is not older than TR-03183-2 accepts.
    SbomFormatVersion,
    /// The SBOM says whether its dependency relations are complete.
    SbomDependencyCompleteness,
    /// The SBOM carries a digital signature. In no profile: see [`Check::profiles`].
    SbomSignature,
    ComponentVersion,
    /// The entity that produced the component is named.
    ComponentProducer,
    /// The producer of the component has an email address or a web address.
    ComponentCreatorContact,
    /// A package URL, CPE, SWID or similar identifier.
    ComponentIdentifier,
    /// A hash value with its algorithm.
    ComponentHash,
    /// A SHA-512 hash value.
    ComponentHashSha512,
    /// A licence, concluded or declared.
    ComponentLicense,
    /// A licence that is a valid SPDX licence expression.
    ComponentLicenseValid,
    /// The component appears in the dependency graph, on either side of a relation.
    ComponentDependencies,
    /// The component has its own entry in the dependency graph, even an empty one:
    /// TR-03183-2 asks for the dependencies of each component.
    ComponentDependencyEntry,
    /// The file name of the component.
    ComponentFilename,
    /// The `executable`, `archive` and `structured` properties of TR-03183-2.
    ComponentBsiProperties,
}

/// What a [`Check`] is called, applies to and is required by.
struct Definition {
    check: Check,
    id: &'static str,
    scope: Scope,
    profiles: &'static [Profile],
}

const fn define(
    check: Check,
    id: &'static str,
    scope: Scope,
    profiles: &'static [Profile],
) -> Definition {
    Definition {
        check,
        id,
        scope,
        profiles,
    }
}

const MINIMUM: &[Profile] = &[Profile::MinimumElements];
const TECHNICAL: &[Profile] = &[Profile::Tr03183];
const BOTH: &[Profile] = &[Profile::MinimumElements, Profile::Tr03183];
/// For [`Check::SbomSignature`]: the minimum elements ask for an author signature, but a
/// signature is usually detached from the document (a separate file or attestation), which
/// nanobom does not see, so a document without an embedded one is not judged.
const INFORMATIONAL: &[Profile] = &[];

/// Every check, in the order a report lists them. A new [`Check`] needs a line here: looking it
/// up otherwise panics, which the tests catch.
const DEFINITIONS: [Definition; 22] = {
    use Check::*;
    use Scope::{Component as C, Document as D};
    [
        define(SbomAuthor, "sbom_author", D, MINIMUM),
        define(SbomAuthorContact, "sbom_author_contact", D, TECHNICAL),
        define(SbomTimestamp, "sbom_timestamp", D, BOTH),
        define(SbomToolName, "sbom_tool_name", D, MINIMUM),
        define(SbomToolVersion, "sbom_tool_version", D, MINIMUM),
        define(SbomGenerationContext, "sbom_generation_context", D, MINIMUM),
        define(SbomVersion, "sbom_version", D, MINIMUM),
        define(SbomFormatVersion, "sbom_format_version", D, TECHNICAL),
        define(
            SbomDependencyCompleteness,
            "sbom_dependency_completeness",
            D,
            TECHNICAL,
        ),
        define(SbomSignature, "sbom_signature", D, INFORMATIONAL),
        define(ComponentVersion, "component_version", C, BOTH),
        define(ComponentProducer, "component_producer", C, MINIMUM),
        define(
            ComponentCreatorContact,
            "component_creator_contact",
            C,
            TECHNICAL,
        ),
        define(ComponentIdentifier, "component_identifier", C, MINIMUM),
        define(ComponentHash, "component_hash", C, MINIMUM),
        define(ComponentHashSha512, "component_hash_sha512", C, TECHNICAL),
        define(ComponentLicense, "component_license", C, BOTH),
        define(
            ComponentLicenseValid,
            "component_license_valid",
            C,
            TECHNICAL,
        ),
        define(ComponentDependencies, "component_dependencies", C, MINIMUM),
        define(
            ComponentDependencyEntry,
            "component_dependency_entry",
            C,
            TECHNICAL,
        ),
        define(ComponentFilename, "component_filename", C, TECHNICAL),
        define(
            ComponentBsiProperties,
            "component_bsi_properties",
            C,
            TECHNICAL,
        ),
    ]
};

impl Check {
    /// Every check, in the order a report lists them.
    pub fn all() -> impl Iterator<Item = Check> + Clone {
        DEFINITIONS.iter().map(|definition| definition.check)
    }

    fn definition(self) -> &'static Definition {
        DEFINITIONS
            .iter()
            .find(|definition| definition.check == self)
            .expect("every check has a definition")
    }

    /// The stable name of the check, as stored and returned by the APIs. The same as its
    /// serialized form.
    pub fn id(self) -> &'static str {
        self.definition().id
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::all().find(|check| check.id() == id)
    }

    pub fn scope(self) -> Scope {
        self.definition().scope
    }

    /// The profiles that require this check. None for [`Check::SbomSignature`], an
    /// informational check.
    pub fn profiles(self) -> &'static [Profile] {
        self.definition().profiles
    }
}

/// Collects the result of the checks while a parser reads a document.
#[derive(Debug, Default)]
pub struct Tally {
    components: u64,
    components_meeting: BTreeMap<Check, u64>,
    documents_meeting: BTreeMap<Check, bool>,
}

impl Tally {
    /// Records the outcome of a document check. A check never recorded counts as not met.
    pub fn document(&mut self, check: Check, met: bool) {
        debug_assert_eq!(check.scope(), Scope::Document);
        self.documents_meeting.insert(check, met);
    }

    /// Records a component and the component checks it meets.
    pub fn component(&mut self, met: impl IntoIterator<Item = Check>) {
        self.components += 1;
        for check in met {
            debug_assert_eq!(check.scope(), Scope::Component);
            *self.components_meeting.entry(check).or_default() += 1;
        }
    }

    pub fn finish(self) -> Report {
        let checks = Check::all()
            .map(|check| {
                let coverage = match check.scope() {
                    Scope::Document => Coverage {
                        met: u64::from(self.documents_meeting.get(&check) == Some(&true)),
                        total: 1,
                    },
                    Scope::Component => Coverage {
                        met: self.components_meeting.get(&check).copied().unwrap_or(0),
                        total: self.components,
                    },
                };
                (check.id().to_owned(), coverage)
            })
            .collect();
        Report {
            components: self.components,
            checks,
        }
    }
}

/// How many of the things a check applies to meet it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub met: u64,
    pub total: u64,
}

/// The counts of the checks of one upload, as stored with it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The components the SBOM lists, files and the operating system excluded, before the
    /// duplicates of the inventory are merged.
    pub components: u64,
    /// By [`Check::id`]. A key that no check has any more is ignored when reading.
    pub checks: BTreeMap<String, Coverage>,
}

impl Report {
    /// Reads the stored form; `None` when it is not a report, as when an upload predates the
    /// check (stored as `NULL`).
    pub fn from_stored(stored: Option<&str>) -> Option<Self> {
        serde_json::from_str(stored?).ok()
    }

    /// The stored form.
    pub fn to_stored(&self) -> String {
        serde_json::to_string(self).expect("a report is always serializable")
    }

    /// The checks with their profiles and the scores.
    pub fn assess(&self) -> Assessment {
        let checks: Vec<CheckResult> = Check::all()
            .map(|check| {
                let coverage = self
                    .checks
                    .get(check.id())
                    .copied()
                    .unwrap_or(Coverage { met: 0, total: 0 });
                CheckResult {
                    check,
                    scope: check.scope(),
                    profiles: check.profiles().to_vec(),
                    met: coverage.met,
                    total: coverage.total,
                }
            })
            .collect();
        let scores = Scores {
            minimum_elements: score(&checks, Profile::MinimumElements),
            tr_03183: score(&checks, Profile::Tr03183),
        };
        Assessment {
            components: self.components,
            scores,
            checks,
        }
    }
}

/// The mean coverage of the checks of `profile` that have something to test, from 0 to 100,
/// rounded down once. The mean is exact: coverages are added as fractions over a common
/// denominator, so that a score never rounds up to a threshold that it does not reach.
fn score(checks: &[CheckResult], profile: Profile) -> u8 {
    let counted: Vec<&CheckResult> = checks
        .iter()
        .filter(|result| result.profiles.contains(&profile) && result.total > 0)
        .collect();
    let count = counted.len() as u128;
    if count == 0 {
        return 0;
    }
    // Every total is 1 or the number of components, so the common denominator is small. The
    // checked operations keep a malformed stored report from overflowing: its score is 0.
    let denominator = counted.iter().try_fold(1_u128, |common, result| {
        let total = u128::from(result.total);
        common.checked_mul(total / gcd(common, total))
    });
    let Some(denominator) = denominator else {
        return 0;
    };
    let numerator = counted.iter().try_fold(0_u128, |sum, result| {
        let share = u128::from(result.met.min(result.total))
            .checked_mul(denominator / u128::from(result.total))?;
        sum.checked_add(share)
    });
    let percent = numerator
        .and_then(|numerator| numerator.checked_mul(100))
        .zip(denominator.checked_mul(count))
        .map_or(0, |(scaled, divisor)| scaled / divisor);
    u8::try_from(percent).unwrap_or(100)
}

fn gcd(a: u128, b: u128) -> u128 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// The outcome of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    #[serde(rename = "id")]
    pub check: Check,
    pub scope: Scope,
    /// The profiles that require the check; empty when it is informational.
    pub profiles: Vec<Profile>,
    pub met: u64,
    pub total: u64,
}

impl CheckResult {
    /// Whether every document or component meets the check. A component check with no
    /// component is not missing.
    pub fn is_fully_met(&self) -> bool {
        self.met >= self.total
    }
}

/// The score of each profile, from 0 to 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scores {
    pub minimum_elements: u8,
    pub tr_03183: u8,
}

/// The result of the checks on one upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    /// The components the SBOM lists, which component checks count.
    pub components: u64,
    pub scores: Scores,
    /// Every check, in the order of [`Check::all`].
    pub checks: Vec<CheckResult>,
}

impl Assessment {
    pub fn score(&self, profile: Profile) -> u8 {
        match profile {
            Profile::MinimumElements => self.scores.minimum_elements,
            Profile::Tr03183 => self.scores.tr_03183,
        }
    }

    /// The checks of `profile` that something fails, in the order of [`Check::all`].
    pub fn missing(&self, profile: Profile) -> impl Iterator<Item = &CheckResult> {
        self.checks.iter().filter(move |result| {
            result.profiles.contains(&profile) && result.total > 0 && !result.is_fully_met()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tally(documents: &[Check], components: &[&[Check]]) -> Report {
        let mut tally = Tally::default();
        for check in Check::all().filter(|check| check.scope() == Scope::Document) {
            tally.document(check, documents.contains(&check));
        }
        for met in components {
            tally.component(met.iter().copied());
        }
        tally.finish()
    }

    #[test]
    fn ids_are_the_serialized_names() {
        for check in Check::all() {
            assert_eq!(
                serde_json::to_value(check).unwrap(),
                serde_json::Value::String(check.id().to_owned())
            );
            assert_eq!(Check::from_id(check.id()), Some(check));
        }
        for profile in Profile::ALL {
            assert_eq!(
                serde_json::to_value(profile).unwrap(),
                serde_json::Value::String(profile.id().to_owned())
            );
            assert_eq!(Profile::from_id(profile.id()), Some(profile));
        }
    }

    #[test]
    fn every_check_is_in_the_list_once() {
        let mut ids: Vec<&str> = Check::all().map(Check::id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), Check::all().count());
    }

    #[test]
    fn document_checks_are_met_or_not() {
        let report = tally(&[Check::SbomAuthor], &[]);
        let assessment = report.assess();
        let author = &assessment.checks[0];
        assert_eq!((author.met, author.total), (1, 1));
        let timestamp = &assessment.checks[2];
        assert_eq!((timestamp.met, timestamp.total), (0, 1));
    }

    #[test]
    fn component_checks_count_the_components_that_meet_them() {
        let report = tally(
            &[],
            &[
                &[Check::ComponentVersion, Check::ComponentHash],
                &[Check::ComponentVersion],
                &[],
            ],
        );
        assert_eq!(report.components, 3);
        assert_eq!(
            report.checks["component_version"],
            Coverage { met: 2, total: 3 }
        );
        assert_eq!(
            report.checks["component_hash"],
            Coverage { met: 1, total: 3 }
        );
        assert_eq!(
            report.checks["component_filename"],
            Coverage { met: 0, total: 3 }
        );
    }

    #[test]
    fn the_score_is_the_mean_coverage_of_the_profile() {
        // Minimum elements: 6 document checks (author, tool name, tool version, generation
        // context, timestamp, version) and 6 component checks (version, producer,
        // identifier, hash, licence, dependencies). All document checks met and no component
        // check met: six checks at 100 and six at 0.
        let all_documents: Vec<Check> = Check::all()
            .filter(|check| check.scope() == Scope::Document)
            .collect();
        let none = tally(&all_documents, &[&[]]).assess();
        let minimum_checks = Check::all()
            .filter(|check| check.profiles().contains(&Profile::MinimumElements))
            .count();
        assert_eq!(minimum_checks, 12);
        assert_eq!(none.scores.minimum_elements, 50);
        let every: Vec<Check> = Check::all()
            .filter(|check| check.scope() == Scope::Component)
            .collect();
        let full = tally(&all_documents, &[&every, &every]).assess();
        assert_eq!(full.scores.minimum_elements, 100);
        assert_eq!(full.scores.tr_03183, 100);
    }

    #[test]
    fn an_empty_sbom_is_judged_on_its_document_checks_only() {
        let report = tally(&[Check::SbomAuthor, Check::SbomTimestamp], &[]);
        let assessment = report.assess();
        // Minimum elements with documents: author, tool name, tool version, generation
        // context, timestamp, version. Two of six are met.
        assert_eq!(assessment.scores.minimum_elements, 33);
        assert_eq!(assessment.components, 0);
        assert!(
            assessment
                .missing(Profile::MinimumElements)
                .all(|result| result.scope == Scope::Document)
        );
    }

    #[test]
    fn partial_coverage_rounds_down() {
        let report = tally(&[], &[&[Check::ComponentVersion], &[], &[]]);
        let version = report.assess().checks[10].clone();
        assert_eq!((version.met, version.total), (1, 3));
        // One check at 33.33 %, the others at 0 %.
        assert_eq!(report.assess().scores.minimum_elements, 2);
    }

    #[test]
    fn the_mean_is_exact_before_it_is_rounded() {
        // Two of the six document checks are met. Of the six component checks, one is met by
        // one component of three and one by two of three: they add up to exactly one. The
        // mean of the twelve checks is 3 / 12, exactly 25 %. A coverage cut to hundredths of a
        // percent before the sum would give 24.
        let report = tally(
            &[Check::SbomAuthor, Check::SbomTimestamp],
            &[
                &[Check::ComponentVersion, Check::ComponentProducer],
                &[Check::ComponentProducer],
                &[],
            ],
        );
        assert_eq!(report.assess().scores.minimum_elements, 25);
        // Two of three is 66.66 %, never rounded up to 67.
        let report = tally(
            &[],
            &[&[Check::ComponentVersion], &[Check::ComponentVersion], &[]],
        );
        assert_eq!(report.assess().scores.minimum_elements, 5);
    }

    #[test]
    fn a_corrupt_report_never_overflows_the_score() {
        // Two huge coprime totals, both fully met: the sum of the shares does not fit.
        let huge = u64::MAX;
        let stored = format!(
            r#"{{"components": {huge}, "checks": {{
                "component_version": {{"met": {huge}, "total": {huge}}},
                "component_producer": {{"met": {met}, "total": {total}}}}}}}"#,
            met = huge - 1,
            total = huge - 1,
        );
        let assessment = Report::from_stored(Some(&stored)).unwrap().assess();
        assert!(assessment.scores.minimum_elements <= 100);
    }

    #[test]
    fn the_stored_form_round_trips_and_ignores_unknown_checks() {
        let report = tally(&[Check::SbomAuthor], &[&[Check::ComponentVersion]]);
        let stored = report.to_stored();
        assert_eq!(Report::from_stored(Some(&stored)), Some(report));
        let future = r#"{"components": 1, "checks": {"sbom_author": {"met": 1, "total": 1},
            "a_future_check": {"met": 0, "total": 1}}}"#;
        let assessment = Report::from_stored(Some(future)).unwrap().assess();
        assert_eq!(assessment.checks.len(), Check::all().count());
        assert_eq!(assessment.checks[0].met, 1);
        assert_eq!(Report::from_stored(None), None);
        assert_eq!(Report::from_stored(Some("not json")), None);
    }

    #[test]
    fn the_signature_is_in_no_profile() {
        assert!(Check::SbomSignature.profiles().is_empty());
        let report = tally(&[], &[]);
        assert!(
            report
                .assess()
                .missing(Profile::MinimumElements)
                .all(|result| result.check != Check::SbomSignature)
        );
    }
}
