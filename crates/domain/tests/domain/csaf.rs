//! CSAF: exporting a project version's findings as a CSAF 2.0 document with the VEX profile.

use chrono::{DateTime, FixedOffset};
use nanobom_domain::{
    Error, Problem,
    access::{Actor, Role},
    csaf::{self, Publisher},
    csaf_provider, csaf_publisher,
    findings::{self, Justification},
    memberships, organizations, projects, public_pages, testing,
    users::{self, NewUser},
};
use nanobom_entity::{
    finding_events, findings as findings_entity, project_versions, vulnerabilities,
};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
};
use serde_json::{Value, json};

use crate::{csaf_mandatory, json_schema::Validator};

const SCHEMA: &str = include_str!("../fixtures/csaf/csaf_json_schema.json");
const PROVIDER_SCHEMA: &str = include_str!("../fixtures/csaf/provider_json_schema.json");

/// A reason only members may read.
const REASON: &str = "internal note: ticket SEC-4242";

struct Fixture {
    database: DatabaseConnection,
    owner: Actor,
    stranger: Actor,
    project: i64,
    version: i64,
}

fn time(value: &str) -> DateTime<FixedOffset> {
    DateTime::parse_from_rfc3339(value).unwrap()
}

fn publisher() -> Publisher {
    Publisher {
        name: "Example Software".to_owned(),
        namespace: "https://nanobom.example.com".to_owned(),
    }
}

async fn user(database: &DatabaseConnection, username: &str) -> Actor {
    let user = users::create(
        database,
        NewUser {
            username: username.to_owned(),
            ..NewUser::default()
        },
        false,
    )
    .await
    .unwrap();
    Actor::from_user(&user)
}

impl Fixture {
    /// A project "Web shop" whose unnamed version was created on 10 January 2026.
    async fn new() -> Self {
        let database = testing::database().await;
        let owner = user(&database, "owner").await;
        let stranger = user(&database, "stranger").await;
        let organization = organizations::create(&database, &owner, "acme", "Acme")
            .await
            .unwrap()
            .id;
        organizations::create(&database, &stranger, "globex", "Globex")
            .await
            .unwrap();
        let project = projects::create(&database, &owner, organization, "web", "Web shop")
            .await
            .unwrap()
            .id;
        let version = testing::latest_version(&database, project).await;
        let mut model: project_versions::ActiveModel =
            project_versions::Entity::find_by_id(version)
                .one(&database)
                .await
                .unwrap()
                .unwrap()
                .into();
        model.created_at = Set(time("2026-01-10T08:00:00Z"));
        model.update(&database).await.unwrap();
        Self {
            database,
            owner,
            stranger,
            project,
            version,
        }
    }

    /// Stores a vulnerability with aliases and, if given, a CVSS vector of that version.
    async fn vulnerability(&self, id: &str, aliases: &[&str], cvss: Option<(&str, &str, f64)>) {
        if vulnerabilities::Entity::find_by_id(id)
            .one(&self.database)
            .await
            .unwrap()
            .is_some()
        {
            return;
        }
        vulnerabilities::ActiveModel {
            id: Set(id.to_owned()),
            modified: Set(time("2026-01-05T00:00:00Z")),
            published: Set(Some(time("2026-01-02T00:00:00Z"))),
            summary: Set(Some(format!("Summary of {id}"))),
            aliases: Set(serde_json::to_string(aliases).unwrap()),
            severity: Set("high".to_owned()),
            cvss_score: Set(cvss.map(|(_, _, score)| score)),
            cvss_version: Set(cvss.map(|(version, _, _)| version.to_owned())),
            cvss_vector: Set(cvss.map(|(_, vector, _)| vector.to_owned())),
            record: Set("{}".to_owned()),
            fetched_at: Set(time("2026-01-05T00:00:00Z")),
            ..Default::default()
        }
        .insert(&self.database)
        .await
        .unwrap();
    }

    /// An open finding of `id` on `purl` in `version`, first seen at `seen`, with an `opened`
    /// event at that time.
    async fn finding_in(&self, version: i64, purl: &str, id: &str, seen: &str) -> i64 {
        self.vulnerability(id, &[], None).await;
        let finding = findings_entity::ActiveModel {
            project_id: Set(self.project),
            version_id: Set(Some(version)),
            purl: Set(purl.to_owned()),
            ecosystem: Set("npm".to_owned()),
            vulnerability_id: Set(id.to_owned()),
            status: Set("open".to_owned()),
            severity: Set("high".to_owned()),
            first_seen_at: Set(time(seen)),
            last_seen_at: Set(time(seen)),
            ..Default::default()
        }
        .insert(&self.database)
        .await
        .unwrap()
        .id;
        self.event(finding, "opened", seen).await;
        finding
    }

    async fn finding(&self, purl: &str, id: &str) -> i64 {
        self.finding_in(self.version, purl, id, "2026-01-10T08:05:00Z")
            .await
    }

    async fn event(&self, finding: i64, kind: &str, at: &str) {
        self.justified_event(finding, kind, at, None).await;
    }

    async fn justified_event(
        &self,
        finding: i64,
        kind: &str,
        at: &str,
        justification: Option<Justification>,
    ) {
        finding_events::ActiveModel {
            finding_id: Set(finding),
            created_at: Set(time(at)),
            kind: Set(kind.to_owned()),
            justification: Set(justification.map(|value| value.as_str().to_owned())),
            ..Default::default()
        }
        .insert(&self.database)
        .await
        .unwrap();
    }

    async fn fix(&self, finding: i64, at: &str) {
        let mut model: findings_entity::ActiveModel = findings_entity::Entity::find_by_id(finding)
            .one(&self.database)
            .await
            .unwrap()
            .unwrap()
            .into();
        model.status = Set("fixed".to_owned());
        model.fixed_at = Set(Some(time(at)));
        model.update(&self.database).await.unwrap();
        self.event(finding, "fixed", at).await;
    }

    async fn ignore(&self, finding: i64, justification: Option<Justification>) {
        findings::ignore(
            &self.database,
            &self.owner,
            finding,
            REASON,
            justification,
            None,
        )
        .await
        .unwrap();
    }

    /// The members' export of a version (`None`: the latest), as JSON.
    async fn export(&self, version: Option<&str>) -> Value {
        let document = csaf::export(
            &self.database,
            &self.owner,
            "acme",
            "web",
            version,
            &publisher(),
        )
        .await
        .unwrap();
        serde_json::to_value(document).unwrap()
    }
}

/// Fails with every schema error and every failed mandatory test of `document`.
fn assert_valid(document: &Value) {
    let mut errors = Validator::new(&[SCHEMA]).errors(document);
    errors.extend(csaf_mandatory::errors(document));
    assert!(errors.is_empty(), "{errors:#?}\n{document:#}");
}

/// The vulnerability item whose `cve`, or first identifier, is `id`.
fn vulnerability<'a>(document: &'a Value, id: &str) -> &'a Value {
    document["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["cve"] == id || item["ids"][0]["text"] == id)
        .unwrap_or_else(|| panic!("{id} is exported"))
}

/// The relationship product of a component in the version.
fn product(purl: &str) -> String {
    format!("version:{purl}")
}

#[tokio::test]
async fn each_status_maps_to_a_vex_product_status() {
    let fixture = Fixture::new().await;
    fixture.finding("pkg:npm/open@1.0.0", "CVE-2026-0001").await;
    let fixed = fixture
        .finding("pkg:npm/fixed@1.0.0", "CVE-2026-0002")
        .await;
    fixture.fix(fixed, "2026-01-12T09:00:00Z").await;
    let reachable = fixture
        .finding("pkg:npm/reach@1.0.0", "CVE-2026-0003")
        .await;
    fixture
        .ignore(reachable, Some(Justification::CodeNotReachable))
        .await;
    let wrong = fixture
        .finding("pkg:npm/wrong@1.0.0", "CVE-2026-0004")
        .await;
    fixture
        .ignore(wrong, Some(Justification::FalsePositive))
        .await;
    let accepted = fixture.finding("pkg:npm/risk@1.0.0", "CVE-2026-0005").await;
    fixture.ignore(accepted, None).await;
    let configured = fixture
        .finding("pkg:npm/configured@1.0.0", "GHSA-aaaa-bbbb-cccc")
        .await;
    fixture
        .ignore(configured, Some(Justification::RequiresConfiguration))
        .await;

    let document = fixture.export(None).await;
    assert_valid(&document);
    assert_eq!(document["document"]["category"], "csaf_vex");
    assert_eq!(document["document"]["csaf_version"], "2.0");

    let status = |id: &str| vulnerability(&document, id)["product_status"].clone();
    assert_eq!(
        status("CVE-2026-0001"),
        json!({ "under_investigation": [product("pkg:npm/open@1.0.0")] })
    );
    assert_eq!(
        status("CVE-2026-0002"),
        json!({ "fixed": [product("pkg:npm/fixed@1.0.0")] })
    );
    // An ignore without a justification is no statement that the product is not affected.
    assert_eq!(
        status("CVE-2026-0005"),
        json!({ "under_investigation": [product("pkg:npm/risk@1.0.0")] })
    );
    for (id, purl, flag) in [
        (
            "CVE-2026-0003",
            "pkg:npm/reach@1.0.0",
            "vulnerable_code_not_in_execute_path",
        ),
        (
            "CVE-2026-0004",
            "pkg:npm/wrong@1.0.0",
            "vulnerable_code_not_present",
        ),
        (
            "GHSA-aaaa-bbbb-cccc",
            "pkg:npm/configured@1.0.0",
            "vulnerable_code_cannot_be_controlled_by_adversary",
        ),
    ] {
        let item = vulnerability(&document, id);
        assert_eq!(
            item["product_status"],
            json!({ "known_not_affected": [product(purl)] })
        );
        assert_eq!(
            item["flags"],
            json!([{ "label": flag, "product_ids": [product(purl)] }])
        );
        // The impact statement keeps the CycloneDX justification, and members read the reason.
        let threat = &item["threats"][0];
        assert_eq!(threat["category"], "impact");
        assert_eq!(threat["product_ids"], json!([product(purl)]));
        let details = threat["details"].as_str().unwrap();
        assert!(details.contains(REASON), "{details}");
    }
    let details = vulnerability(&document, "CVE-2026-0003")["threats"][0]["details"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(details.contains("code_not_reachable"), "{details}");
    // The accepted risk carries its reason too, for members.
    let accepted = vulnerability(&document, "CVE-2026-0005");
    assert!(
        accepted["threats"][0]["details"]
            .as_str()
            .unwrap()
            .contains(REASON)
    );
    assert!(accepted.get("flags").is_none());

    // Every vulnerability is identified, described and linked.
    let item = vulnerability(&document, "GHSA-aaaa-bbbb-cccc");
    assert!(item.get("cve").is_none());
    assert_eq!(
        item["ids"],
        json!([{ "system_name": "GHSA", "text": "GHSA-aaaa-bbbb-cccc" }])
    );
    assert_eq!(
        item["notes"],
        json!([{ "category": "summary", "text": "Summary of GHSA-aaaa-bbbb-cccc" }])
    );
    assert_eq!(
        item["references"][0]["url"],
        "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
    );
    assert_eq!(item["release_date"], "2026-01-02T00:00:00Z");
}

#[tokio::test]
async fn the_product_tree_names_the_version_and_its_components() {
    let fixture = Fixture::new().await;
    fixture
        .finding("pkg:npm/lodash@4.17.20", "CVE-2026-0001")
        .await;
    fixture.finding("not a package URL", "CVE-2026-0002").await;

    let document = fixture.export(None).await;
    assert_valid(&document);
    let tree = &document["product_tree"];
    assert_eq!(
        tree["full_product_names"][0],
        json!({ "name": "Web shop", "product_id": "version" })
    );
    assert_eq!(
        tree["full_product_names"][1],
        json!({ "name": "not a package URL", "product_id": "not a package URL" })
    );
    assert_eq!(
        tree["full_product_names"][2],
        json!({
            "name": "lodash 4.17.20",
            "product_id": "pkg:npm/lodash@4.17.20",
            "product_identification_helper": { "purl": "pkg:npm/lodash@4.17.20" },
        })
    );
    assert_eq!(
        tree["relationships"][1],
        json!({
            "category": "default_component_of",
            "full_product_name": {
                "name": "lodash 4.17.20 as a component of Web shop",
                "product_id": "version:pkg:npm/lodash@4.17.20",
                "product_identification_helper": { "purl": "pkg:npm/lodash@4.17.20" },
            },
            "product_reference": "pkg:npm/lodash@4.17.20",
            "relates_to_product_reference": "version",
        })
    );
}

#[tokio::test]
async fn findings_of_one_cve_share_one_vulnerability() {
    let fixture = Fixture::new().await;
    fixture
        .vulnerability(
            "GHSA-1111-2222-3333",
            &["CVE-2026-0009", "CVE-2026-0007"],
            None,
        )
        .await;
    fixture.vulnerability("CVE-2026-0007", &[], None).await;
    // The same CVE, through an advisory on one component and itself on another.
    fixture
        .finding("pkg:npm/left@1.0.0", "GHSA-1111-2222-3333")
        .await;
    fixture
        .finding("pkg:npm/right@1.0.0", "CVE-2026-0007")
        .await;
    // Two findings about the same component: open wins over not affected.
    let ignored = fixture.finding("pkg:npm/left@1.0.0", "CVE-2026-0007").await;
    fixture
        .ignore(ignored, Some(Justification::CodeNotPresent))
        .await;

    let document = fixture.export(None).await;
    assert_valid(&document);
    let items = document["vulnerabilities"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{document:#}");
    let item = &items[0];
    // The smallest CVE identifies the item; the other identifiers are listed.
    assert_eq!(item["cve"], "CVE-2026-0007");
    assert_eq!(
        item["ids"],
        json!([
            { "system_name": "CVE", "text": "CVE-2026-0009" },
            { "system_name": "GHSA", "text": "GHSA-1111-2222-3333" },
        ])
    );
    assert_eq!(
        item["product_status"],
        json!({
            "under_investigation": [product("pkg:npm/left@1.0.0"), product("pkg:npm/right@1.0.0")],
        })
    );
    assert!(item.get("flags").is_none());
}

#[tokio::test]
async fn cvss_2_and_3_scores_are_given_per_product() {
    let fixture = Fixture::new().await;
    fixture
        .vulnerability(
            "CVE-2026-0001",
            &[],
            Some(("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5)),
        )
        .await;
    fixture
        .vulnerability(
            "CVE-2026-0002",
            &[],
            Some(("2.0", "AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5)),
        )
        .await;
    // CSAF 2.0 has no field for CVSS 4.0.
    fixture
        .vulnerability(
            "CVE-2026-0003",
            &[],
            Some((
                "4.0",
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                9.3,
            )),
        )
        .await;
    for id in ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"] {
        fixture.finding("pkg:npm/lodash@4.17.20", id).await;
    }

    let document = fixture.export(None).await;
    assert_valid(&document);
    let products = json!([product("pkg:npm/lodash@4.17.20")]);
    assert_eq!(
        vulnerability(&document, "CVE-2026-0001")["scores"],
        json!([{
            "cvss_v3": {
                "version": "3.1",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "baseScore": 7.5,
                "baseSeverity": "HIGH",
            },
            "products": products,
        }])
    );
    assert_eq!(
        vulnerability(&document, "CVE-2026-0002")["scores"],
        json!([{
            "cvss_v2": {
                "version": "2.0",
                "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
                "baseScore": 7.5,
            },
            "products": products,
        }])
    );
    assert!(
        vulnerability(&document, "CVE-2026-0003")
            .get("scores")
            .is_none()
    );
}

#[tokio::test]
async fn one_score_per_product_and_cvss_version() {
    let fixture = Fixture::new().await;
    fixture
        .vulnerability(
            "GHSA-1111-2222-3333",
            &["CVE-2026-0011"],
            Some(("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3)),
        )
        .await;
    fixture
        .vulnerability(
            "CVE-2026-0011",
            &[],
            Some(("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)),
        )
        .await;
    // Both records of the CVE score the first component; only the advisory scores the second.
    fixture
        .finding("pkg:npm/a@1.0.0", "GHSA-1111-2222-3333")
        .await;
    fixture.finding("pkg:npm/a@1.0.0", "CVE-2026-0011").await;
    fixture
        .finding("pkg:npm/b@1.0.0", "GHSA-1111-2222-3333")
        .await;

    let document = fixture.export(None).await;
    assert_valid(&document);
    let scores = &vulnerability(&document, "CVE-2026-0011")["scores"];
    assert_eq!(scores.as_array().unwrap().len(), 2, "{scores:#}");
    assert_eq!(scores[0]["cvss_v3"]["baseScore"], 9.8);
    assert_eq!(scores[0]["products"], json!([product("pkg:npm/a@1.0.0")]));
    assert_eq!(scores[1]["cvss_v3"]["baseScore"], 5.3);
    assert_eq!(scores[1]["products"], json!([product("pkg:npm/b@1.0.0")]));
}

#[tokio::test]
async fn tracking_has_one_revision_per_day_with_changes() {
    let fixture = Fixture::new().await;
    let first = fixture.finding("pkg:npm/a@1.0.0", "CVE-2026-0001").await;
    let second = fixture.finding("pkg:npm/b@1.0.0", "CVE-2026-0002").await;
    fixture.fix(first, "2026-02-03T10:00:00Z").await;
    fixture
        .event(second, "ignored", "2026-02-03T15:30:00Z")
        .await;

    let document = fixture.export(None).await;
    assert_valid(&document);
    let tracking = &document["document"]["tracking"];
    assert_eq!(
        tracking["id"],
        format!("NANOBOM-{}-{}", fixture.project, fixture.version)
    );
    assert_eq!(tracking["status"], "interim");
    assert_eq!(tracking["version"], "2");
    // The first revision is the initial release, dated like its latest change.
    assert_eq!(tracking["initial_release_date"], "2026-01-10T08:05:00Z");
    assert_eq!(tracking["current_release_date"], "2026-02-03T15:30:00Z");
    assert_eq!(
        tracking["revision_history"],
        json!([
            {
                "date": "2026-01-10T08:05:00Z",
                "number": "1",
                "summary": "Initial release. Findings: 2 opened.",
            },
            {
                "date": "2026-02-03T15:30:00Z",
                "number": "2",
                "summary": "Findings: 1 fixed, 1 ignored.",
            },
        ])
    );
    assert_eq!(tracking["generator"]["engine"]["name"], "nanobom");
    assert_eq!(
        tracking["generator"]["engine"]["version"],
        env!("CARGO_PKG_VERSION")
    );

    // Nothing in the document depends on when it is exported: the bytes stay the same.
    let mut exports = Vec::new();
    for _ in 0..2 {
        let document = csaf::export(
            &fixture.database,
            &fixture.owner,
            "acme",
            "web",
            None,
            &publisher(),
        )
        .await
        .unwrap();
        exports.push(serde_json::to_string(&document).unwrap());
    }
    assert_eq!(exports[0], exports[1]);
}

#[tokio::test]
async fn an_inactive_version_is_final() {
    let fixture = Fixture::new().await;
    let version = project_versions::ActiveModel {
        project_id: Set(fixture.project),
        name: Set("1.0".to_owned()),
        latest: Set(false),
        active: Set(false),
        created_at: Set(time("2026-03-01T12:00:00Z")),
        dependencies_partial: Set(false),
        ..Default::default()
    }
    .insert(&fixture.database)
    .await
    .unwrap()
    .id;
    fixture
        .finding_in(
            version,
            "pkg:npm/a@1.0.0",
            "CVE-2026-0001",
            "2026-03-02T00:00:00Z",
        )
        .await;

    let document = fixture.export(Some("1.0")).await;
    assert_valid(&document);
    assert_eq!(document["document"]["tracking"]["status"], "final");
    assert_eq!(
        document["document"]["title"],
        "Vulnerability status of Web shop 1.0"
    );
    assert_eq!(
        document["product_tree"]["full_product_names"][0]["name"],
        "Web shop 1.0"
    );
    // Created on one day, its finding seen on the next: two revisions.
    let tracking = &document["document"]["tracking"];
    assert_eq!(tracking["initial_release_date"], "2026-03-01T12:00:00Z");
    assert_eq!(tracking["current_release_date"], "2026-03-02T00:00:00Z");
    assert_eq!(
        tracking["revision_history"][1]["summary"],
        "Findings: 1 opened."
    );
}

#[tokio::test]
async fn no_revision_is_older_than_the_version() {
    let fixture = Fixture::new().await;
    let version = project_versions::ActiveModel {
        project_id: Set(fixture.project),
        name: Set("2.0".to_owned()),
        latest: Set(false),
        active: Set(true),
        created_at: Set(time("2026-03-01T12:00:00Z")),
        dependencies_partial: Set(false),
        ..Default::default()
    }
    .insert(&fixture.database)
    .await
    .unwrap()
    .id;
    // A finding inherited from an older version keeps its first sight, not its events.
    let finding = fixture
        .finding_in(
            version,
            "pkg:npm/a@1.0.0",
            "CVE-2026-0001",
            "2026-01-15T00:00:00Z",
        )
        .await;
    finding_events::Entity::delete_many()
        .filter(finding_events::Column::FindingId.eq(finding))
        .exec(&fixture.database)
        .await
        .unwrap();
    fixture
        .event(finding, "inherited", "2026-03-01T12:00:00Z")
        .await;

    let document = fixture.export(Some("2.0")).await;
    assert_valid(&document);
    let tracking = &document["document"]["tracking"];
    assert_eq!(tracking["initial_release_date"], "2026-03-01T12:00:00Z");
    assert_eq!(
        tracking["revision_history"],
        json!([{
            "date": "2026-03-01T12:00:00Z",
            "number": "1",
            "summary": "Initial release. Findings: 1 inherited.",
        }])
    );
}

#[tokio::test]
async fn public_summaries_use_the_justification_of_each_event() {
    let fixture = Fixture::new().await;
    let finding = fixture.finding("pkg:npm/a@1.0.0", "CVE-2026-0001").await;
    let justified = Some(Justification::CodeNotReachable);
    for (kind, at, justification) in [
        ("ignored", "2026-01-11T09:00:00Z", None),
        ("restored", "2026-01-12T09:00:00Z", None),
        ("ignored", "2026-01-13T09:00:00Z", justified),
        ("restored", "2026-01-14T09:00:00Z", None),
        ("ignored", "2026-01-15T09:00:00Z", None),
        ("ignore_expired", "2026-01-16T09:00:00Z", None),
        ("fixed", "2026-01-17T09:00:00Z", None),
    ] {
        fixture
            .justified_event(finding, kind, at, justification)
            .await;
    }
    // Two copies of ignored findings, only the second with a justification.
    for (purl, id, restored, justification) in [
        ("pkg:npm/b@1.0.0", "CVE-2026-0002", "2026-01-18", None),
        ("pkg:npm/c@1.0.0", "CVE-2026-0003", "2026-01-19", justified),
    ] {
        let copy = fixture.finding(purl, id).await;
        finding_events::Entity::delete_many()
            .filter(finding_events::Column::FindingId.eq(copy))
            .exec(&fixture.database)
            .await
            .unwrap();
        fixture
            .justified_event(copy, "inherited", "2026-01-10T08:05:00Z", justification)
            .await;
        fixture
            .event(copy, "restored", &format!("{restored}T09:00:00Z"))
            .await;
    }
    let key = public_pages::enable(&fixture.database, &fixture.owner, fixture.project)
        .await
        .unwrap();
    let summaries = |document: &Value| -> Vec<String> {
        document["document"]["tracking"]["revision_history"]
            .as_array()
            .unwrap()
            .iter()
            .map(|revision| revision["summary"].as_str().unwrap().to_owned())
            .collect()
    };

    let document = public_pages::csaf(&fixture.database, &key, None, &publisher())
        .await
        .unwrap();
    assert_eq!(
        summaries(&serde_json::to_value(document).unwrap()),
        [
            "Initial release. Findings: 1 opened, 2 inherited.",
            "Findings changed.",
            "Findings changed.",
            "Findings: 1 ignored.",
            "Findings: 1 opened.",
            "Findings changed.",
            "Findings changed.",
            "Findings: 1 fixed.",
            "Findings changed.",
            "Findings: 1 opened.",
        ]
    );
    assert_eq!(
        summaries(&fixture.export(None).await)[1..4],
        [
            "Findings: 1 ignored.",
            "Findings: 1 opened.",
            "Findings: 1 ignored.",
        ]
    );
}

#[tokio::test]
async fn a_version_without_findings_is_a_base_document() {
    let fixture = Fixture::new().await;

    let document = fixture.export(None).await;
    assert_valid(&document);
    assert_eq!(document["document"]["category"], "csaf_base");
    assert!(document.get("vulnerabilities").is_none());
    assert_eq!(
        document["document"]["tracking"]["revision_history"],
        json!([{
            "date": "2026-01-10T08:00:00Z",
            "number": "1",
            "summary": "Initial release.",
        }])
    );
}

#[tokio::test]
async fn the_publisher_comes_from_the_caller() {
    let fixture = Fixture::new().await;
    fixture.finding("pkg:npm/a@1.0.0", "CVE-2026-0001").await;

    let document = fixture.export(None).await;
    assert_eq!(
        document["document"]["publisher"],
        json!({
            "category": "vendor",
            "name": "Example Software",
            "namespace": "https://nanobom.example.com",
        })
    );
    // Members' documents carry no TLP label: the organization decides whom to give them to.
    assert!(document["document"].get("distribution").is_none());
}

#[tokio::test]
async fn others_cannot_export() {
    let fixture = Fixture::new().await;
    let result = csaf::export(
        &fixture.database,
        &fixture.stranger,
        "acme",
        "web",
        None,
        &publisher(),
    )
    .await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
    let result = csaf::export(
        &fixture.database,
        &fixture.owner,
        "acme",
        "web",
        Some("unknown"),
        &publisher(),
    )
    .await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
}

#[tokio::test]
async fn the_public_document_is_tlp_white_without_reasons() {
    let fixture = Fixture::new().await;
    let reachable = fixture
        .finding("pkg:npm/reach@1.0.0", "CVE-2026-0003")
        .await;
    fixture
        .ignore(reachable, Some(Justification::CodeNotReachable))
        .await;
    let accepted = fixture.finding("pkg:npm/risk@1.0.0", "CVE-2026-0005").await;
    fixture.ignore(accepted, None).await;
    let key = public_pages::enable(&fixture.database, &fixture.owner, fixture.project)
        .await
        .unwrap();

    let document = public_pages::csaf(&fixture.database, &key, None, &publisher())
        .await
        .unwrap();
    let document = serde_json::to_value(document).unwrap();
    assert_valid(&document);
    let text = document.to_string();
    assert!(!text.contains(REASON), "{text}");
    assert!(!text.contains("acme"), "{text}");
    assert_eq!(
        document["document"]["distribution"],
        json!({ "tlp": { "label": "WHITE", "url": "https://www.first.org/tlp/" } })
    );
    assert!(
        document["document"]["tracking"]["generator"]["engine"]
            .get("version")
            .is_none()
    );
    // The impact statement remains, without the reason; the accepted risk says nothing more.
    let item = vulnerability(&document, "CVE-2026-0003");
    assert!(
        item["threats"][0]["details"]
            .as_str()
            .unwrap()
            .contains("code_not_reachable")
    );
    assert!(
        vulnerability(&document, "CVE-2026-0005")
            .get("threats")
            .is_none()
    );
    // Same tracking as the members' export, but the ignore without a justification, shown
    // as under investigation, is not counted as ignored.
    let members = fixture.export(None).await;
    assert_eq!(
        document["document"]["tracking"]["id"],
        members["document"]["tracking"]["id"]
    );
    assert_eq!(
        members["document"]["tracking"]["revision_history"][1]["summary"],
        "Findings: 2 ignored."
    );
    assert_eq!(
        document["document"]["tracking"]["revision_history"][1]["summary"],
        "Findings: 1 ignored."
    );

    let result = public_pages::csaf(
        &fixture.database,
        "0".repeat(32).as_str(),
        None,
        &publisher(),
    )
    .await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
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

#[tokio::test]
async fn the_end_of_support_is_a_note() {
    let fixture = Fixture::new().await;
    fixture.finding("pkg:npm/a@1.0.0", "CVE-2026-0001").await;
    let mut model: project_versions::ActiveModel =
        project_versions::Entity::find_by_id(fixture.version)
            .one(&fixture.database)
            .await
            .unwrap()
            .unwrap()
            .into();
    model.support_ends_on = Set(Some(chrono::NaiveDate::from_ymd_opt(2027, 6, 30).unwrap()));
    model.update(&fixture.database).await.unwrap();

    let document = fixture.export(None).await;
    assert_valid(&document);
    let notes = document["document"]["notes"].as_array().unwrap();
    assert_eq!(
        notes.last().unwrap(),
        &json!({
            "category": "general",
            "text": "The last day of support of Web shop is 2027-06-30.",
        })
    );
}

#[tokio::test]
async fn listing_belongs_to_the_public_page() {
    let fixture = Fixture::new().await;
    let database = &fixture.database;
    let instance = publisher();
    let listed = || public_pages::csaf_listed(database, &fixture.owner, fixture.project, &instance);

    // A page that is off cannot be listed.
    let result = public_pages::set_csaf_listed(
        database,
        &fixture.owner,
        fixture.project,
        true,
        &publisher(),
    )
    .await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
    public_pages::enable(database, &fixture.owner, fixture.project)
        .await
        .unwrap();
    assert!(!listed().await.unwrap());
    assert!(!csaf_provider::active(database, &publisher()).await.unwrap());

    let result = public_pages::set_csaf_listed(
        database,
        &fixture.stranger,
        fixture.project,
        true,
        &publisher(),
    )
    .await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
    public_pages::set_csaf_listed(
        database,
        &fixture.owner,
        fixture.project,
        true,
        &publisher(),
    )
    .await
    .unwrap();
    assert!(listed().await.unwrap());
    assert!(csaf_provider::active(database, &publisher()).await.unwrap());

    // Turning the page off ends the listing; turning it on again does not restore it.
    public_pages::disable(database, &fixture.owner, fixture.project)
        .await
        .unwrap();
    assert!(!csaf_provider::active(database, &publisher()).await.unwrap());
    public_pages::enable(database, &fixture.owner, fixture.project)
        .await
        .unwrap();
    assert!(!listed().await.unwrap());
}

fn globex_publisher(namespace: &str) -> Publisher {
    Publisher {
        name: " Globex Security ".to_owned(),
        namespace: namespace.to_owned(),
    }
}

#[tokio::test]
async fn an_organization_can_name_its_own_publisher() {
    let fixture = Fixture::new().await;
    let database = &fixture.database;
    let acme = organizations::find(database, &fixture.owner, "acme")
        .await
        .unwrap()
        .id;
    let own = || csaf_publisher::find(database, &fixture.owner, acme);
    assert_eq!(own().await.unwrap(), None);

    let globex = globex_publisher(" https://www.globex.example/ ");
    csaf_publisher::set(database, &fixture.owner, acme, Some(&globex), &publisher())
        .await
        .unwrap();
    let stored = Publisher {
        name: "Globex Security".to_owned(),
        namespace: "https://www.globex.example".to_owned(),
    };
    assert_eq!(own().await.unwrap(), Some(stored));
    let expected = json!({
        "category": "vendor",
        "name": "Globex Security",
        "namespace": "https://www.globex.example",
    });
    let document = fixture.export(None).await;
    assert_valid(&document);
    assert_eq!(document["document"]["publisher"], expected);
    let key = public_pages::enable(database, &fixture.owner, fixture.project)
        .await
        .unwrap();
    let document = public_pages::csaf(database, &key, None, &publisher())
        .await
        .unwrap();
    let document = serde_json::to_value(document).unwrap();
    assert_eq!(document["document"]["publisher"], expected);

    // Without its own, the organization has the publisher of the instance again.
    csaf_publisher::set(database, &fixture.owner, acme, None, &publisher())
        .await
        .unwrap();
    assert_eq!(own().await.unwrap(), None);
    let document = fixture.export(None).await;
    assert_eq!(
        document["document"]["publisher"]["name"],
        "Example Software"
    );
}

#[tokio::test]
async fn only_managers_set_a_valid_publisher() {
    let fixture = Fixture::new().await;
    let database = &fixture.database;
    let acme = organizations::find(database, &fixture.owner, "acme")
        .await
        .unwrap()
        .id;
    let globex = globex_publisher("https://www.globex.example");
    let set = |actor: Actor, publisher: Publisher| async move {
        csaf_publisher::set(database, &actor, acme, Some(&publisher), &self::publisher()).await
    };
    let result = set(fixture.stranger, globex.clone()).await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
    let result = csaf_publisher::find(database, &fixture.stranger, acme).await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
    let member = user(database, "member").await;
    memberships::add(database, &fixture.owner, acme, "member", Role::Member)
        .await
        .unwrap();
    let result = set(member, globex.clone()).await;
    assert!(matches!(result, Err(Error::Forbidden)), "{result:?}");

    for namespace in [
        "",
        "globex",
        "ftp://globex.example",
        "https://user:secret@globex.example",
        &format!("https://globex.example/{}", "a".repeat(500)),
    ] {
        let result = set(fixture.owner, globex_publisher(namespace)).await;
        assert!(
            matches!(result, Err(Error::Invalid(Problem::InvalidCsafNamespace))),
            "{namespace}: {result:?}"
        );
    }
    let blank = Publisher {
        name: " ".to_owned(),
        ..globex
    };
    let result = set(fixture.owner, blank).await;
    assert!(
        matches!(result, Err(Error::Invalid(Problem::InvalidName(_)))),
        "{result:?}"
    );
    let own = csaf_publisher::find(database, &fixture.owner, acme).await;
    assert_eq!(own.unwrap(), None);
}

#[tokio::test]
async fn the_provider_distributes_only_its_own_publisher() {
    let fixture = Fixture::new().await;
    let database = &fixture.database;
    let instance = publisher();
    let acme = organizations::find(database, &fixture.owner, "acme")
        .await
        .unwrap()
        .id;
    let set = |own: Option<Publisher>| {
        let instance = &instance;
        async move {
            csaf_publisher::set(database, &fixture.owner, acme, own.as_ref(), instance)
                .await
                .unwrap()
        }
    };
    let list = || {
        public_pages::set_csaf_listed(database, &fixture.owner, fixture.project, true, &instance)
    };
    let name = csaf::file_name(&csaf::tracking_id(fixture.project, fixture.version));
    public_pages::enable(database, &fixture.owner, fixture.project)
        .await
        .unwrap();
    list().await.unwrap();
    // A project of another organization, which the choices of the first one do not touch.
    let globex = organizations::find(database, &fixture.stranger, "globex")
        .await
        .unwrap()
        .id;
    let shop = projects::create(database, &fixture.stranger, globex, "shop", "Shop")
        .await
        .unwrap()
        .id;
    public_pages::enable(database, &fixture.stranger, shop)
        .await
        .unwrap();
    public_pages::set_csaf_listed(database, &fixture.stranger, shop, true, &instance)
        .await
        .unwrap();
    // Which of the two projects the provider of a publisher has.
    let distributed = |provider: Publisher| async move {
        let entries = csaf_provider::entries(database, &provider).await.unwrap();
        assert_eq!(
            csaf_provider::active(database, &provider).await.unwrap(),
            !entries.is_empty()
        );
        let has = |project: i64| {
            let prefix = format!("nanobom-{project}-");
            entries
                .iter()
                .any(|entry| entry.file_name.starts_with(&prefix))
        };
        (has(fixture.project), has(shop))
    };
    assert_eq!(distributed(publisher()).await, (true, true));

    // Another name under the namespace of the instance stays in the provider.
    let removed = set(Some(globex_publisher("https://nanobom.example.com/"))).await;
    assert_eq!(removed, 0);
    let document = csaf_provider::document(database, &instance, 2026, &name)
        .await
        .unwrap();
    assert_eq!(document.document.publisher.name, "Globex Security");

    // The instance changes its namespace: only the organization that set the old one leaves.
    let renamed = globex_publisher("https://other.example");
    assert_eq!(distributed(renamed.clone()).await, (false, true));
    let listed = |provider: Publisher| async move {
        public_pages::csaf_listed(database, &fixture.owner, fixture.project, &provider)
            .await
            .unwrap()
    };
    assert!(listed(publisher()).await);
    assert!(!listed(renamed.clone()).await);
    let result = csaf_provider::check(database, &renamed, &name).await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
    let result = csaf_provider::document(database, &renamed, 2026, &name).await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");

    // Another namespace takes the project out, and listing it again is refused.
    let removed = set(Some(globex_publisher("https://www.globex.example"))).await;
    assert_eq!(removed, 1);
    assert_eq!(distributed(publisher()).await, (false, true));
    let result = list().await;
    assert!(
        matches!(
            &result,
            Err(Error::Conflict(Problem::OtherCsafPublisher { namespace }))
                if namespace == "https://nanobom.example.com"
        ),
        "{result:?}"
    );

    // Back to the publisher of the instance, the project is listed only by a new decision.
    assert_eq!(set(None).await, 0);
    assert_eq!(distributed(publisher()).await, (false, true));
    list().await.unwrap();
    assert_eq!(distributed(publisher()).await, (true, true));
}

#[tokio::test]
async fn a_listing_waits_for_a_change_of_publisher() {
    let fixture = Fixture::new().await;
    let database = &fixture.database;
    let acme = organizations::find(database, &fixture.owner, "acme")
        .await
        .unwrap()
        .id;
    public_pages::enable(database, &fixture.owner, fixture.project)
        .await
        .unwrap();

    let change = nanobom_domain::database::begin_write(database)
        .await
        .unwrap();
    let globex = globex_publisher("https://www.globex.example");
    csaf_publisher::set(&change, &fixture.owner, acme, Some(&globex), &publisher())
        .await
        .unwrap();
    let (connection, owner, project) = (database.clone(), fixture.owner, fixture.project);
    let mut listing = tokio::spawn(async move {
        public_pages::set_csaf_listed(&connection, &owner, project, true, &publisher()).await
    });
    // On PostgreSQL, long enough for the listing to read the organization before the change is
    // committed, if it did not wait on its row. On SQLite, it waits for the database.
    let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut listing).await;
    assert!(early.is_err(), "the listing waits for the change");
    change.commit().await.unwrap();
    let result = listing.await.unwrap();
    assert!(
        matches!(
            result,
            Err(Error::Conflict(Problem::OtherCsafPublisher { .. }))
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn the_provider_serves_the_active_versions_of_listed_projects() {
    let fixture = Fixture::new().await;
    let database = &fixture.database;
    let finding = fixture.finding("pkg:npm/a@1.0.0", "CVE-2026-0001").await;
    fixture
        .ignore(finding, Some(Justification::CodeNotReachable))
        .await;
    let inactive = project_versions::ActiveModel {
        project_id: Set(fixture.project),
        name: Set("0.9".to_owned()),
        latest: Set(false),
        active: Set(false),
        created_at: Set(time("2025-12-01T12:00:00Z")),
        dependencies_partial: Set(false),
        ..Default::default()
    }
    .insert(database)
    .await
    .unwrap()
    .id;
    public_pages::enable(database, &fixture.owner, fixture.project)
        .await
        .unwrap();
    assert!(
        csaf_provider::entries(database, &publisher())
            .await
            .unwrap()
            .is_empty()
    );
    public_pages::set_csaf_listed(
        database,
        &fixture.owner,
        fixture.project,
        true,
        &publisher(),
    )
    .await
    .unwrap();

    let entries = csaf_provider::entries(database, &publisher())
        .await
        .unwrap();
    assert_eq!(entries.len(), 1, "{entries:#?}");
    let listed = &entries[0];
    let name = format!("nanobom-{}-{}.json", fixture.project, fixture.version);
    assert_eq!(listed.year, 2026);
    assert_eq!(listed.file_name, name);
    assert_eq!(listed.path(), format!("2026/{name}"));

    let document = csaf_provider::document(database, &publisher(), 2026, &name)
        .await
        .unwrap();
    // The public document: no reason, and the dates of its entry.
    let text = serde_json::to_string(&document).unwrap();
    assert!(!text.contains(REASON), "{text}");
    assert_eq!(
        document.document.tracking.current_release_date,
        listed.current_release_date
    );
    for (year, name) in [
        (2025, name.clone()),
        (2026, "nanobom-1.json".to_owned()),
        // Names that parse to the same identifiers but are not the canonical one.
        (
            2026,
            format!("nanobom-0{}-{}.json", fixture.project, fixture.version),
        ),
        (
            2026,
            format!("nanobom-+{}-{}.json", fixture.project, fixture.version),
        ),
        (2025, format!("nanobom-{}-{inactive}.json", fixture.project)),
        (2026, format!("nanobom-{}-{inactive}.json", fixture.project)),
    ] {
        let result = csaf_provider::document(database, &publisher(), year, &name).await;
        assert!(
            matches!(result, Err(Error::NotFound)),
            "{year}/{name}: {result:?}"
        );
    }

    let metadata = csaf_provider::metadata(
        "https://nanobom.example.com/.well-known/csaf/",
        &publisher(),
        csaf_provider::Aggregators::default(),
        &entries,
    );
    let metadata = serde_json::to_value(metadata).unwrap();
    let errors = Validator::new(&[PROVIDER_SCHEMA, SCHEMA]).errors(&metadata);
    assert!(errors.is_empty(), "{errors:#?}\n{metadata:#}");
    assert_eq!(
        metadata,
        json!({
            "canonical_url": "https://nanobom.example.com/.well-known/csaf/provider-metadata.json",
            "distributions": [
                { "directory_url": "https://nanobom.example.com/.well-known/csaf/white/" },
            ],
            "last_updated": listed.current_release_date,
            "list_on_CSAF_aggregators": false,
            "metadata_version": "2.0",
            "mirror_on_CSAF_aggregators": false,
            "publisher": {
                "category": "vendor",
                "name": "Example Software",
                "namespace": "https://nanobom.example.com",
            },
            "role": "csaf_provider",
        })
    );

    let aggregators = csaf_provider::Aggregators {
        list: true,
        mirror: false,
    };
    let metadata = csaf_provider::metadata("https://x.example/", &publisher(), aggregators, &[]);
    assert!(metadata.list_on_csaf_aggregators);
    assert!(!metadata.mirror_on_csaf_aggregators);
    // Required, so the Unix epoch when nothing is listed.
    assert_eq!(metadata.last_updated, "1970-01-01T00:00:00Z");
}

#[tokio::test]
async fn the_provider_lists_only_the_projects_listed_in_it() {
    let fixture = Fixture::new().await;
    let database = &fixture.database;
    let acme = organizations::find(database, &fixture.owner, "acme")
        .await
        .unwrap()
        .id;
    let globex = organizations::find(database, &fixture.stranger, "globex")
        .await
        .unwrap()
        .id;
    let create = |actor: Actor, organization: i64, slug: &'static str| async move {
        let project = projects::create(database, &actor, organization, slug, slug)
            .await
            .unwrap()
            .id;
        (project, testing::latest_version(database, project).await)
    };
    // Listed by the managers of two organizations.
    let other = create(fixture.stranger, globex, "shop").await;
    for (actor, project) in [
        (&fixture.owner, fixture.project),
        (&fixture.stranger, other.0),
    ] {
        public_pages::enable(database, actor, project)
            .await
            .unwrap();
        public_pages::set_csaf_listed(database, actor, project, true, &publisher())
            .await
            .unwrap();
    }
    // A public page that is not listed, and a private project.
    let unlisted = create(fixture.owner, acme, "api").await;
    public_pages::enable(database, &fixture.owner, unlisted.0)
        .await
        .unwrap();
    let private = create(fixture.owner, acme, "internal").await;
    fixture
        .finding_in(
            private.1,
            "pkg:npm/a@1.0.0",
            "CVE-2026-0001",
            "2026-01-10T08:05:00Z",
        )
        .await;

    let name = |(project, version): (i64, i64)| format!("nanobom-{project}-{version}.json");
    let entries = csaf_provider::entries(database, &publisher())
        .await
        .unwrap();
    let names: Vec<&str> = entries
        .iter()
        .map(|entry| entry.file_name.as_str())
        .collect();
    assert_eq!(
        names,
        [name((fixture.project, fixture.version)), name(other)]
    );
    for entry in &entries {
        let document =
            csaf_provider::document(database, &publisher(), entry.year, &entry.file_name)
                .await
                .unwrap();
        assert_eq!(
            document.document.tracking.current_release_date,
            entry.current_release_date
        );
    }
    for hidden in [unlisted, private] {
        for year in [2026, entries[0].year] {
            let result = csaf_provider::document(database, &publisher(), year, &name(hidden)).await;
            assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
        }
    }
}
