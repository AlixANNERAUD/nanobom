//! Uploads to named project versions: creation, the latest flag, the cap, inheritance of the
//! latest version's triage, notifications and counts across versions.

use std::{future::Future, sync::Arc};

use chrono::{Duration, NaiveDate, Utc};
use nanobom_domain::{
    Error, Problem,
    access::{Actor, Role},
    evaluation::{Evaluator, RunOutcome, Scope, Trigger},
    findings::VersionStatus,
    findings::{self, EventKind, Filter, Justification, Status},
    inventory::{self, UploadOutcome, UploadSource},
    memberships,
    notifications::{self, Format, Payload, Webhook},
    organizations, projects, testing,
    testing::FakeSource,
    tokens,
    users::{self, NewUser},
    versions, vex,
};
use nanobom_entity::{finding_events, findings as findings_entity, project_versions};
use nanobom_osv::Severity;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder,
};
use serde_json::json;

const LODASH: &str = "pkg:npm/lodash@4.17.20";
const MINIMIST: &str = "pkg:npm/minimist@1.2.5";
const EXPRESS: &str = "pkg:npm/express@4.18.2";
const LODASH_ES: &str = "pkg:npm/lodash-es@4.17.20";

struct Fixture {
    database: DatabaseConnection,
    source: Arc<FakeSource>,
    evaluator: Evaluator<FakeSource>,
    owner: Actor,
    organization: i64,
    secret: String,
}

impl Fixture {
    async fn new() -> Self {
        let database = testing::database().await;
        let owner = users::create(
            &database,
            NewUser {
                username: "owner".to_owned(),
                ..NewUser::default()
            },
            false,
        )
        .await
        .unwrap();
        let owner = Actor::from_user(&owner);
        let organization = organizations::create(&database, &owner, "acme", "Acme")
            .await
            .unwrap()
            .id;
        let secret = tokens::create(&database, &owner, organization, None, "CI")
            .await
            .unwrap()
            .secret;
        let source = Arc::new(FakeSource::default());
        source.publish(
            json!({
                "id": "GHSA-35jh-r3h4-6jhm",
                "modified": "2024-01-01T00:00:00Z",
                "aliases": ["CVE-2021-23337"],
                "database_specific": {"severity": "HIGH"}
            }),
            &[LODASH],
        );
        source.publish(
            json!({
                "id": "GHSA-xvch-5gv4-984h",
                "modified": "2024-01-01T00:00:00Z",
                "aliases": ["CVE-2021-44906"],
                "database_specific": {"severity": "CRITICAL"}
            }),
            &[MINIMIST],
        );
        let evaluator = Evaluator::new(database.clone(), Arc::clone(&source));
        Self {
            database,
            source,
            evaluator,
            owner,
            organization,
            secret,
        }
    }

    /// Uploads an SBOM of these package URLs to `acme/web`, at `version`.
    async fn try_upload(
        &self,
        version: Option<&str>,
        latest: Option<bool>,
        purls: &[&str],
    ) -> nanobom_domain::Result<UploadOutcome> {
        let token = tokens::authenticate(&self.database, &self.secret)
            .await
            .unwrap()
            .unwrap();
        let components: Vec<_> = purls
            .iter()
            .map(|purl| json!({"type": "library", "name": purl, "purl": purl}))
            .collect();
        let document = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": components,
        });
        inventory::ingest(
            &self.database,
            &token,
            "acme",
            "web",
            inventory::parse(document.to_string().as_bytes()).unwrap(),
            UploadSource {
                version: version.map(str::to_owned),
                latest,
                ..UploadSource::default()
            },
        )
        .await
    }

    async fn upload(
        &self,
        version: Option<&str>,
        latest: Option<bool>,
        purls: &[&str],
    ) -> UploadOutcome {
        self.try_upload(version, latest, purls).await.unwrap()
    }

    async fn run(&self) -> RunOutcome {
        self.evaluator
            .run(Trigger::Scheduled, Scope::All, None)
            .await
            .unwrap()
    }

    /// The versions of the project, by creation.
    async fn versions(&self) -> Vec<project_versions::Model> {
        project_versions::Entity::find()
            .order_by_asc(project_versions::Column::Id)
            .all(&self.database)
            .await
            .unwrap()
    }

    /// The name of the latest version, checking that there is exactly one.
    async fn latest(&self) -> String {
        let latest: Vec<String> = self
            .versions()
            .await
            .into_iter()
            .filter(|version| version.latest)
            .map(|version| version.name)
            .collect();
        assert_eq!(latest.len(), 1, "exactly one latest version: {latest:?}");
        latest[0].clone()
    }

    async fn findings(&self, project_id: i64, version: &str) -> Vec<findings::Finding> {
        findings::list_in_version(
            &self.database,
            &self.owner,
            project_id,
            Some(version),
            &Filter::default(),
        )
        .await
        .unwrap()
    }
}

#[test]
fn version_names_are_checked() {
    for (name, expected) in [
        ("2.4", "2.4"),
        (" 2.4\t", "2.4"),
        ("release/2.4", "release/2.4"),
        ("1.0.0+build.5", "1.0.0+build.5"),
        ("v1_2-RC.1", "v1_2-RC.1"),
    ] {
        assert_eq!(versions::validate_name(name).unwrap(), expected);
    }
    let longest = "a".repeat(versions::MAXIMUM_NAME_LENGTH);
    assert_eq!(versions::validate_name(&longest).unwrap(), longest);
    for name in [
        "",
        "   ",
        "1.0 beta",
        "2.4é",
        "a;b",
        "a".repeat(versions::MAXIMUM_NAME_LENGTH + 1).as_str(),
    ] {
        assert!(
            matches!(
                versions::validate_name(name),
                Err(Error::Invalid(Problem::InvalidVersionName { maximum: 64 }))
            ),
            "{name:?}"
        );
    }
    assert_eq!(
        Problem::InvalidVersionName { maximum: 64 }.to_string(),
        "the version must be 1 to 64 characters: letters, digits, '.', '_', '+', '/' or '-'"
    );
}

#[tokio::test]
async fn uploads_create_versions_and_move_the_latest_flag() {
    let fixture = Fixture::new().await;
    let first = fixture.upload(None, None, &[EXPRESS]).await;
    assert!(first.project_created);
    assert_eq!(first.version, "");
    assert!(first.version_created);
    assert_eq!(fixture.latest().await, "");

    // The first upload naming a version creates it, and it becomes the latest.
    let created = fixture.upload(Some("2.4"), None, &[EXPRESS]).await;
    assert!(!created.project_created);
    assert_eq!(created.version, "2.4");
    assert!(created.version_created);
    assert_eq!(fixture.latest().await, "2.4");
    let again = fixture.upload(Some("2.4"), None, &[EXPRESS]).await;
    assert!(!again.version_created);
    assert_eq!(again.version_id, created.version_id);

    // A maintenance version created with latest=false leaves the flag where it is.
    let maintenance = fixture.upload(Some("2.3"), Some(false), &[EXPRESS]).await;
    assert!(maintenance.version_created);
    assert_eq!(fixture.latest().await, "2.4");
    // Without `latest`, an existing version keeps its flag; with true, it takes it.
    fixture.upload(Some("2.3"), None, &[EXPRESS]).await;
    assert_eq!(fixture.latest().await, "2.4");
    fixture.upload(Some("2.3"), Some(true), &[EXPRESS]).await;
    assert_eq!(fixture.latest().await, "2.3");
    // latest=false on an existing version does not leave the project without one.
    fixture.upload(Some("2.3"), Some(false), &[EXPRESS]).await;
    assert_eq!(fixture.latest().await, "2.3");
    // Names are case-sensitive, and the unnamed version can take the flag back.
    assert!(
        fixture
            .upload(Some("V2.3"), Some(false), &[EXPRESS])
            .await
            .version_created
    );
    fixture.upload(None, Some(true), &[EXPRESS]).await;
    assert_eq!(fixture.latest().await, "");

    let listed = versions::list(&fixture.database, &fixture.owner, first.project_id)
        .await
        .unwrap();
    let names: Vec<&str> = listed.iter().map(|version| version.name.as_str()).collect();
    assert_eq!(names, ["V2.3", "2.3", "2.4", ""], "newest first");
    assert!(listed.iter().all(|version| version.active));
    assert!(
        listed
            .iter()
            .all(|version| version.last_upload_at.is_some())
    );

    // An invalid name stores nothing.
    let uploads = inventory::uploads(&fixture.database, &fixture.owner, first.project_id)
        .await
        .unwrap()
        .len();
    assert!(matches!(
        fixture
            .try_upload(Some("2.4 final"), None, &[EXPRESS])
            .await,
        Err(Error::Invalid(Problem::InvalidVersionName { .. }))
    ));
    assert_eq!(
        inventory::uploads(&fixture.database, &fixture.owner, first.project_id)
            .await
            .unwrap()
            .len(),
        uploads
    );
}

#[tokio::test]
async fn a_project_created_by_an_upload_starts_with_its_version() {
    let fixture = Fixture::new().await;
    let outcome = fixture.upload(Some("1.0"), Some(false), &[EXPRESS]).await;
    assert!(outcome.project_created);
    assert!(outcome.version_created);
    let versions = fixture.versions().await;
    assert_eq!(versions.len(), 1, "no unnamed version next to it");
    assert_eq!(versions[0].name, "1.0");
    assert!(versions[0].latest, "the only version is the latest");
}

#[tokio::test]
async fn a_project_created_in_the_interface_takes_the_first_version_named() {
    let fixture = Fixture::new().await;
    let project = projects::create(
        &fixture.database,
        &fixture.owner,
        fixture.organization,
        "web",
        "Web",
    )
    .await
    .unwrap();
    let outcome = fixture.upload(Some("main"), Some(false), &[EXPRESS]).await;
    assert!(!outcome.project_created);
    assert!(outcome.version_created);
    assert_eq!(outcome.project_id, project.id);
    let versions = fixture.versions().await;
    assert_eq!(
        versions.len(),
        1,
        "the empty unnamed version is renamed, not kept"
    );
    assert_eq!(versions[0].name, "main");
    assert!(versions[0].latest, "the only version is the latest");

    // An unnamed version that received an upload is kept.
    let fixture = Fixture::new().await;
    projects::create(
        &fixture.database,
        &fixture.owner,
        fixture.organization,
        "web",
        "Web",
    )
    .await
    .unwrap();
    fixture.upload(None, None, &[EXPRESS]).await;
    fixture.upload(Some("main"), None, &[EXPRESS]).await;
    let names: Vec<String> = fixture
        .versions()
        .await
        .into_iter()
        .map(|version| version.name)
        .collect();
    assert_eq!(names, ["", "main"]);
}

#[tokio::test]
async fn uploads_past_the_cap_make_the_oldest_version_inactive() {
    let fixture = Fixture::new().await;
    // The unnamed version is the latest and the oldest: it must stay active.
    let outcome = fixture.upload(None, None, &[EXPRESS]).await;
    let start = Utc::now().fixed_offset() - Duration::days(400);
    for number in 1..versions::MAXIMUM_ACTIVE {
        let created_at = start + Duration::days(i64::try_from(number).unwrap());
        // 1.1 was uploaded to last, and 1.2 never was, created after 1.3's last upload: 1.3
        // is the oldest by last upload, then 1.2 by creation.
        let last_upload_at = match number {
            1 => Some(Utc::now().fixed_offset()),
            2 => None,
            3 => Some(created_at - Duration::days(10)),
            _ => Some(created_at + Duration::days(100)),
        };
        project_versions::ActiveModel {
            project_id: Set(outcome.project_id),
            name: Set(format!("1.{number}")),
            latest: Set(false),
            active: Set(true),
            created_at: Set(created_at),
            last_upload_at: Set(last_upload_at),
            dependencies_partial: Set(false),
            ..Default::default()
        }
        .insert(&fixture.database)
        .await
        .unwrap();
    }
    let inactive = |versions: Vec<project_versions::Model>| -> Vec<String> {
        versions
            .into_iter()
            .filter(|version| !version.active)
            .map(|version| version.name)
            .collect()
    };
    let active_count = |versions: &[project_versions::Model]| {
        versions.iter().filter(|version| version.active).count()
    };

    // The 51st version is created, and the active version uploaded to the longest ago goes.
    let created = fixture.upload(Some("2.0"), None, &[EXPRESS]).await;
    assert!(created.version_created);
    assert_eq!(fixture.latest().await, "2.0");
    let all = fixture.versions().await;
    assert_eq!(all.len(), 51);
    assert_eq!(active_count(&all), 50);
    assert_eq!(inactive(all), ["1.3"]);

    // A version created without becoming the latest leaves the latest active too.
    fixture.upload(Some("2.1"), Some(false), &[EXPRESS]).await;
    assert_eq!(fixture.latest().await, "2.0");
    assert_eq!(inactive(fixture.versions().await), ["1.2", "1.3"]);

    // An upload to an inactive version makes it active again, at the expense of the oldest
    // other one; the target itself is never picked.
    let reactivated = fixture.upload(Some("1.3"), None, &[EXPRESS]).await;
    assert!(!reactivated.version_created);
    let all = fixture.versions().await;
    assert_eq!(active_count(&all), 50);
    assert_eq!(inactive(all), ["1.2", "1.4"]);
    assert_eq!(fixture.latest().await, "2.0");

    // Uploads to active versions change nothing.
    fixture.upload(Some("1.49"), None, &[EXPRESS]).await;
    fixture.upload(None, None, &[EXPRESS]).await;
    assert_eq!(inactive(fixture.versions().await), ["1.2", "1.4"]);

    // Made active by hand, past the cap, is refused: the user picks which version to retire.
    let refused = versions::set_active(
        &fixture.database,
        &fixture.owner,
        outcome.project_id,
        "1.2",
        true,
    )
    .await;
    assert!(
        matches!(
            refused,
            Err(Error::Conflict(Problem::TooManyVersions { maximum: 50 }))
        ),
        "{refused:?}"
    );
    assert_eq!(
        Problem::TooManyVersions { maximum: 50 }.to_string(),
        "this project already has 50 active versions: make one inactive first"
    );
    versions::set_active(
        &fixture.database,
        &fixture.owner,
        outcome.project_id,
        "1.5",
        false,
    )
    .await
    .unwrap();
    versions::set_active(
        &fixture.database,
        &fixture.owner,
        outcome.project_id,
        "1.2",
        true,
    )
    .await
    .unwrap();
    assert_eq!(inactive(fixture.versions().await), ["1.4", "1.5"]);
}

#[tokio::test]
async fn uploads_creating_the_same_version_at_once_share_it() {
    let fixture = Fixture::new().await;
    fixture.upload(None, None, &[EXPRESS]).await;
    let (left, right) = tokio::join!(
        fixture.try_upload(Some("3.0"), None, &[EXPRESS]),
        fixture.try_upload(Some("3.0"), None, &[LODASH]),
    );
    let (left, right) = (left.unwrap(), right.unwrap());
    assert_eq!(left.version_id, right.version_id);
    assert!(
        left.version_created != right.version_created,
        "one creates it"
    );
    let names: Vec<String> = fixture
        .versions()
        .await
        .into_iter()
        .map(|version| version.name)
        .collect();
    assert_eq!(names, ["", "3.0"]);
    assert_eq!(fixture.latest().await, "3.0");
}

#[tokio::test]
async fn a_new_version_inherits_the_triage_of_the_latest() {
    let fixture = Fixture::new().await;
    let project = fixture
        .upload(Some("1.0"), None, &[LODASH, MINIMIST, EXPRESS])
        .await
        .project_id;
    fixture.run().await;
    let original = fixture.findings(project, "1.0").await;
    let lodash = original
        .iter()
        .find(|finding| finding.purl == LODASH)
        .unwrap()
        .clone();
    let expiry = (Utc::now() + Duration::days(30)).fixed_offset();
    findings::ignore(
        &fixture.database,
        &fixture.owner,
        lodash.id,
        "only used by the build",
        Some(Justification::CodeNotReachable),
        Some(expiry),
    )
    .await
    .unwrap();

    // 2.0 no longer has minimist: its copy is fixed by the run, without being announced.
    let outcome = fixture.upload(Some("2.0"), None, &[LODASH, EXPRESS]).await;
    let copies = fixture.findings(project, "2.0").await;
    assert_eq!(copies.len(), 2, "open and ignored findings are copied");
    let copy = copies
        .iter()
        .find(|finding| finding.purl == LODASH)
        .unwrap();
    assert_ne!(copy.id, lodash.id);
    assert_eq!(copy.version, "2.0");
    assert_eq!(copy.status, Status::Ignored);
    assert_eq!(
        copy.ignore_reason.as_deref(),
        Some("only used by the build")
    );
    assert_eq!(
        copy.ignore_justification,
        Some(Justification::CodeNotReachable)
    );
    assert_eq!(
        copy.ignore_expires_at.map(|time| time.timestamp()),
        Some(expiry.timestamp())
    );
    assert_eq!(copy.first_seen_at, lodash.first_seen_at);
    assert_eq!(copy.severity, Severity::High);
    // One event says where the copy comes from; the original's history stays with it.
    let detail = findings::detail(&fixture.database, &fixture.owner, copy.id)
        .await
        .unwrap();
    assert_eq!(detail.events.len(), 1);
    assert_eq!(detail.events[0].kind, EventKind::Inherited);
    assert_eq!(detail.events[0].reason.as_deref(), Some("1.0"));
    assert_eq!(
        detail.events[0].justification,
        Some(Justification::CodeNotReachable)
    );
    assert_eq!(detail.events[0].token.as_deref(), Some("CI"));
    assert_eq!(detail.finding.version, "2.0");

    let run = fixture.run().await;
    assert!(run.succeeded());
    assert_eq!(
        run.new_findings,
        Vec::new(),
        "inherited findings are not new"
    );
    assert_eq!(run.fixed_findings, 1);
    let after = fixture.findings(project, "2.0").await;
    let status_of = |purl: &str| {
        after
            .iter()
            .find(|finding| finding.purl == purl)
            .unwrap()
            .status
    };
    assert_eq!(status_of(LODASH), Status::Ignored);
    assert_eq!(status_of(MINIMIST), Status::Fixed);
    // The original version is untouched, and keeps its own triage.
    let original = fixture.findings(project, "1.0").await;
    assert!(
        original
            .iter()
            .all(|finding| finding.status != Status::Fixed)
    );
    // Restoring the copy does not restore the original.
    findings::restore(&fixture.database, &fixture.owner, copy.id)
        .await
        .unwrap();
    assert_eq!(
        fixture
            .findings(project, "1.0")
            .await
            .iter()
            .find(|finding| finding.purl == LODASH)
            .unwrap()
            .status,
        Status::Ignored
    );

    // Fixed findings are not inherited.
    fixture.upload(Some("3.0"), None, &[EXPRESS]).await;
    let inherited = fixture.findings(project, "3.0").await;
    assert_eq!(inherited.len(), 1);
    assert_eq!(inherited[0].purl, LODASH);
    // Restored in 2.0, it is copied as open: its event has no justification.
    let detail = findings::detail(&fixture.database, &fixture.owner, inherited[0].id)
        .await
        .unwrap();
    assert_eq!(detail.events[0].justification, None);
    assert!(outcome.version_created);
}

/// The status of each finding of a version, by package URL.
async fn statuses(fixture: &Fixture, project: i64, version: &str) -> Vec<(String, Status)> {
    let mut statuses: Vec<(String, Status)> = fixture
        .findings(project, version)
        .await
        .into_iter()
        .map(|finding| (finding.purl, finding.status))
        .collect();
    statuses.sort_by(|left, right| left.0.cmp(&right.0));
    statuses
}

/// Runs while `during` happens, once the run has listed what it evaluates and waits on the
/// vulnerability source.
async fn run_while(fixture: &Fixture, during: impl Future<Output = ()>) -> RunOutcome {
    fixture.source.pause();
    let (run, ()) = tokio::join!(fixture.run(), async {
        fixture.source.query_started().await;
        during.await;
        fixture.source.resume();
    });
    run
}

#[tokio::test]
async fn a_version_made_active_during_a_run_waits_for_the_next() {
    let fixture = Fixture::new().await;
    let project = fixture
        .upload(Some("1.0"), None, &[LODASH, MINIMIST])
        .await
        .project_id;
    fixture.upload(Some("2.0"), None, &[EXPRESS]).await;
    fixture.run().await;
    let minimist = fixture
        .findings(project, "1.0")
        .await
        .into_iter()
        .find(|finding| finding.purl == MINIMIST)
        .unwrap();
    findings::ignore(
        &fixture.database,
        &fixture.owner,
        minimist.id,
        "not reachable",
        None,
        None,
    )
    .await
    .unwrap();
    versions::set_active(&fixture.database, &fixture.owner, project, "1.0", false)
        .await
        .unwrap();
    let before = statuses(&fixture, project, "1.0").await;
    assert_eq!(
        before,
        [
            (LODASH.to_owned(), Status::Open),
            (MINIMIST.to_owned(), Status::Ignored)
        ]
    );

    // The run listed its versions before 1.0 became active, so it has none of its components
    // and leaves it alone rather than fixing every finding.
    let run = run_while(&fixture, async {
        versions::set_active(&fixture.database, &fixture.owner, project, "1.0", true)
            .await
            .unwrap();
    })
    .await;
    assert!(run.succeeded(), "{:?}", run.error);
    assert_eq!(run.new_findings, Vec::new());
    assert_eq!(run.fixed_findings, 0);
    assert_eq!(statuses(&fixture, project, "1.0").await, before);

    // The next run evaluates it, finding the same, so announcing nothing.
    let run = fixture.run().await;
    assert_eq!(run.new_findings, Vec::new());
    assert_eq!(run.fixed_findings, 0);
    assert_eq!(statuses(&fixture, project, "1.0").await, before);
}

#[tokio::test]
async fn a_version_created_during_a_run_waits_for_the_next() {
    let fixture = Fixture::new().await;
    let project = fixture
        .upload(Some("1.0"), None, &[LODASH, MINIMIST])
        .await
        .project_id;
    fixture.run().await;
    let minimist = fixture
        .findings(project, "1.0")
        .await
        .into_iter()
        .find(|finding| finding.purl == MINIMIST)
        .unwrap();
    findings::ignore(
        &fixture.database,
        &fixture.owner,
        minimist.id,
        "not reachable",
        None,
        None,
    )
    .await
    .unwrap();
    let expected = [
        (LODASH.to_owned(), Status::Open),
        (MINIMIST.to_owned(), Status::Ignored),
    ];

    // 2.0 inherits the findings of 1.0 while the run waits; the run, which listed 1.0 only,
    // leaves 2.0 alone instead of fixing what it inherited.
    let run = run_while(&fixture, async {
        assert!(
            fixture
                .upload(Some("2.0"), None, &[LODASH, MINIMIST])
                .await
                .version_created
        );
    })
    .await;
    assert!(run.succeeded(), "{:?}", run.error);
    assert_eq!(run.new_findings, Vec::new());
    assert_eq!(run.fixed_findings, 0);
    assert_eq!(statuses(&fixture, project, "2.0").await, expected);

    let run = fixture.run().await;
    assert_eq!(run.new_findings, Vec::new());
    assert_eq!(run.fixed_findings, 0);
    assert_eq!(statuses(&fixture, project, "2.0").await, expected);
    assert_eq!(statuses(&fixture, project, "1.0").await, expected);
}

/// Enables a JSON webhook for every finding.
async fn webhook(fixture: &Fixture) {
    notifications::set(
        &fixture.database,
        &fixture.owner,
        fixture.organization,
        &Webhook {
            url: "https://hooks.example.org/nanobom".to_owned(),
            minimum_severity: Severity::Unknown,
            enabled: true,
            exploited_only: false,
            format: Format::Json,
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_vulnerability_new_in_several_versions_is_announced_once() {
    let fixture = Fixture::new().await;
    webhook(&fixture).await;
    fixture.upload(None, None, &[EXPRESS]).await;
    fixture.upload(Some("2.0"), None, &[EXPRESS]).await;
    fixture.upload(Some("1.0"), Some(false), &[EXPRESS]).await;
    let first = fixture.run().await;
    assert_eq!(first.new_findings, Vec::new());

    fixture.source.publish(
        json!({
            "id": "GHSA-rv95-896h-c2vc",
            "modified": "2024-03-01T00:00:00Z",
            "summary": "Open redirect in express",
            "database_specific": {"severity": "MODERATE"}
        }),
        &[EXPRESS],
    );
    let run = fixture.run().await;
    assert_eq!(run.new_findings.len(), 3, "one finding per version");
    let deliveries = notifications::new_findings_deliveries(
        &fixture.database,
        &run,
        &"https://nanobom.example.org/".parse().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(deliveries.len(), 1);
    let payload = &deliveries[0].payload;
    assert_eq!(payload.count, 1);
    assert_eq!(payload.findings.len(), 1);
    let entry = &payload.findings[0];
    assert_eq!(entry.vulnerability, "GHSA-rv95-896h-c2vc");
    assert_eq!(entry.versions, ["", "1.0", "2.0"]);
    assert_eq!(entry.reason, "new");
    // The link is the finding of the latest version.
    let latest = run
        .new_findings
        .iter()
        .find(|finding| finding.version == "2.0")
        .unwrap();
    assert_eq!(
        entry.url,
        format!("https://nanobom.example.org/findings/{}", latest.finding_id)
    );
    let json: serde_json::Value = serde_json::from_str(&payload.render(Format::Json)).unwrap();
    assert_eq!(json["findings"][0]["versions"], json!(["", "1.0", "2.0"]));
    let slack = payload.render(Format::Slack);
    assert!(
        slack.contains("Versions: `unnamed version`, `1.0`, `2.0`"),
        "{slack}"
    );
}

/// The `findings.new` deliveries of a run, to the fixture's webhook.
async fn run_deliveries(
    fixture: &Fixture,
    run: &RunOutcome,
) -> Vec<notifications::Delivery<notifications::NewFindingsPayload>> {
    notifications::new_findings_deliveries(
        &fixture.database,
        run,
        &"https://nanobom.example.org/".parse().unwrap(),
        false,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn each_affected_component_is_its_own_entry() {
    const NESTED: &str = "pkg:npm/lodash@4.17.15";
    let fixture = Fixture::new().await;
    webhook(&fixture).await;
    fixture.upload(None, None, &[LODASH, NESTED]).await;
    fixture.run().await;

    // A project that never names versions: one entry per finding, without a versions line.
    fixture.source.publish(
        json!({
            "id": "GHSA-p6mc-m468-83gw",
            "modified": "2024-03-01T00:00:00Z",
            "database_specific": {"severity": "HIGH"}
        }),
        &[LODASH, NESTED],
    );
    let run = fixture.run().await;
    assert_eq!(run.new_findings.len(), 2);
    let deliveries = run_deliveries(&fixture, &run).await;
    let payload = &deliveries[0].payload;
    assert_eq!(payload.count, 2);
    let mut components: Vec<&str> = payload
        .findings
        .iter()
        .map(|finding| finding.component.as_str())
        .collect();
    components.sort_unstable();
    assert_eq!(components, [NESTED, LODASH]);
    assert!(
        payload
            .findings
            .iter()
            .all(|finding| finding.versions == [""])
    );
    assert!(!payload.render(Format::Slack).contains("Versions:"));

    // In two versions: still one entry per component, each listing both versions.
    fixture.upload(Some("2.0"), None, &[LODASH, NESTED]).await;
    fixture.run().await;
    fixture.source.publish(
        json!({
            "id": "GHSA-29mw-wpgm-hmr9",
            "modified": "2024-04-01T00:00:00Z",
            "database_specific": {"severity": "MODERATE"}
        }),
        &[LODASH, NESTED],
    );
    let run = fixture.run().await;
    assert_eq!(run.new_findings.len(), 4);
    let deliveries = run_deliveries(&fixture, &run).await;
    let payload = &deliveries[0].payload;
    assert_eq!(payload.count, 2);
    let mut components: Vec<&str> = Vec::new();
    for finding in &payload.findings {
        let component = finding.component.as_str();
        components.push(component);
        assert_eq!(finding.versions, ["", "2.0"]);
        let latest = run
            .new_findings
            .iter()
            .find(|new| new.version == "2.0" && new.purl == component)
            .unwrap();
        assert_eq!(
            finding.url,
            format!("https://nanobom.example.org/findings/{}", latest.finding_id)
        );
    }
    components.sort_unstable();
    assert_eq!(components, [NESTED, LODASH]);
}

#[tokio::test]
async fn entries_of_a_project_naming_versions_always_name_theirs() {
    let fixture = Fixture::new().await;
    webhook(&fixture).await;
    fixture.upload(None, None, &[EXPRESS]).await;
    fixture.upload(Some("2.0"), Some(false), &[LODASH]).await;
    fixture.run().await;
    fixture.source.publish(
        json!({
            "id": "GHSA-rv95-896h-c2vc",
            "modified": "2024-03-01T00:00:00Z",
            "database_specific": {"severity": "MODERATE"}
        }),
        &[EXPRESS],
    );
    let run = fixture.run().await;
    let deliveries = run_deliveries(&fixture, &run).await;
    let finding = &deliveries[0].payload.findings[0];
    assert_eq!(finding.versions, [""]);
    let slack = deliveries[0].payload.render(Format::Slack);
    assert!(slack.contains("Versions: `unnamed version`"), "{slack}");
    let json: serde_json::Value =
        serde_json::from_str(&deliveries[0].payload.render(Format::Json)).unwrap();
    assert!(json["findings"][0].get("project_names_versions").is_none());
}

#[tokio::test]
async fn known_exploited_findings_are_announced_once_per_project() {
    let fixture = Fixture::new().await;
    webhook(&fixture).await;
    fixture.upload(None, None, &[LODASH]).await;
    fixture.upload(Some("2.0"), None, &[LODASH]).await;
    fixture.run().await;
    // Both versions' findings are open and were never notified as exploited: the second one
    // was inherited before the first run, so it has no notification time either.
    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-23337".to_owned()),
        known_exploited: Set(true),
        kev_date_added: Set(Some("2022-03-01".to_owned())),
        kev_due_date: Set(Some("2022-03-22".to_owned())),
        kev_ransomware: Set(false),
        ..Default::default()
    }
    .insert(&fixture.database)
    .await
    .unwrap();
    let run = fixture.run().await;
    assert_eq!(run.new_findings, Vec::new());
    let deliveries = notifications::new_findings_deliveries(
        &fixture.database,
        &run,
        &"https://nanobom.example.org/".parse().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(deliveries.len(), 1);
    let findings = &deliveries[0].payload.findings;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].reason, "exploited");
    assert_eq!(findings[0].versions, ["", "2.0"]);
    let unnotified = findings_entity::Entity::find()
        .filter(findings_entity::Column::ExploitedNotifiedAt.is_null())
        .all(&fixture.database)
        .await
        .unwrap();
    assert_eq!(unnotified, Vec::new(), "every row is marked notified");
    // A version created now inherits the notification and is not announced again.
    fixture.upload(Some("3.0"), None, &[LODASH]).await;
    let run = fixture.run().await;
    let deliveries = notifications::new_findings_deliveries(
        &fixture.database,
        &run,
        &"https://nanobom.example.org/".parse().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(deliveries.len(), 0);
}

#[tokio::test]
async fn project_counts_do_not_add_up_versions() {
    let fixture = Fixture::new().await;
    fixture.upload(None, None, &[LODASH, MINIMIST]).await;
    fixture.upload(Some("2.0"), None, &[LODASH, MINIMIST]).await;
    // Another version of lodash in 1.0: still the same issue, at its highest severity.
    fixture
        .upload(Some("1.0"), Some(false), &["pkg:npm/lodash@4.17.19"])
        .await;
    fixture.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["CVE-2021-23337"],
            "database_specific": {"severity": "HIGH"}
        }),
        &[LODASH, "pkg:npm/lodash@4.17.19"],
    );
    fixture.run().await;
    let overview = findings::overview(&fixture.database, &fixture.owner, fixture.organization, 0)
        .await
        .unwrap();
    assert_eq!(overview.len(), 1);
    assert_eq!(overview[0].open.high, 1);
    assert_eq!(overview[0].open.critical, 1);
    assert_eq!(overview[0].open.total(), 2);
    assert_eq!(overview[0].ignored, 0);

    // Ignored in one version but open in another: still open.
    let project = overview[0].id;
    let minimist = fixture
        .findings(project, "2.0")
        .await
        .into_iter()
        .find(|finding| finding.purl == MINIMIST)
        .unwrap();
    findings::ignore(
        &fixture.database,
        &fixture.owner,
        minimist.id,
        "not reachable",
        None,
        None,
    )
    .await
    .unwrap();
    let overview = findings::overview(&fixture.database, &fixture.owner, fixture.organization, 0)
        .await
        .unwrap();
    assert_eq!(overview[0].open.critical, 1);
    assert_eq!(overview[0].ignored, 0);
    // Ignored in every version that has it: ignored once.
    let other = fixture
        .findings(project, "")
        .await
        .into_iter()
        .find(|finding| finding.purl == MINIMIST)
        .unwrap();
    findings::ignore(
        &fixture.database,
        &fixture.owner,
        other.id,
        "not reachable",
        None,
        None,
    )
    .await
    .unwrap();
    let overview = findings::overview(&fixture.database, &fixture.owner, fixture.organization, 0)
        .await
        .unwrap();
    assert_eq!(overview[0].open.critical, 0);
    assert_eq!(overview[0].ignored, 1);

    // Each version's own counts, for the versions list.
    let listed = versions::list(&fixture.database, &fixture.owner, project)
        .await
        .unwrap();
    let open: Vec<(&str, u64)> = listed
        .iter()
        .map(|version| (version.name.as_str(), version.open.total()))
        .collect();
    assert_eq!(open, [("1.0", 1), ("2.0", 1), ("", 1)]);
}

#[tokio::test]
async fn reads_name_a_version() {
    let fixture = Fixture::new().await;
    let project = fixture.upload(None, None, &[LODASH]).await.project_id;
    fixture.upload(Some("2.0"), None, &[MINIMIST]).await;
    fixture.run().await;
    let purls = |findings: Vec<findings::Finding>| -> Vec<String> {
        findings.into_iter().map(|finding| finding.purl).collect()
    };
    // The latest by default.
    let open = Filter {
        statuses: vec![Status::Open],
        ..Filter::default()
    };
    assert_eq!(
        purls(
            findings::list(&fixture.database, &fixture.owner, project, &open)
                .await
                .unwrap()
        ),
        [MINIMIST]
    );
    assert_eq!(purls(fixture.findings(project, "").await), [LODASH]);
    let components = |version| {
        inventory::components_in_version(&fixture.database, &fixture.owner, project, version)
    };
    assert_eq!(components(Some("")).await.unwrap()[0].purl, LODASH);
    assert_eq!(components(None).await.unwrap()[0].purl, MINIMIST);
    assert!(matches!(
        components(Some("9.9")).await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        findings::ecosystems_in_version(&fixture.database, &fixture.owner, project, Some("9.9"))
            .await,
        Err(Error::NotFound)
    ));
    // A missing version is not found even without a license policy to apply.
    assert!(matches!(
        nanobom_domain::licenses::violations_in_version(
            &fixture.database,
            &fixture.owner,
            project,
            Some("9.9"),
            0,
            10
        )
        .await,
        Err(Error::NotFound)
    ));
    // Events of inherited findings are readable as such.
    let inherited = finding_events::Entity::find()
        .filter(finding_events::Column::Kind.eq("inherited"))
        .all(&fixture.database)
        .await
        .unwrap();
    assert_eq!(inherited.len(), 0, "the unnamed version had no finding yet");
}

/// A user with this role in the fixture's organization, or in none when `role` is `None`.
async fn user(fixture: &Fixture, username: &str, role: Option<Role>) -> Actor {
    let user = users::create(
        &fixture.database,
        NewUser {
            username: username.to_owned(),
            ..NewUser::default()
        },
        false,
    )
    .await
    .unwrap();
    if let Some(role) = role {
        memberships::add(
            &fixture.database,
            &fixture.owner,
            fixture.organization,
            username,
            role,
        )
        .await
        .unwrap();
    }
    Actor::from_user(&user)
}

#[tokio::test]
async fn inactive_versions_are_left_out_until_made_active_again() {
    let fixture = Fixture::new().await;
    webhook(&fixture).await;
    let project = fixture
        .upload(Some("1.0"), None, &[LODASH])
        .await
        .project_id;
    fixture.upload(Some("2.0"), None, &[LODASH]).await;
    fixture.upload(Some("3.0"), None, &[EXPRESS]).await;
    fixture.run().await;
    let open = |fixture: &Fixture| {
        let database = fixture.database.clone();
        let owner = fixture.owner;
        let organization = fixture.organization;
        async move {
            findings::overview(&database, &owner, organization, 30)
                .await
                .unwrap()[0]
                .open
                .total()
        }
    };
    let project_versions = |matches: Vec<inventory::ComponentMatch>| -> Vec<(String, bool)> {
        matches
            .into_iter()
            .map(|component| (component.project_version, component.project_version_active))
            .collect()
    };
    assert_eq!(open(&fixture).await, 1, "one issue across versions");
    assert_eq!(
        findings::open_counts(&fixture.database)
            .await
            .unwrap()
            .total(),
        2
    );
    // A package in two versions is one match per version, each naming its version.
    assert_eq!(
        project_versions(
            inventory::search(&fixture.database, &fixture.owner, "lodash")
                .await
                .unwrap()
        ),
        [("1.0".to_owned(), true), ("2.0".to_owned(), true)]
    );

    for version in ["1.0", "2.0"] {
        let inactive =
            versions::set_active(&fixture.database, &fixture.owner, project, version, false)
                .await
                .unwrap();
        assert!(!inactive.active);
    }
    // Neither counted, searched, nor reported in metrics...
    assert_eq!(open(&fixture).await, 0);
    assert_eq!(
        findings::open_counts(&fixture.database)
            .await
            .unwrap()
            .total(),
        0
    );
    assert_eq!(
        inventory::search(&fixture.database, &fixture.owner, "lodash")
            .await
            .unwrap(),
        []
    );
    // ...unless asked for, and still readable and exportable.
    assert_eq!(
        project_versions(
            inventory::search_versions(&fixture.database, &fixture.owner, "lodash", "", true)
                .await
                .unwrap()
                .matches
        ),
        [("1.0".to_owned(), false), ("2.0".to_owned(), false)]
    );
    assert_eq!(fixture.findings(project, "1.0").await.len(), 1);
    let listed = versions::list(&fixture.database, &fixture.owner, project)
        .await
        .unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|version| (version.name.as_str(), version.active, version.open.total()))
            .collect::<Vec<_>>(),
        [("3.0", true, 0), ("2.0", false, 1), ("1.0", false, 1)]
    );
    let token = tokens::authenticate(&fixture.database, &fixture.secret)
        .await
        .unwrap()
        .unwrap();
    let document = vex::export(&fixture.database, &token, "acme", "web", Some("1.0"))
        .await
        .unwrap();
    assert_eq!(document.vulnerabilities.len(), 1);

    // ...nor evaluated or announced.
    fixture.source.publish(
        json!({
            "id": "GHSA-p6mc-m468-83gw",
            "modified": "2024-03-01T00:00:00Z",
            "summary": "Prototype pollution in lodash",
            "database_specific": {"severity": "MODERATE"}
        }),
        &[LODASH],
    );
    let run = fixture.run().await;
    assert!(run.succeeded());
    assert_eq!(run.new_findings, Vec::new());
    assert_eq!(fixture.findings(project, "1.0").await.len(), 1);

    // Active again, the version catches up at the next run, which announces what it missed.
    versions::set_active(&fixture.database, &fixture.owner, project, "1.0", true)
        .await
        .unwrap();
    let run = fixture.run().await;
    assert_eq!(run.new_findings.len(), 1);
    assert_eq!(run.new_findings[0].version, "1.0");
    assert_eq!(run.new_findings[0].vulnerability_id, "GHSA-p6mc-m468-83gw");
    let deliveries = run_deliveries(&fixture, &run).await;
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].payload.findings[0].versions, ["1.0"]);
    assert_eq!(open(&fixture).await, 2);
    // 2.0 stays as it was.
    assert_eq!(fixture.findings(project, "2.0").await.len(), 1);
}

#[tokio::test]
async fn the_latest_version_stays_active() {
    let fixture = Fixture::new().await;
    let project = fixture
        .upload(Some("1.0"), None, &[EXPRESS])
        .await
        .project_id;
    fixture.upload(Some("2.0"), None, &[EXPRESS]).await;
    let set_active = |name: &'static str, active: bool| {
        versions::set_active(&fixture.database, &fixture.owner, project, name, active)
    };
    let set_latest =
        |name: &'static str| versions::set_latest(&fixture.database, &fixture.owner, project, name);

    let refused = set_active("2.0", false).await;
    assert!(
        matches!(
            refused,
            Err(Error::Conflict(Problem::LatestVersionInactive))
        ),
        "{refused:?}"
    );
    set_active("1.0", false).await.unwrap();
    let refused = set_latest("1.0").await;
    assert!(
        matches!(
            refused,
            Err(Error::Conflict(Problem::InactiveVersionLatest))
        ),
        "{refused:?}"
    );
    assert_eq!(fixture.latest().await, "2.0");

    set_active("1.0", true).await.unwrap();
    let latest = set_latest("1.0").await.unwrap();
    assert!(latest.latest);
    assert_eq!(fixture.latest().await, "1.0");
    assert_eq!(
        versions::find(&fixture.database, &fixture.owner, project, None)
            .await
            .unwrap()
            .name,
        "1.0"
    );
    // Marking the latest again, or making an active version active, changes nothing.
    set_latest("1.0").await.unwrap();
    set_active("1.0", true).await.unwrap();
    assert_eq!(fixture.latest().await, "1.0");
    set_active("2.0", false).await.unwrap();
    // An upload with latest=true to an inactive version reactivates it.
    fixture.upload(Some("2.0"), Some(true), &[EXPRESS]).await;
    let versions = fixture.versions().await;
    assert!(versions.iter().all(|version| version.active));
    assert_eq!(fixture.latest().await, "2.0");

    assert_eq!(
        Problem::LatestVersionInactive.to_string(),
        "the latest version cannot be made inactive: mark another version latest first"
    );
    assert_eq!(
        Problem::InactiveVersionLatest.to_string(),
        "an inactive version cannot be the latest: make it active first"
    );
}

#[tokio::test]
async fn deleting_a_version_deletes_what_it_holds() {
    let fixture = Fixture::new().await;
    let project = fixture
        .upload(Some("1.0"), None, &[LODASH, MINIMIST])
        .await
        .project_id;
    fixture.run().await;
    let lodash = fixture
        .findings(project, "1.0")
        .await
        .into_iter()
        .find(|finding| finding.purl == LODASH)
        .unwrap();
    findings::ignore(
        &fixture.database,
        &fixture.owner,
        lodash.id,
        "not reachable",
        None,
        None,
    )
    .await
    .unwrap();
    fixture.upload(Some("2.0"), None, &[LODASH]).await;
    fixture.run().await;
    let delete =
        |name: &'static str| versions::delete(&fixture.database, &fixture.owner, project, name);

    let refused = delete("2.0").await;
    assert!(
        matches!(refused, Err(Error::Conflict(Problem::LatestVersionDeleted))),
        "{refused:?}"
    );
    delete("1.0").await.unwrap();
    assert!(matches!(delete("1.0").await, Err(Error::NotFound)));
    let remaining = fixture.versions().await;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].name, "2.0");
    assert!(matches!(
        findings::list_in_version(
            &fixture.database,
            &fixture.owner,
            project,
            Some("1.0"),
            &Filter::default()
        )
        .await,
        Err(Error::NotFound)
    ));
    let finding_versions: Vec<Option<i64>> = findings_entity::Entity::find()
        .all(&fixture.database)
        .await
        .unwrap()
        .into_iter()
        .map(|finding| finding.version_id)
        .collect();
    assert_eq!(finding_versions, [Some(remaining[0].id); 2]);
    // The events of the deleted findings went with them.
    let finding_ids: Vec<i64> = findings_entity::Entity::find()
        .all(&fixture.database)
        .await
        .unwrap()
        .into_iter()
        .map(|finding| finding.id)
        .collect();
    let events = finding_events::Entity::find()
        .all(&fixture.database)
        .await
        .unwrap();
    assert!(!events.is_empty());
    assert!(
        events
            .iter()
            .all(|event| finding_ids.contains(&event.finding_id))
    );
    let uploads = inventory::uploads(&fixture.database, &fixture.owner, project)
        .await
        .unwrap();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0].version_id, Some(remaining[0].id));
    // The copy of the ignored finding in 2.0 keeps its triage.
    let copy = fixture
        .findings(project, "2.0")
        .await
        .into_iter()
        .find(|finding| finding.purl == LODASH)
        .unwrap();
    assert_eq!(copy.status, Status::Ignored);

    let refused = delete("2.0").await;
    assert!(
        matches!(refused, Err(Error::Conflict(Problem::LastVersion))),
        "{refused:?}"
    );
    assert_eq!(
        Problem::LastVersion.to_string(),
        "a project keeps at least one version: delete the project instead"
    );
    assert_eq!(
        Problem::LatestVersionDeleted.to_string(),
        "the latest version cannot be deleted: mark another version latest first"
    );
}

#[tokio::test]
async fn only_project_managers_change_versions() {
    let fixture = Fixture::new().await;
    let project = fixture
        .upload(Some("1.0"), None, &[EXPRESS])
        .await
        .project_id;
    fixture.upload(Some("2.0"), None, &[EXPRESS]).await;
    for (actor, refusal) in [
        (
            user(&fixture, "viewer", Some(Role::Viewer)).await,
            "forbidden",
        ),
        (
            user(&fixture, "member", Some(Role::Member)).await,
            "forbidden",
        ),
        (user(&fixture, "stranger", None).await, "not found"),
    ] {
        let outcomes = [
            versions::set_active(&fixture.database, &actor, project, "1.0", false)
                .await
                .map(|_| ()),
            versions::set_latest(&fixture.database, &actor, project, "1.0")
                .await
                .map(|_| ()),
            versions::delete(&fixture.database, &actor, project, "1.0").await,
        ];
        for outcome in outcomes {
            let expected = match refusal {
                "forbidden" => matches!(outcome, Err(Error::Forbidden)),
                _ => matches!(outcome, Err(Error::NotFound)),
            };
            assert!(expected, "{refusal}: {outcome:?}");
        }
    }
    // Unknown versions are not found.
    assert!(matches!(
        versions::delete(&fixture.database, &fixture.owner, project, "9.9").await,
        Err(Error::NotFound)
    ));
    let versions = fixture.versions().await;
    assert_eq!(versions.len(), 2);
    assert!(versions.iter().all(|version| version.active));
    assert_eq!(fixture.latest().await, "2.0");
}

#[tokio::test]
async fn a_finding_lists_every_version_of_its_project() {
    let fixture = Fixture::new().await;
    // Another advisory for the same CVE, filed under its own identifier for lodash-es.
    fixture.source.publish(
        json!({
            "id": "GHSA-29mw-wpgm-hmr9",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["cve-2021-23337"],
            "database_specific": {"severity": "HIGH"}
        }),
        &[LODASH_ES],
    );
    let project = fixture
        .upload(Some("1.0"), None, &[LODASH])
        .await
        .project_id;
    fixture.run().await;
    // 2.0 inherits the open finding, then ignores it; 3.0 inherits the ignore, then fixes it.
    fixture.upload(Some("2.0"), None, &[LODASH]).await;
    let ignored = fixture.findings(project, "2.0").await[0].clone();
    findings::ignore(
        &fixture.database,
        &fixture.owner,
        ignored.id,
        "behind the proxy",
        None,
        None,
    )
    .await
    .unwrap();
    fixture.upload(Some("3.0"), None, &[EXPRESS]).await;
    fixture.run().await;
    // Created after 3.0's run fixed its copy, so they inherit nothing.
    fixture
        .upload(Some("0.9"), Some(false), &[EXPRESS, LODASH_ES])
        .await;
    fixture.upload(Some("0.8"), Some(false), &[EXPRESS]).await;
    fixture.run().await;
    versions::set_active(&fixture.database, &fixture.owner, project, "1.0", false)
        .await
        .unwrap();

    let detail = findings::detail(&fixture.database, &fixture.owner, ignored.id)
        .await
        .unwrap();
    let id_of = |version: &str, purl: &str| {
        let fixture = &fixture;
        let version = version.to_owned();
        let purl = purl.to_owned();
        async move {
            fixture
                .findings(project, &version)
                .await
                .into_iter()
                .find(|finding| finding.purl == purl)
                .map(|finding| finding.id)
        }
    };
    let rows: Vec<(String, VersionStatus, Option<i64>, bool, bool, bool)> = detail
        .versions
        .iter()
        .map(|version| {
            (
                version.version.clone(),
                version.status,
                version.finding_id,
                version.latest,
                version.active,
                version.current,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (
                "0.8".to_owned(),
                VersionStatus::NotAffected,
                None,
                false,
                true,
                false
            ),
            (
                "0.9".to_owned(),
                VersionStatus::Open,
                id_of("0.9", LODASH_ES).await,
                false,
                true,
                false
            ),
            (
                "3.0".to_owned(),
                VersionStatus::Fixed,
                id_of("3.0", LODASH).await,
                true,
                true,
                false
            ),
            (
                "2.0".to_owned(),
                VersionStatus::Ignored,
                Some(ignored.id),
                false,
                true,
                true
            ),
            (
                "1.0".to_owned(),
                VersionStatus::Open,
                id_of("1.0", LODASH).await,
                false,
                false,
                false
            ),
        ]
    );
    // Other components affected name their version; inactive versions are left out.
    let affected: Vec<(String, String, Status)> = detail
        .affected_components
        .iter()
        .map(|component| {
            (
                component.version.clone(),
                component.purl.clone(),
                component.status,
            )
        })
        .collect();
    assert_eq!(
        affected,
        [("3.0".to_owned(), LODASH.to_owned(), Status::Fixed)]
    );
}

/// Uploads an SBOM to `acme/web` at `version`, with an end of support.
async fn upload_ending(
    fixture: &Fixture,
    version: &str,
    support_ends_on: Option<NaiveDate>,
) -> UploadOutcome {
    let token = tokens::authenticate(&fixture.database, &fixture.secret)
        .await
        .unwrap()
        .unwrap();
    let document = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [{"type": "library", "name": "express", "purl": EXPRESS}],
    });
    inventory::ingest(
        &fixture.database,
        &token,
        "acme",
        "web",
        inventory::parse(document.to_string().as_bytes()).unwrap(),
        UploadSource {
            version: Some(version.to_owned()),
            support_ends_on,
            ..UploadSource::default()
        },
    )
    .await
    .unwrap()
}

fn date(text: &str) -> NaiveDate {
    text.parse().unwrap()
}

#[tokio::test]
async fn a_version_is_supported_until_the_end_of_its_last_day() {
    let fixture = Fixture::new().await;
    fixture.upload(Some("1.0"), None, &[EXPRESS]).await;
    let mut version = fixture.versions().await.remove(0);
    let today = date("2027-03-15");

    // No declared end of support: supported as long as the version is active.
    assert_eq!(version.support_ends_on, None);
    assert!(versions::is_supported(&version, today));

    // The end of support is the last supported day, inclusive.
    version.support_ends_on = Some(date("2027-03-16"));
    assert!(versions::is_supported(&version, today), "tomorrow");
    version.support_ends_on = Some(today);
    assert!(versions::is_supported(&version, today), "today");
    version.support_ends_on = Some(date("2027-03-14"));
    assert!(!versions::is_supported(&version, today), "yesterday");

    // An inactive version is never supported, whatever its date says.
    version.support_ends_on = Some(date("2030-01-01"));
    version.active = false;
    assert!(!versions::is_supported(&version, today));
    version.support_ends_on = None;
    assert!(!versions::is_supported(&version, today));
}

#[tokio::test]
async fn the_end_of_support_is_stored_and_cleared() {
    let fixture = Fixture::new().await;
    let project = fixture
        .upload(Some("1.0"), None, &[EXPRESS])
        .await
        .project_id;
    fixture.upload(Some("2.0"), None, &[EXPRESS]).await;

    let version = versions::set_support_end(
        &fixture.database,
        &fixture.owner,
        project,
        "1.0",
        Some(date("2027-06-30")),
    )
    .await
    .unwrap();
    assert_eq!(version.support_ends_on, Some(date("2027-06-30")));
    // A past date is accepted: it records a version that is out of support.
    let version = versions::set_support_end(
        &fixture.database,
        &fixture.owner,
        project,
        "1.0",
        Some(date("2020-01-01")),
    )
    .await
    .unwrap();
    assert_eq!(version.support_ends_on, Some(date("2020-01-01")));
    // Other versions keep theirs, and the date survives a read.
    let stored = fixture.versions().await;
    assert_eq!(stored[0].support_ends_on, Some(date("2020-01-01")));
    assert_eq!(stored[1].support_ends_on, None);
    let version =
        versions::set_support_end(&fixture.database, &fixture.owner, project, "1.0", None)
            .await
            .unwrap();
    assert_eq!(version.support_ends_on, None);
    assert!(matches!(
        versions::set_support_end(&fixture.database, &fixture.owner, project, "9.9", None).await,
        Err(Error::NotFound)
    ));
}

#[tokio::test]
async fn only_project_managers_set_the_end_of_support() {
    let fixture = Fixture::new().await;
    let project = fixture
        .upload(Some("1.0"), None, &[EXPRESS])
        .await
        .project_id;
    let set = |actor: Actor| {
        let database = fixture.database.clone();
        async move {
            versions::set_support_end(&database, &actor, project, "1.0", Some(date("2027-06-30")))
                .await
        }
    };
    for (username, role) in [("viewer", Role::Viewer), ("member", Role::Member)] {
        let outcome = set(user(&fixture, username, Some(role)).await).await;
        assert!(
            matches!(outcome, Err(Error::Forbidden)),
            "{role}: {outcome:?}"
        );
    }
    let outcome = set(user(&fixture, "stranger", None).await).await;
    assert!(matches!(outcome, Err(Error::NotFound)), "{outcome:?}");
    assert_eq!(fixture.versions().await[0].support_ends_on, None);

    for (username, role) in [("admin", Role::Admin), ("second-owner", Role::Owner)] {
        let version = set(user(&fixture, username, Some(role)).await)
            .await
            .unwrap();
        assert_eq!(version.support_ends_on, Some(date("2027-06-30")), "{role}");
    }
}

#[tokio::test]
async fn the_cap_makes_versions_out_of_support_inactive_first() {
    let fixture = Fixture::new().await;
    // The unnamed version is the latest, so it stays.
    let outcome = fixture.upload(None, None, &[EXPRESS]).await;
    let start = Utc::now().fixed_offset() - Duration::days(400);
    // 1.1 is the oldest upload and its support goes on; 1.2 and 1.30 are out of support.
    let ends_on = |number: u64| match number {
        1 => Some(date("2999-12-31")),
        2 | 30 => Some(date("2000-01-01")),
        _ => None,
    };
    for number in 1..versions::MAXIMUM_ACTIVE {
        let created_at = start + Duration::days(i64::try_from(number).unwrap());
        project_versions::ActiveModel {
            project_id: Set(outcome.project_id),
            name: Set(format!("1.{number}")),
            latest: Set(false),
            active: Set(true),
            created_at: Set(created_at),
            last_upload_at: Set(Some(created_at)),
            dependencies_partial: Set(false),
            support_ends_on: Set(ends_on(number)),
            ..Default::default()
        }
        .insert(&fixture.database)
        .await
        .unwrap();
    }
    let inactive = || async {
        fixture
            .versions()
            .await
            .into_iter()
            .filter(|version| !version.active)
            .map(|version| version.name)
            .collect::<Vec<_>>()
    };

    // The oldest upload is 1.1, but it is supported: 1.2 is out of support and goes instead.
    fixture.upload(Some("2.0"), Some(false), &[EXPRESS]).await;
    assert_eq!(inactive().await, ["1.2"]);
    fixture.upload(Some("2.1"), Some(false), &[EXPRESS]).await;
    assert_eq!(inactive().await, ["1.2", "1.30"]);
    // Nothing is out of support any more: the oldest upload goes, supported or not.
    fixture.upload(Some("2.2"), Some(false), &[EXPRESS]).await;
    assert_eq!(inactive().await, ["1.1", "1.2", "1.30"]);
}

/// Records the advance notice sent for the first version, as a scheduled run does.
async fn record_notice(fixture: &Fixture, notice_days: Option<i64>) {
    let mut version: project_versions::ActiveModel = fixture.versions().await.remove(0).into();
    version.support_notice_days = Set(notice_days);
    version.update(&fixture.database).await.unwrap();
}

#[tokio::test]
async fn a_new_end_of_support_resets_the_notice_record() {
    let fixture = Fixture::new().await;
    let project = fixture
        .upload(Some("1.0"), None, &[EXPRESS])
        .await
        .project_id;
    let set = |support_ends_on: Option<NaiveDate>| {
        versions::set_support_end(
            &fixture.database,
            &fixture.owner,
            project,
            "1.0",
            support_ends_on,
        )
    };
    set(Some(date("2027-06-30"))).await.unwrap();
    record_notice(&fixture, Some(7)).await;

    // The same date changes nothing: the notice already sent still counts.
    let version = set(Some(date("2027-06-30"))).await.unwrap();
    assert_eq!(version.support_notice_days, Some(7));
    // A new date is announced again.
    let version = set(Some(date("2027-12-31"))).await.unwrap();
    assert_eq!(version.support_notice_days, None);
    record_notice(&fixture, Some(7)).await;
    // So is clearing the date, so that a later date starts from nothing.
    let version = set(None).await.unwrap();
    assert_eq!(version.support_notice_days, None);
}

#[tokio::test]
async fn an_upload_can_set_the_end_of_support_of_its_version() {
    let fixture = Fixture::new().await;

    // The parameter creates the version with its date, and the project with it.
    let created = upload_ending(&fixture, "1.0", Some(date("2027-06-30"))).await;
    assert!(created.version_created);
    let stored = fixture.versions().await;
    assert_eq!(stored[0].support_ends_on, Some(date("2027-06-30")));

    // Without the parameter, an upload leaves the date alone.
    upload_ending(&fixture, "1.0", None).await;
    assert_eq!(
        fixture.versions().await[0].support_ends_on,
        Some(date("2027-06-30"))
    );
    // Another version has its own date.
    upload_ending(&fixture, "2.0", None).await;
    let stored = fixture.versions().await;
    assert_eq!(stored[1].support_ends_on, None);

    // A different date replaces it and resets the notice record; the same date does not.
    let mut version: project_versions::ActiveModel = stored[0].clone().into();
    version.support_notice_days = Set(Some(7));
    version.update(&fixture.database).await.unwrap();
    upload_ending(&fixture, "1.0", Some(date("2027-06-30"))).await;
    assert_eq!(fixture.versions().await[0].support_notice_days, Some(7));
    upload_ending(&fixture, "1.0", Some(date("2028-06-30"))).await;
    let stored = fixture.versions().await;
    assert_eq!(stored[0].support_ends_on, Some(date("2028-06-30")));
    assert_eq!(stored[0].support_notice_days, None);
}

#[tokio::test]
async fn the_version_list_says_which_versions_are_supported() {
    let fixture = Fixture::new().await;
    let project = upload_ending(&fixture, "1.0", Some(date("2000-01-01")))
        .await
        .project_id;
    upload_ending(&fixture, "2.0", Some(date("2999-12-31"))).await;
    fixture.upload(Some("3.0"), None, &[EXPRESS]).await;
    versions::set_active(&fixture.database, &fixture.owner, project, "2.0", false)
        .await
        .unwrap();

    let listed = versions::list(&fixture.database, &fixture.owner, project)
        .await
        .unwrap();
    let support: Vec<_> = listed
        .iter()
        .map(|version| {
            (
                version.name.as_str(),
                version.support_ends_on.map(|date| date.to_string()),
                version.supported,
            )
        })
        .collect();
    // Newest first. 1.0 ended; 2.0 would be supported but is inactive; 3.0 declares none.
    assert_eq!(
        support,
        [
            ("3.0", None, true),
            ("2.0", Some("2999-12-31".to_owned()), false),
            ("1.0", Some("2000-01-01".to_owned()), false),
        ]
    );
}

/// Sets the end of support of a version of the project the fixture uploads to.
async fn end_support(fixture: &Fixture, project: i64, version: &str, ends_on: Option<&str>) {
    versions::set_support_end(
        &fixture.database,
        &fixture.owner,
        project,
        version,
        ends_on.map(date),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn findings_of_versions_out_of_support_are_not_announced() {
    let fixture = Fixture::new().await;
    webhook(&fixture).await;
    let project = fixture.upload(None, None, &[EXPRESS]).await.project_id;
    fixture.upload(Some("2.0"), None, &[EXPRESS]).await;
    fixture.upload(Some("1.0"), Some(false), &[EXPRESS]).await;
    fixture.run().await;
    // 1.0 is out of support, 2.0 is supported until a far date, the unnamed version declares
    // none.
    end_support(&fixture, project, "1.0", Some("2000-01-01")).await;
    end_support(&fixture, project, "2.0", Some("2999-12-31")).await;

    fixture.source.publish(
        json!({
            "id": "GHSA-rv95-896h-c2vc",
            "modified": "2024-03-01T00:00:00Z",
            "summary": "Open redirect in express",
            "database_specific": {"severity": "MODERATE"}
        }),
        &[EXPRESS],
    );
    let run = fixture.run().await;
    assert_eq!(
        run.new_findings.len(),
        3,
        "the run opens one finding per version"
    );
    let deliveries = run_deliveries(&fixture, &run).await;
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].payload.findings.len(), 1);
    // The entry names the supported versions only.
    assert_eq!(deliveries[0].payload.findings[0].versions, ["", "2.0"]);

    // The findings of 1.0 are still stored and open: only the announcement is left out.
    let open = fixture.findings(project, "1.0").await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].status, Status::Open);
}

#[tokio::test]
async fn nothing_is_announced_when_only_versions_out_of_support_are_affected() {
    let fixture = Fixture::new().await;
    webhook(&fixture).await;
    let project = fixture
        .upload(Some("1.0"), None, &[LODASH])
        .await
        .project_id;
    fixture.upload(Some("2.0"), None, &[EXPRESS]).await;
    fixture.run().await;
    end_support(&fixture, project, "1.0", Some("2000-01-01")).await;
    fixture.source.publish(
        json!({
            "id": "GHSA-p6mc-m468-83gw",
            "modified": "2024-03-01T00:00:00Z",
            "database_specific": {"severity": "HIGH"}
        }),
        &[LODASH],
    );
    let run = fixture.run().await;
    assert_eq!(run.new_findings.len(), 1);
    assert_eq!(run_deliveries(&fixture, &run).await.len(), 0);

    // The end of the support day is still supported: nothing is dropped on that day.
    end_support(
        &fixture,
        project,
        "1.0",
        Some(&Utc::now().date_naive().to_string()),
    )
    .await;
    fixture.source.publish(
        json!({
            "id": "GHSA-29mw-wpgm-hmr9",
            "modified": "2024-04-01T00:00:00Z",
            "database_specific": {"severity": "HIGH"}
        }),
        &[LODASH],
    );
    let run = fixture.run().await;
    assert_eq!(run.new_findings.len(), 1);
    assert_eq!(run_deliveries(&fixture, &run).await.len(), 1);
}

#[tokio::test]
async fn known_exploited_findings_of_unsupported_versions_are_still_announced() {
    let fixture = Fixture::new().await;
    webhook(&fixture).await;
    let project = fixture
        .upload(Some("1.0"), None, &[LODASH])
        .await
        .project_id;
    fixture.upload(Some("2.0"), None, &[LODASH]).await;
    fixture.run().await;
    end_support(&fixture, project, "1.0", Some("2000-01-01")).await;
    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-23337".to_owned()),
        known_exploited: Set(true),
        kev_date_added: Set(Some("2022-03-01".to_owned())),
        kev_due_date: Set(Some("2022-03-22".to_owned())),
        kev_ransomware: Set(false),
        ..Default::default()
    }
    .insert(&fixture.database)
    .await
    .unwrap();

    // An actively exploited vulnerability is announced for every version on the market, the
    // one out of support included.
    let run = fixture.run().await;
    let deliveries = run_deliveries(&fixture, &run).await;
    assert_eq!(deliveries.len(), 1);
    let findings = &deliveries[0].payload.findings;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].reason, "exploited");
    assert_eq!(findings[0].versions, ["1.0", "2.0"]);
    let unnotified = findings_entity::Entity::find()
        .filter(findings_entity::Column::ExploitedNotifiedAt.is_null())
        .all(&fixture.database)
        .await
        .unwrap();
    assert_eq!(unnotified, Vec::new(), "every row is marked notified");
    // Once: extending the support does not send it again.
    end_support(&fixture, project, "1.0", Some("2999-12-31")).await;
    let run = fixture.run().await;
    assert_eq!(run_deliveries(&fixture, &run).await.len(), 0);
}

/// A version of the project, read back by name.
async fn stored(fixture: &Fixture, name: &str) -> project_versions::Model {
    fixture
        .versions()
        .await
        .into_iter()
        .find(|version| version.name == name)
        .unwrap()
}

/// The date `days` days from today, as text.
fn in_days(days: i64) -> String {
    (Utc::now().date_naive() + Duration::days(days)).to_string()
}

fn announcements(
    fixture: &Fixture,
    steps: &[u32],
    email: bool,
) -> impl Future<Output = Vec<notifications::Delivery<notifications::SupportEndingPayload>>> {
    let database = fixture.database.clone();
    let steps = steps.to_vec();
    async move {
        notifications::support_ending_deliveries(
            &database,
            &steps,
            &"https://nanobom.example.org/".parse().unwrap(),
            email,
        )
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn the_notice_step_is_the_smallest_one_not_yet_announced() {
    let fixture = Fixture::new().await;
    fixture.upload(Some("1.0"), None, &[EXPRESS]).await;
    let mut version = stored(&fixture, "1.0").await;
    let today = date("2027-03-15");
    let steps = [90, 30, 7];
    let step = |version: &project_versions::Model| versions::notice_step(version, &steps, today);

    // Nothing declared, or too far away.
    assert_eq!(step(&version), None);
    version.support_ends_on = Some(date("2027-08-01"));
    assert_eq!(step(&version), None, "139 days away");
    // The nearest step wins, and covers the larger ones.
    version.support_ends_on = Some(date("2027-05-20"));
    assert_eq!(step(&version), Some(90), "66 days away");
    version.support_ends_on = Some(date("2027-04-10"));
    assert_eq!(step(&version), Some(30), "26 days away");
    version.support_ends_on = Some(date("2027-03-18"));
    assert_eq!(
        step(&version),
        Some(7),
        "3 days away: one notice, not three"
    );
    // The boundaries: a step is reached exactly N days before, and the last day counts.
    version.support_ends_on = Some(date("2027-06-13"));
    assert_eq!(step(&version), Some(90), "90 days away");
    version.support_ends_on = Some(date("2027-03-15"));
    assert_eq!(step(&version), Some(7), "the last supported day");
    version.support_ends_on = Some(date("2027-03-14"));
    assert_eq!(step(&version), None, "yesterday");
    // Steps already announced do not come back; the next smaller one does.
    version.support_ends_on = Some(date("2027-04-10"));
    version.support_notice_days = Some(30);
    assert_eq!(step(&version), None);
    version.support_ends_on = Some(date("2027-03-18"));
    assert_eq!(step(&version), Some(7));
    version.support_notice_days = Some(7);
    assert_eq!(step(&version), None);
    // Inactive versions are not announced, and a step of zero is ignored.
    version.support_notice_days = None;
    version.active = false;
    assert_eq!(step(&version), None);
    version.active = true;
    assert_eq!(versions::notice_step(&version, &[0], today), None);
    assert_eq!(versions::notice_step(&version, &[], today), None);
}

#[tokio::test]
async fn a_version_near_its_end_of_support_is_announced_once_per_step() {
    let fixture = Fixture::new().await;
    webhook(&fixture).await;
    let project = fixture
        .upload(Some("1.0"), None, &[EXPRESS])
        .await
        .project_id;
    fixture.upload(Some("2.0"), None, &[EXPRESS]).await;
    end_support(&fixture, project, "1.0", Some(&in_days(20))).await;
    // Far away: not announced. Past and undeclared ends are covered by other tests.
    end_support(&fixture, project, "2.0", Some(&in_days(200))).await;

    let deliveries = announcements(&fixture, &[30, 7], false).await;
    assert_eq!(deliveries.len(), 1);
    let payload = &deliveries[0].payload;
    assert_eq!(payload.event, "versions.support_ending");
    assert_eq!(payload.organization.slug, "acme");
    assert_eq!(payload.versions.len(), 1);
    let listed = &payload.versions[0];
    assert_eq!(listed.project, "web");
    assert_eq!(listed.version, "1.0");
    assert_eq!(listed.support_ends_on.to_string(), in_days(20));
    assert_eq!(listed.days_left, 20);
    assert_eq!(
        listed.url,
        "https://nanobom.example.org/organizations/acme/projects/web?version=1.0"
    );
    assert_eq!(stored(&fixture, "1.0").await.support_notice_days, Some(30));
    assert_eq!(stored(&fixture, "2.0").await.support_notice_days, None);

    // The step is recorded: the next call has nothing to announce.
    assert_eq!(announcements(&fixture, &[30, 7], false).await.len(), 0);

    // Time passes: the version comes within the next step.
    let mut version: project_versions::ActiveModel = stored(&fixture, "1.0").await.into();
    version.support_ends_on = Set(Some(date(&in_days(5))));
    version.update(&fixture.database).await.unwrap();
    let deliveries = announcements(&fixture, &[30, 7], false).await;
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].payload.versions[0].days_left, 5);
    assert_eq!(stored(&fixture, "1.0").await.support_notice_days, Some(7));
    assert_eq!(announcements(&fixture, &[30, 7], false).await.len(), 0);

    // A new end of support is announced again.
    end_support(&fixture, project, "1.0", Some(&in_days(10))).await;
    assert_eq!(announcements(&fixture, &[30, 7], false).await.len(), 1);
    // No steps, or only zero: the feature is off.
    end_support(&fixture, project, "1.0", Some(&in_days(3))).await;
    assert_eq!(announcements(&fixture, &[], false).await.len(), 0);
    assert_eq!(announcements(&fixture, &[0], false).await.len(), 0);
}

#[tokio::test]
async fn announcements_follow_the_destinations_and_the_states_of_versions() {
    let fixture = Fixture::new().await;
    let project = fixture
        .upload(Some("1.0"), None, &[EXPRESS])
        .await
        .project_id;
    fixture.upload(Some("2.0"), None, &[EXPRESS]).await;
    end_support(&fixture, project, "1.0", Some(&in_days(10))).await;

    // No destination: nothing is sent and nothing is recorded, so a destination enabled later
    // still hears about it.
    assert_eq!(announcements(&fixture, &[30], false).await.len(), 0);
    assert_eq!(stored(&fixture, "1.0").await.support_notice_days, None);
    // A webhook that wants known exploited findings of high severity only still gets it:
    // this is not a finding.
    notifications::set(
        &fixture.database,
        &fixture.owner,
        fixture.organization,
        &Webhook {
            url: "https://hooks.example.org/nanobom".to_owned(),
            minimum_severity: Severity::Critical,
            enabled: true,
            exploited_only: true,
            format: Format::Json,
        },
    )
    .await
    .unwrap();
    assert_eq!(announcements(&fixture, &[30], false).await.len(), 1);

    // An inactive version, and a version already out of support, are not announced.
    end_support(&fixture, project, "1.0", Some(&in_days(10))).await;
    versions::set_active(&fixture.database, &fixture.owner, project, "1.0", false)
        .await
        .unwrap();
    assert_eq!(announcements(&fixture, &[30], false).await.len(), 0);
    versions::set_active(&fixture.database, &fixture.owner, project, "1.0", true)
        .await
        .unwrap();
    end_support(&fixture, project, "1.0", Some(&in_days(-1))).await;
    assert_eq!(announcements(&fixture, &[30], false).await.len(), 0);
}

#[tokio::test]
async fn announcements_are_rendered_for_every_destination() {
    let fixture = Fixture::new().await;
    webhook(&fixture).await;
    let project = fixture.upload(None, None, &[EXPRESS]).await.project_id;
    end_support(&fixture, project, "", Some(&in_days(0))).await;
    let deliveries = announcements(&fixture, &[30], false).await;
    let payload = &deliveries[0].payload;

    let json: serde_json::Value = serde_json::from_str(&payload.render(Format::Json)).unwrap();
    assert_eq!(json["event"], "versions.support_ending");
    assert_eq!(json["versions"][0]["version"], "");
    assert_eq!(json["versions"][0]["days_left"], 0);
    assert_eq!(json["versions"][0]["support_ends_on"], in_days(0));
    let slack: serde_json::Value = serde_json::from_str(&payload.render(Format::Slack)).unwrap();
    assert_eq!(slack["text"], "Acme: the support of 1 version ends soon");
    let section = slack["blocks"].to_string();
    assert!(section.contains("`unnamed version`"), "{section}");
    assert!(section.contains("last supported day is today"), "{section}");
    let teams = payload.render(Format::Teams);
    assert!(
        teams.contains("the support of 1 version ends soon"),
        "{teams}"
    );
    assert!(teams.contains("unnamed version"), "{teams}");

    let english = payload
        .email(nanobom_domain::email::Language::English)
        .unwrap();
    assert_eq!(
        english.subject,
        "nanobom: the support of 1 version ends soon"
    );
    assert!(
        english.text.contains("last supported day is today"),
        "{}",
        english.text
    );
    let french = payload
        .email(nanobom_domain::email::Language::French)
        .unwrap();
    assert_eq!(
        french.subject,
        "nanobom : le support de 1 version se termine bientôt"
    );
    assert!(french.text.contains("version sans nom"), "{}", french.text);
}
