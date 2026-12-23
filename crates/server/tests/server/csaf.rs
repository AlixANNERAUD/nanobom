//! The CSAF export of the API.

use crate::common::{TestServer, body_json, body_text, options, sbom_document, server, user};
use axum::{
    body::Body,
    http::{Request, Response, StatusCode, header},
};
use nanobom_domain::{
    access::Actor, csaf, csaf_publisher, organizations, projects, public_pages, tokens,
};
use nanobom_entity::{project_versions, projects as projects_entity};
use sea_orm::{ActiveModelTrait, ActiveValue::Set};
use serde_json::json;

const CSAF: &str = "/api/organizations/acme/projects/web/csaf";
const LODASH: &str = "pkg:npm/lodash@4.17.20";

fn get(path: &str, token: Option<&str>) -> Request<Body> {
    let mut request = Request::get(path);
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    request.body(Body::empty()).unwrap()
}

/// `acme/web` evaluated from the npm fixture, lodash open; returns an organization token.
async fn evaluated_project(server: &TestServer) -> String {
    evaluated_project_of(server).await.1
}

/// [`evaluated_project`], with the organization's owner.
async fn evaluated_project_of(server: &TestServer) -> (Actor, String) {
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["CVE-2021-23337"],
            "summary": "Command Injection in lodash",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}]
        }),
        &[LODASH],
    );
    let owner = user(&server.database, "owner").await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let token = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    let response = server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom?version=1.0&wait=true")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    (owner, token)
}

fn header(response: &Response<Body>, name: header::HeaderName) -> String {
    response.headers()[name].to_str().unwrap().to_owned()
}

#[tokio::test]
async fn tokens_export_a_csaf_document() {
    let server = server(&[]).await;
    let token = evaluated_project(&server).await;

    let response = server.send(get(CSAF, Some(&token))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(&response, header::CONTENT_TYPE), "application/json");
    assert_eq!(
        header(&response, header::CACHE_CONTROL),
        "private, no-cache"
    );
    let disposition = header(&response, header::CONTENT_DISPOSITION);
    let document = body_json(response).await;
    let tracking = &document["document"]["tracking"];
    let id = tracking["id"].as_str().unwrap();
    assert!(id.starts_with("NANOBOM-"), "{id}");
    // The file name of section 5.1 of the specification.
    assert_eq!(
        disposition,
        format!("attachment; filename=\"{}.json\"", id.to_lowercase())
    );
    assert_eq!(document["document"]["category"], "csaf_vex");
    assert_eq!(
        document["document"]["title"],
        "Vulnerability status of web 1.0"
    );
    // By default, the instance publishes under its public URL.
    assert_eq!(
        document["document"]["publisher"],
        json!({ "category": "vendor", "name": "localhost", "namespace": "http://localhost:8080" })
    );
    let vulnerability = &document["vulnerabilities"][0];
    assert_eq!(vulnerability["cve"], "CVE-2021-23337");
    assert_eq!(
        vulnerability["product_status"]["under_investigation"],
        json!([format!("version:{LODASH}")])
    );
}

#[tokio::test]
async fn the_publisher_is_configurable() {
    let server = server(&[
        "--csaf-publisher-name",
        "Acme Product Security",
        "--csaf-publisher-namespace",
        "https://security.acme.example/",
    ])
    .await;
    let token = evaluated_project(&server).await;

    let document = body_json(server.send(get(CSAF, Some(&token))).await).await;
    assert_eq!(
        document["document"]["publisher"],
        json!({
            "category": "vendor",
            "name": "Acme Product Security",
            "namespace": "https://security.acme.example",
        })
    );
}

#[tokio::test]
async fn the_export_needs_a_reader_of_the_project() {
    let server = server(&[]).await;
    let token = evaluated_project(&server).await;

    let response = server.send(get(CSAF, None)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    for path in [
        "/api/organizations/acme/projects/missing/csaf",
        "/api/organizations/acme/projects/web/csaf?version=9.9",
    ] {
        let response = server.send(get(path, Some(&token))).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

/// `acme/web` evaluated, with its public page on; listed in the CSAF provider if `listed`.
/// Returns its owner and identifier.
async fn published_project(server: &TestServer, listed: bool) -> (Actor, i64) {
    let (owner, _) = evaluated_project_of(server).await;
    let organization = organizations::find(&server.database, &owner, "acme")
        .await
        .unwrap();
    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    public_pages::enable(&server.database, &owner, project.id)
        .await
        .unwrap();
    if listed {
        public_pages::set_csaf_listed(
            &server.database,
            &owner,
            project.id,
            true,
            &instance_publisher(),
        )
        .await
        .unwrap();
    }
    (owner, project.id)
}

/// The publisher of a server started without the options that set it.
fn instance_publisher() -> csaf::Publisher {
    nanobom::csaf::publisher(&options(&[]))
}

const PROVIDER: &str = "/.well-known/csaf/";

/// The body of a `200` of the provider, after checking its media type and cache headers.
async fn provider_file(server: &TestServer, path: &str, media_type: &str) -> String {
    let response = server.send(get(&format!("{PROVIDER}{path}"), None)).await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    assert_eq!(
        header(&response, header::CONTENT_TYPE),
        media_type,
        "{path}"
    );
    assert_eq!(
        header(&response, header::CACHE_CONTROL),
        "public, max-age=300"
    );
    assert_eq!(header(&response, header::X_CONTENT_TYPE_OPTIONS), "nosniff");
    body_text(response).await
}

async fn provider_missing(server: &TestServer, path: &str) {
    let response = server.send(get(&format!("{PROVIDER}{path}"), None)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    assert_eq!(header(&response, header::CACHE_CONTROL), "no-store");
}

#[tokio::test]
async fn the_provider_exists_once_a_project_is_listed() {
    let server = server(&[]).await;
    published_project(&server, false).await;

    // A public page alone publishes nothing in the provider.
    for path in ["", "provider-metadata.json", "white/", "white/index.txt"] {
        provider_missing(&server, path).await;
    }
}

#[tokio::test]
async fn the_provider_serves_the_listed_documents() {
    use sha2::{Digest, Sha256};

    let server = server(&[]).await;
    let (_, project) = published_project(&server, true).await;
    const HTML: &str = "text/html; charset=utf-8";
    const TEXT: &str = "text/plain; charset=utf-8";

    let metadata: serde_json::Value = serde_json::from_str(
        &provider_file(&server, "provider-metadata.json", "application/json").await,
    )
    .unwrap();
    assert_eq!(
        metadata["canonical_url"],
        "http://localhost:8080/.well-known/csaf/provider-metadata.json"
    );
    assert_eq!(
        metadata["distributions"],
        json!([{ "directory_url": "http://localhost:8080/.well-known/csaf/white/" }])
    );
    assert_eq!(metadata["role"], "csaf_provider");

    let root = provider_file(&server, "", HTML).await;
    assert!(root.contains("href=\"provider-metadata.json\""), "{root}");
    assert!(root.contains("href=\"white/\""), "{root}");

    // One document, in the folder of its year.
    let index = provider_file(&server, "white/index.txt", TEXT).await;
    let path = index.strip_suffix('\n').expect("one line");
    let (year, name) = path.split_once('/').unwrap();
    assert!(
        name.starts_with("nanobom-") && name.ends_with(".json"),
        "{name}"
    );
    let white = provider_file(&server, "white/", HTML).await;
    for entry in ["index.txt", "changes.csv", &format!("{year}/")] {
        assert!(white.contains(&format!("href=\"{entry}\"")), "{white}");
    }
    let folder = provider_file(&server, &format!("white/{year}/"), HTML).await;
    assert!(folder.contains(&format!("href=\"{name}\"")), "{folder}");
    assert!(
        folder.contains(&format!("href=\"{name}.sha256\"")),
        "{folder}"
    );

    let text = provider_file(&server, &format!("white/{path}"), "application/json").await;
    let document: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        document["document"]["distribution"]["tlp"]["label"],
        "WHITE"
    );
    assert_eq!(
        format!(
            "{}.json",
            document["document"]["tracking"]["id"]
                .as_str()
                .unwrap()
                .to_lowercase()
        ),
        name
    );
    // The hash is that of the document served before, also when the document changes between
    // the two requests.
    projects_entity::ActiveModel {
        id: Set(project),
        name: Set("Renamed".to_owned()),
        ..Default::default()
    }
    .update(&server.database)
    .await
    .unwrap();
    let digest: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        provider_file(&server, &format!("white/{path}.sha256"), TEXT).await,
        format!("{digest}  {name}\n")
    );
    let changes = provider_file(&server, "white/changes.csv", "text/csv; charset=utf-8").await;
    assert_eq!(
        changes,
        format!(
            "\"{path}\",\"{}\"\n",
            document["document"]["tracking"]["current_release_date"]
                .as_str()
                .unwrap()
        )
    );
    assert_eq!(
        metadata["last_updated"],
        document["document"]["tracking"]["current_release_date"]
    );

    for missing in [
        "white",
        "white/index.html",
        "white/1999/",
        "white/26/",
        &format!("white/1999/{name}"),
        &format!("white/{year}/nanobom-1-999.json"),
        &format!("white/{year}/{name}.asc"),
        "red/",
    ] {
        provider_missing(&server, missing).await;
    }
}

#[tokio::test]
async fn the_provider_lists_only_listed_projects_by_year() {
    let server = server(&[]).await;
    let database = &server.database;
    let (owner, web) = published_project(&server, true).await;
    let acme = organizations::find(database, &owner, "acme")
        .await
        .unwrap()
        .id;
    // An active version created in 2025, without findings, goes to the 2025 folder.
    let old = project_versions::ActiveModel {
        project_id: Set(web),
        name: Set("0.9".to_owned()),
        latest: Set(false),
        active: Set(true),
        created_at: Set("2025-06-01T00:00:00Z".parse().unwrap()),
        dependencies_partial: Set(false),
        ..Default::default()
    }
    .insert(database)
    .await
    .unwrap()
    .id;
    // Another organization lists its project; a public page that is not listed and a
    // private project stay out.
    let stranger = user(database, "stranger").await;
    let globex = organizations::create(database, &stranger, "globex", "Globex")
        .await
        .unwrap()
        .id;
    let shop = projects::create(database, &stranger, globex, "shop", "Shop")
        .await
        .unwrap()
        .id;
    public_pages::enable(database, &stranger, shop)
        .await
        .unwrap();
    public_pages::set_csaf_listed(database, &stranger, shop, true, &instance_publisher())
        .await
        .unwrap();
    let api = projects::create(database, &owner, acme, "api", "API")
        .await
        .unwrap()
        .id;
    public_pages::enable(database, &owner, api).await.unwrap();
    let internal = projects::create(database, &owner, acme, "internal", "Internal")
        .await
        .unwrap()
        .id;

    let index = provider_file(&server, "white/index.txt", "text/plain; charset=utf-8").await;
    let paths: Vec<&str> = index.lines().collect();
    assert_eq!(paths.len(), 3, "{index}");
    assert!(
        index.contains(&format!("2025/nanobom-{web}-{old}.json")),
        "{index}"
    );
    assert!(index.contains(&format!("/nanobom-{shop}-")), "{index}");
    for hidden in [api, internal] {
        assert!(!index.contains(&format!("nanobom-{hidden}-")), "{index}");
    }
    let white = provider_file(&server, "white/", "text/html; charset=utf-8").await;
    let mut years: Vec<&str> = paths.iter().map(|path| &path[..4]).collect();
    years.dedup();
    assert!(years.len() >= 2, "{index}");
    for year in years {
        assert!(white.contains(&format!("href=\"{year}/\"")), "{white}");
        provider_file(
            &server,
            &format!("white/{year}/"),
            "text/html; charset=utf-8",
        )
        .await;
    }
    for path in &paths {
        provider_file(&server, &format!("white/{path}"), "application/json").await;
    }
    let year = &paths[0][..4];
    for hidden in [api, internal] {
        let version = nanobom_domain::testing::latest_version(database, hidden).await;
        provider_missing(
            &server,
            &format!("white/{year}/nanobom-{hidden}-{version}.json"),
        )
        .await;
    }

    // A page turned off leaves the provider at once, also for a document served before.
    let document = format!("white/2025/nanobom-{web}-{old}.json");
    public_pages::disable(database, &owner, web).await.unwrap();
    provider_missing(&server, &document).await;
    provider_missing(&server, &format!("{document}.sha256")).await;
    // With nothing listed, the provider is gone.
    public_pages::disable(database, &stranger, shop)
        .await
        .unwrap();
    for path in ["", "provider-metadata.json", "white/index.txt", &document] {
        provider_missing(&server, path).await;
    }
}

#[tokio::test]
async fn the_provider_refuses_paths_that_are_not_its_own() {
    let server = server(&[]).await;
    published_project(&server, true).await;
    let index = provider_file(&server, "white/index.txt", "text/plain; charset=utf-8").await;
    let path = index.trim_end();
    let (year, name) = path.split_once('/').unwrap();

    for missing in [
        "white//".to_owned(),
        format!("white//{name}"),
        format!("white/{year}//{name}"),
        format!("white/{year}/..%2Findex.txt"),
        format!("white/{year}/%2E%2E/index.txt"),
        format!("white/{year}/../{year}/{name}"),
        format!("white/{year}/{name}/"),
        format!("white/{year}/{name}%00"),
        format!("white/0{year}/{name}"),
        format!("white/{year}/{}", name.replacen("nanobom-", "nanobom-0", 1)),
    ] {
        provider_missing(&server, &missing).await;
    }
    // A percent-encoded name is the same name.
    let encoded = format!("white%2F{year}%2F{}", name.replacen('n', "%6E", 1));
    provider_file(&server, &encoded, "application/json").await;
}

#[tokio::test]
async fn aggregators_are_asked_only_when_configured() {
    for (arguments, expected) in [
        (&[][..], (false, false)),
        (
            &[
                "--csaf-list-on-aggregators",
                "true",
                "--csaf-mirror-on-aggregators",
                "true",
            ][..],
            (true, true),
        ),
    ] {
        let server = server(arguments).await;
        published_project(&server, true).await;
        let metadata: serde_json::Value = serde_json::from_str(
            &provider_file(&server, "provider-metadata.json", "application/json").await,
        )
        .unwrap();
        assert_eq!(
            (
                metadata["list_on_CSAF_aggregators"].as_bool().unwrap(),
                metadata["mirror_on_CSAF_aggregators"].as_bool().unwrap(),
            ),
            expected
        );
    }
}

#[tokio::test]
async fn a_project_leaves_the_provider_when_its_organization_has_another_publisher() {
    let server = server(&[]).await;
    let (owner, project) = published_project(&server, true).await;
    let index = provider_file(&server, "white/index.txt", "text/plain; charset=utf-8").await;
    let document = format!("white/{}", index.trim());
    // Kept by the provider from now on.
    provider_file(&server, &document, "application/json").await;
    // Another organization keeps the provider open.
    let stranger = user(&server.database, "stranger").await;
    let globex = organizations::create(&server.database, &stranger, "globex", "Globex")
        .await
        .unwrap();
    let shop = projects::create(&server.database, &stranger, globex.id, "shop", "Shop")
        .await
        .unwrap()
        .id;
    public_pages::enable(&server.database, &stranger, shop)
        .await
        .unwrap();
    public_pages::set_csaf_listed(
        &server.database,
        &stranger,
        shop,
        true,
        &instance_publisher(),
    )
    .await
    .unwrap();

    let acme = organizations::find(&server.database, &owner, "acme")
        .await
        .unwrap();
    let publisher = csaf::Publisher {
        name: "Acme Product Security".to_owned(),
        namespace: "https://www.acme.example".to_owned(),
    };
    csaf_publisher::set(
        &server.database,
        &owner,
        acme.id,
        Some(&publisher),
        &instance_publisher(),
    )
    .await
    .unwrap();

    // The document leaves at once, kept or not. The public page still gives it.
    provider_missing(&server, &document).await;
    provider_missing(&server, &format!("{document}.sha256")).await;
    provider_file(&server, "provider-metadata.json", "application/json").await;
    let key = public_pages::key(&server.database, &owner, project)
        .await
        .unwrap()
        .expect("a public page");
    let response = server
        .send(get(&format!("/public/{key}/csaf.json"), None))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let document = body_json(response).await;
    assert_eq!(
        document["document"]["publisher"]["namespace"],
        "https://www.acme.example"
    );
}
