//! The read API: shapes against the OpenAPI description, filters, pagination, isolation
//! between organizations and projects, token scopes and session access.

use std::collections::BTreeSet;

use crate::common::{TestServer, body_json, local_user, sbom_document, server};
use axum::{
    body::Body,
    http::{Request, Response, StatusCode, header},
};
use base64::Engine;
use chrono::Utc;
use nanobom::read_api::{OPENAPI, PATHS};
use nanobom_domain::{
    access::Actor,
    findings::{self, Justification},
    inventory::{self, UploadSource},
    organizations, passwords, reporting,
    tokens::{self, Scope},
    users::{self, NewUser},
};
use nanobom_entity::{exploitation, projects, runs};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, EntityTrait, PaginatorTrait};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PASSWORD: &str = "correct horse battery staple";
const ORIGIN: &str = "http://localhost:8080";
const LODASH: &str = "pkg:npm/lodash@4.17.20";
const MINIMIST: &str = "pkg:npm/minimist@1.2.5";

/// How a request authenticates.
#[derive(Clone, Copy)]
enum Caller<'a> {
    Anonymous,
    Bearer(&'a str),
    ApiKey(&'a str),
    Session(&'a str),
}

fn request(method: &str, path: &str, caller: Caller<'_>, body: Body) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(path);
    request = match caller {
        Caller::Anonymous => request,
        Caller::Bearer(token) => request.header(header::AUTHORIZATION, format!("Bearer {token}")),
        Caller::ApiKey(token) => request.header("X-Api-Key", token),
        Caller::Session(cookie) => request.header(header::COOKIE, cookie),
    };
    request.body(body).unwrap()
}

async fn get(server: &TestServer, path: &str, caller: Caller<'_>) -> Response<Body> {
    server
        .send(request("GET", path, caller, Body::empty()))
        .await
}

/// `GET` expecting `200`, returning the JSON body.
async fn read(server: &TestServer, path: &str, caller: Caller<'_>) -> Value {
    let response = get(server, path, caller).await;
    let status = response.status();
    let body = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "GET {path}: {body}");
    body
}

/// `GET` expecting an error status with a JSON `{"error": …}` body.
async fn refused(server: &TestServer, path: &str, caller: Caller<'_>, expected: StatusCode) {
    let response = get(server, path, caller).await;
    assert_eq!(response.status(), expected, "GET {path}");
    let body = body_json(response).await;
    assert!(body["error"].is_string(), "GET {path}: {body}");
}

fn lodash_advisory() -> Value {
    json!({
        "id": "GHSA-35jh-r3h4-6jhm",
        "modified": "2024-01-01T00:00:00Z",
        "published": "2021-02-15T00:00:00Z",
        "aliases": ["CVE-2021-23337"],
        "summary": "Command Injection in lodash",
        "details": "`template` is vulnerable to command injection.",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
        }],
        "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"}]
    })
}

fn minimist_advisory() -> Value {
    json!({
        "id": "GHSA-xvch-5gv4-984h",
        "modified": "2024-01-01T00:00:00Z",
        "aliases": ["CVE-2021-44906"],
        "summary": "Prototype Pollution in minimist",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    })
}

/// Two organizations: `acme` (owned by alice, who signs in) with projects `web` and `api`,
/// and `globex` (owned by bob) with `web`. Every project has the npm fixture, so lodash
/// (high, known exploited) and minimist (critical) findings. Tokens of each kind are created.
/// The MCP tests share it.
pub(crate) struct Setup {
    pub(crate) server: TestServer,
    pub(crate) alice: Actor,
    pub(crate) cookie: String,
    pub(crate) acme_upload: String,
    pub(crate) acme_read: String,
    pub(crate) acme_web_read: String,
    pub(crate) acme_web_upload: String,
    pub(crate) globex_read: String,
}

async fn upload(server: &TestServer, token: &str, organization: &str, project: &str) {
    let response = server
        .send(request(
            "PUT",
            &format!("/api/organizations/{organization}/projects/{project}/sbom?wait=true"),
            Caller::Bearer(token),
            Body::from(sbom_document("cyclonedx-npm.json")),
        ))
        .await;
    // 201 when the upload creates the project, 200 afterwards.
    assert!(response.status().is_success(), "{}", response.status());
}

async fn sign_in(server: &TestServer, username: &str) -> String {
    let response = server
        .send(
            Request::post("/auth/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ORIGIN, ORIGIN)
                .body(Body::from(format!(
                    "login={username}&password={}",
                    PASSWORD.replace(' ', "+")
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("nanobom_session="))
        .expect("a session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn token(
    server: &TestServer,
    owner: &Actor,
    organization: i64,
    project: Option<&str>,
    scope: Scope,
) -> String {
    tokens::create_with_scope(
        &server.database,
        owner,
        organization,
        project,
        "token",
        scope,
    )
    .await
    .unwrap()
    .secret
}

pub(crate) async fn setup() -> Setup {
    let server = server(&[]).await;
    server.source.publish(lodash_advisory(), &[LODASH]);
    server.source.publish(minimist_advisory(), &[MINIMIST]);
    exploitation::ActiveModel {
        cve_id: Set("CVE-2021-23337".to_owned()),
        known_exploited: Set(true),
        kev_date_added: Set(Some("2021-11-03".to_owned())),
        kev_due_date: Set(None),
        kev_ransomware: Set(false),
        euvd_exploited: Set(true),
        euvd_id: Set(Some("EUVD-2021-9696".to_owned())),
        euvd_date_added: Set(Some("2022-03-05".to_owned())),
        epss_score: Set(Some(0.5)),
        epss_percentile: Set(Some(0.9)),
        epss_date: Set(Some("2024-01-01".to_owned())),
        kev_checked_at: Set(None),
        epss_checked_at: Set(None),
        ..Default::default()
    }
    .insert(&server.database)
    .await
    .unwrap();

    let alice = local_user(&server.database, "alice", PASSWORD).await;
    let bob = local_user(&server.database, "bob", PASSWORD).await;
    let acme = organizations::create(&server.database, &alice, "acme", "Acme")
        .await
        .unwrap();
    let globex = organizations::create(&server.database, &bob, "globex", "Globex")
        .await
        .unwrap();
    let acme_upload = token(&server, &alice, acme.id, None, Scope::Upload).await;
    let globex_upload = token(&server, &bob, globex.id, None, Scope::Upload).await;
    upload(&server, &acme_upload, "acme", "web").await;
    upload(&server, &acme_upload, "acme", "api").await;
    upload(&server, &globex_upload, "globex", "web").await;
    let acme_read = token(&server, &alice, acme.id, None, Scope::Read).await;
    let acme_web_read = token(&server, &alice, acme.id, Some("web"), Scope::Read).await;
    let acme_web_upload = token(&server, &alice, acme.id, Some("web"), Scope::Upload).await;
    let globex_read = token(&server, &bob, globex.id, None, Scope::Read).await;
    let cookie = sign_in(&server, "alice").await;
    Setup {
        server,
        alice,
        cookie,
        acme_upload,
        acme_read,
        acme_web_read,
        acme_web_upload,
        globex_read,
    }
}

/// The identifier of the finding of `purl` in a project, through the API.
async fn finding_id(setup: &Setup, organization: &str, project: &str, purl: &str) -> i64 {
    let token = if organization == "acme" {
        &setup.acme_read
    } else {
        &setup.globex_read
    };
    let page = read(
        &setup.server,
        &format!("/api/organizations/{organization}/projects/{project}/findings"),
        Caller::Bearer(token),
    )
    .await;
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["component"]["purl"] == purl)
        .and_then(|finding| finding["id"].as_i64())
        .expect("the finding is listed")
}

// The OpenAPI description, and a check of responses against it.

fn openapi() -> Value {
    serde_json::from_str(OPENAPI).expect("the OpenAPI description is JSON")
}

fn resolve<'a>(document: &'a Value, schema: &'a Value) -> &'a Value {
    match schema["$ref"].as_str() {
        Some(reference) => {
            let pointer = reference.strip_prefix('#').expect("a local reference");
            let target = document
                .pointer(pointer)
                .unwrap_or_else(|| panic!("{reference} resolves"));
            resolve(document, target)
        }
        None => schema,
    }
}

fn type_matches(value: &Value, kind: &str) -> bool {
    match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        other => panic!("unexpected type {other}"),
    }
}

/// Checks a value against the subset of JSON Schema the description uses. Objects must have
/// every required property and no undocumented one, so the description cannot drift from the
/// responses either way.
fn conforms(document: &Value, schema: &Value, value: &Value, path: &str) -> Result<(), String> {
    let schema = resolve(document, schema);
    if let Some(options) = schema["oneOf"].as_array() {
        let matching = options
            .iter()
            .filter(|option| conforms(document, option, value, path).is_ok())
            .count();
        return if matching == 1 {
            Ok(())
        } else {
            Err(format!(
                "{path}: {value} matches {matching} options of oneOf"
            ))
        };
    }
    let kinds: Vec<&str> = match &schema["type"] {
        Value::String(kind) => vec![kind.as_str()],
        Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !kinds.is_empty() && !kinds.iter().any(|kind| type_matches(value, kind)) {
        return Err(format!("{path}: {value} is not one of {kinds:?}"));
    }
    if let Some(allowed) = schema["enum"].as_array()
        && !allowed.contains(value)
    {
        return Err(format!("{path}: {value} is not one of {allowed:?}"));
    }
    if let Value::Object(fields) = value
        && let Some(properties) = schema["properties"].as_object()
    {
        for required in schema["required"].as_array().into_iter().flatten() {
            let name = required.as_str().unwrap_or_default();
            if !fields.contains_key(name) {
                return Err(format!("{path}: {name} is missing"));
            }
        }
        for (name, field) in fields {
            let property = properties
                .get(name)
                .ok_or_else(|| format!("{path}.{name} is not documented"))?;
            conforms(document, property, field, &format!("{path}.{name}"))?;
        }
    }
    if let Value::Array(items) = value
        && schema.get("items").is_some()
    {
        for (index, item) in items.iter().enumerate() {
            conforms(
                document,
                &schema["items"],
                item,
                &format!("{path}[{index}]"),
            )?;
        }
    }
    Ok(())
}

/// Checks a `200` response of a documented path against its schema.
pub(crate) fn assert_documented(path: &str, body: &Value) {
    let document = openapi();
    let schema = &document["paths"][path]["get"]["responses"]["200"]["content"]["application/json"]
        ["schema"];
    assert!(!schema.is_null(), "{path} documents its response");
    if let Err(error) = conforms(&document, schema, body, path) {
        panic!("{error}");
    }
}

#[tokio::test]
async fn the_description_covers_exactly_the_routes() {
    let server = server(&[]).await;
    // Public: it describes the API, not data.
    let response = get(&server, "/api/openapi.json", Caller::Anonymous).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    let served = body_json(response).await;
    assert_eq!(served, openapi());
    assert_eq!(served["openapi"], "3.1.0");
    let documented: BTreeSet<&str> = served["paths"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let routed: BTreeSet<&str> = PATHS.into_iter().collect();
    assert_eq!(documented, routed);
    // Every reference resolves.
    fn references(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(reference)) = map.get("$ref") {
                    found.push(reference.clone());
                }
                map.values().for_each(|value| references(value, found));
            }
            Value::Array(items) => items.iter().for_each(|value| references(value, found)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    references(&served, &mut found);
    for reference in found {
        assert!(
            served.pointer(reference.trim_start_matches('#')).is_some(),
            "{reference} resolves"
        );
    }
}

#[tokio::test]
async fn every_endpoint_answers_as_described() {
    let setup = setup().await;
    let server = &setup.server;
    let token = Caller::Bearer(&setup.acme_read);
    let lodash = finding_id(&setup, "acme", "web", LODASH).await;
    findings::ignore(
        &server.database,
        &setup.alice,
        finding_id(&setup, "acme", "web", MINIMIST).await,
        "only used by the build",
        Some(Justification::CodeNotReachable),
        None,
    )
    .await
    .unwrap();

    let organizations = read(server, "/api/organizations", token).await;
    assert_documented("/api/organizations", &organizations);
    assert_eq!(
        organizations,
        json!({"items": [{"slug": "acme", "name": "Acme", "role": "viewer"}]})
    );

    let projects = read(server, "/api/organizations/acme/projects", token).await;
    assert_documented("/api/organizations/{organization}/projects", &projects);
    let slugs: Vec<&str> = projects["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|project| project["slug"].as_str().unwrap())
        .collect();
    assert_eq!(slugs, ["api", "web"]);
    let web = &projects["items"][1];
    assert_eq!(web["open"]["high"], 1);
    assert_eq!(web["open"]["critical"], 0);
    assert_eq!(web["ignored"], 1);
    assert_eq!(web["known_exploited"], 1);
    assert_eq!(web["stale"], false);
    assert!(web["last_upload_at"].is_string());

    let findings = read(
        server,
        "/api/organizations/acme/projects/web/findings",
        token,
    )
    .await;
    assert_documented(
        "/api/organizations/{organization}/projects/{project}/findings",
        &findings,
    );
    let first = &findings["items"][0];
    assert_eq!(first["vulnerability_id"], "GHSA-35jh-r3h4-6jhm");
    assert_eq!(first["aliases"], json!(["CVE-2021-23337"]));
    assert_eq!(first["component"]["name"], "lodash");
    assert_eq!(first["component"]["version"], "4.17.20");
    assert_eq!(first["component"]["ecosystem"], "npm");
    assert_eq!(first["component"]["license"], "MIT");
    assert_eq!(first["severity"], "high");
    assert_eq!(first["status"], "open");
    assert_eq!(first["exploitation"]["known_exploited"], true);
    assert_eq!(
        first["exploitation"]["exploited_sources"],
        json!(["kev", "euvd"])
    );
    assert_eq!(first["exploitation"]["euvd_id"], "EUVD-2021-9696");
    assert_eq!(first["exploitation"]["euvd_date_added"], "2022-03-05");
    assert_eq!(first["exploitation"]["epss_score"], 0.5);
    assert_eq!(first["ignore"], Value::Null);
    assert_eq!(
        first["url"],
        format!("http://localhost:8080/findings/{lodash}")
    );
    let ignored = &findings["items"][1];
    assert_eq!(ignored["status"], "ignored");
    assert_eq!(ignored["ignore"]["reason"], "only used by the build");
    assert_eq!(ignored["ignore"]["justification"], "code_not_reachable");

    let detail = read(server, &format!("/api/findings/{lodash}"), token).await;
    assert_documented("/api/findings/{finding}", &detail);
    assert_eq!(detail["organization"], "acme");
    assert_eq!(detail["component"]["license"], "MIT");
    assert_eq!(detail["fixed_versions"], json!(["4.17.21"]));
    assert_eq!(
        detail["references"][0]["url"],
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"
    );
    assert_eq!(detail["events"][0]["kind"], "opened");
    assert!(detail["events"][0]["run_id"].is_i64());
    assert_eq!(
        detail["details"],
        "`template` is vulnerable to command injection."
    );
    // The other project of the organization; never the other organization's.
    assert_eq!(
        detail["affected_components"],
        json!([{
            "finding_id": finding_id(&setup, "acme", "api", LODASH).await,
            "organization": "acme",
            "project": "api",
            "version": "",
            "purl": LODASH,
            "status": "open"
        }])
    );

    let components = read(
        server,
        "/api/organizations/acme/projects/web/components",
        token,
    )
    .await;
    assert_documented(
        "/api/organizations/{organization}/projects/{project}/components",
        &components,
    );
    assert!(components["total"].as_u64().unwrap() >= 3, "{components}");
    assert!(
        components["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|component| component["purl"] == LODASH && component["license"] == "MIT")
    );

    let matches = read(server, "/api/components?q=lodash", token).await;
    assert_documented("/api/components", &matches);
    let found: Vec<(&str, &str)> = matches["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|component| {
            (
                component["organization"].as_str().unwrap(),
                component["project"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(found.len(), 2);
    assert!(
        found
            .iter()
            .all(|(organization, _)| *organization == "acme")
    );
    assert_eq!(matches["truncated"], false);
    assert_eq!(matches["items"][0]["license"], "MIT");
    // By license alone, or with a name; components of the fixture are all MIT.
    let by_license = read(server, "/api/components?license=mit", token).await;
    assert_documented("/api/components", &by_license);
    assert_eq!(by_license["items"].as_array().unwrap().len(), 6);
    let both = read(server, "/api/components?q=lodash&license=MIT", token).await;
    assert_eq!(both["items"].as_array().unwrap().len(), 2);
    let none = read(server, "/api/components?q=lodash&license=GPL", token).await;
    assert_eq!(none["items"], json!([]));

    let runs = read(server, "/api/organizations/acme/runs", token).await;
    assert_documented("/api/organizations/{organization}/runs", &runs);
    assert_eq!(runs["items"].as_array().unwrap().len(), 2, "{runs}");
    assert_eq!(runs["items"][0]["trigger"], "upload");
    assert_eq!(runs["items"][0]["status"], "succeeded");

    // The detail of an ignored finding says who ignored it.
    let minimist = finding_id(&setup, "acme", "web", MINIMIST).await;
    let detail = read(server, &format!("/api/findings/{minimist}"), token).await;
    assert_documented("/api/findings/{finding}", &detail);
    assert_eq!(detail["ignored_by"], "alice");
    let last = detail["events"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["kind"], "ignored");
    assert_eq!(last["user"], "alice");
}

#[tokio::test]
async fn findings_take_the_project_page_filters_and_order() {
    let setup = setup().await;
    let server = &setup.server;
    let token = Caller::Bearer(&setup.acme_read);
    let base = "/api/organizations/acme/projects/web/findings";
    let vulnerabilities = |page: &Value| -> Vec<String> {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["vulnerability_id"].as_str().unwrap().to_owned())
            .collect()
    };

    // Known exploited first, even before a more severe finding.
    let all = read(server, base, token).await;
    assert_eq!(
        vulnerabilities(&all),
        ["GHSA-35jh-r3h4-6jhm", "GHSA-xvch-5gv4-984h"]
    );
    let critical = read(server, &format!("{base}?severity=critical"), token).await;
    assert_eq!(vulnerabilities(&critical), ["GHSA-xvch-5gv4-984h"]);
    let several = read(server, &format!("{base}?severity=critical,high"), token).await;
    assert_eq!(several["total"], 2);
    let exploited = read(server, &format!("{base}?exploited=true"), token).await;
    assert_eq!(vulnerabilities(&exploited), ["GHSA-35jh-r3h4-6jhm"]);
    let npm = read(server, &format!("{base}?ecosystem=npm"), token).await;
    assert_eq!(npm["total"], 2);
    let cargo = read(server, &format!("{base}?ecosystem=cargo"), token).await;
    assert_eq!(cargo["total"], 0);

    // Without `status`, open and ignored findings, as on the project page.
    findings::ignore(
        &server.database,
        &setup.alice,
        finding_id(&setup, "acme", "web", MINIMIST).await,
        "not reachable",
        None,
        None,
    )
    .await
    .unwrap();
    let default = read(server, base, token).await;
    assert_eq!(default["total"], 2);
    let open = read(server, &format!("{base}?status=open"), token).await;
    assert_eq!(vulnerabilities(&open), ["GHSA-35jh-r3h4-6jhm"]);
    let ignored = read(server, &format!("{base}?status=ignored"), token).await;
    assert_eq!(vulnerabilities(&ignored), ["GHSA-xvch-5gv4-984h"]);
    let fixed = read(server, &format!("{base}?status=fixed"), token).await;
    assert_eq!(fixed["total"], 0);
    let everything = read(server, &format!("{base}?status=all"), token).await;
    assert_eq!(everything["total"], 2);

    for invalid in [
        "status=closed",
        "severity=severe",
        "exploited=yes",
        "limit=0",
        "limit=501",
        "limit=ten",
        "offset=-1",
    ] {
        refused(
            server,
            &format!("{base}?{invalid}"),
            token,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    }
}

#[tokio::test]
async fn lists_are_paginated() {
    let setup = setup().await;
    let server = &setup.server;
    let token = Caller::Bearer(&setup.acme_read);
    let base = "/api/organizations/acme/projects/web/findings";

    let first = read(server, &format!("{base}?limit=1"), token).await;
    assert_eq!(first["total"], 2);
    assert_eq!(first["limit"], 1);
    assert_eq!(first["offset"], 0);
    assert_eq!(first["items"][0]["vulnerability_id"], "GHSA-35jh-r3h4-6jhm");
    let second = read(server, &format!("{base}?limit=1&offset=1"), token).await;
    assert_eq!(
        second["items"][0]["vulnerability_id"],
        "GHSA-xvch-5gv4-984h"
    );
    let beyond = read(server, &format!("{base}?offset=5"), token).await;
    assert_eq!(beyond["items"], json!([]));
    assert_eq!(beyond["total"], 2);
    let defaults = read(server, base, token).await;
    assert_eq!(defaults["limit"], 100);

    let components = "/api/organizations/acme/projects/web/components";
    let all = read(server, components, token).await;
    let page = read(server, &format!("{components}?limit=2&offset=1"), token).await;
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    assert_eq!(page["items"][0], all["items"][1]);
    assert_eq!(page["items"][1], all["items"][2]);
    refused(
        server,
        &format!("{components}?limit=1000"),
        token,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;

    let runs = read(server, "/api/organizations/acme/runs?limit=1", token).await;
    assert_eq!(runs["items"].as_array().unwrap().len(), 1);
    refused(
        server,
        "/api/organizations/acme/runs?limit=101",
        token,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
}

#[tokio::test]
async fn uploads_are_listed_with_what_is_kept_of_their_documents() {
    let setup = setup().await;
    let server = &setup.server;
    let token = Caller::Bearer(&setup.acme_read);
    let path = "/api/organizations/acme/projects/web/uploads";
    let uploads = read(server, path, token).await;
    assert_documented(
        "/api/organizations/{organization}/projects/{project}/uploads",
        &uploads,
    );
    assert_eq!(uploads["total"], 1);
    let upload = &uploads["items"][0];
    let document = sbom_document("cyclonedx-npm.json");
    assert_eq!(upload["version"], "");
    assert_eq!(
        upload["document"]["media_type"],
        "application/vnd.cyclonedx+json"
    );
    assert_eq!(upload["document"]["size"], document.len());
    assert_eq!(upload["document"]["available"], true);
    assert_eq!(upload["document"]["removed_at"], Value::Null);
    let digest = Sha256::digest(&document)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(upload["document"]["digest"], digest);

    // The upload number is the one of the download route.
    let id = upload["id"].as_i64().unwrap();
    let response = get(
        server,
        &format!("{path}/{id}/sbom"),
        Caller::Bearer(&setup.acme_read),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let page = read(server, &format!("{path}?limit=1&offset=1"), token).await;
    assert_eq!(page["items"], json!([]));
    assert_eq!(page["total"], 1);
    refused(
        server,
        &format!("{path}?limit=1000"),
        token,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
}

/// Every endpoint of the other organization is `404`, whoever asks.
#[tokio::test]
async fn organizations_are_isolated_on_every_endpoint() {
    let setup = setup().await;
    let server = &setup.server;
    let acme_finding = finding_id(&setup, "acme", "web", LODASH).await;
    let globex_finding = finding_id(&setup, "globex", "web", LODASH).await;
    let outside_acme = [
        "/api/organizations/acme/projects".to_owned(),
        "/api/organizations/acme/projects/web/findings".to_owned(),
        "/api/organizations/acme/projects/web/components".to_owned(),
        "/api/organizations/acme/projects/web/uploads".to_owned(),
        "/api/organizations/acme/runs".to_owned(),
        "/api/organizations/acme/projects/web/vex".to_owned(),
        format!("/api/findings/{acme_finding}"),
    ];
    for path in &outside_acme {
        refused(
            server,
            path,
            Caller::Bearer(&setup.globex_read),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    // Alice, signed in, is not a member of globex.
    let outside_globex = [
        "/api/organizations/globex/projects".to_owned(),
        "/api/organizations/globex/projects/web/findings".to_owned(),
        "/api/organizations/globex/projects/web/components".to_owned(),
        "/api/organizations/globex/runs".to_owned(),
        format!("/api/findings/{globex_finding}"),
    ];
    for path in &outside_globex {
        refused(
            server,
            path,
            Caller::Session(&setup.cookie),
            StatusCode::NOT_FOUND,
        )
        .await;
        refused(
            server,
            path,
            Caller::Bearer(&setup.acme_read),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    // Lists and searches leave the other organization out.
    let organizations = read(
        server,
        "/api/organizations",
        Caller::Bearer(&setup.globex_read),
    )
    .await;
    assert_eq!(organizations["items"].as_array().unwrap().len(), 1);
    assert_eq!(organizations["items"][0]["slug"], "globex");
    let matches = read(
        server,
        "/api/components?q=lodash",
        Caller::Bearer(&setup.globex_read),
    )
    .await;
    assert_eq!(
        matches["items"],
        json!([{
            "organization": "globex",
            "project": "web",
            "project_version": "",
            "project_version_active": true,
            "purl": LODASH,
            "name": "lodash",
            "version": "4.17.20",
            "ecosystem": "npm",
            "license": "MIT"
        }])
    );
    let detail = read(
        server,
        &format!("/api/findings/{globex_finding}"),
        Caller::Bearer(&setup.globex_read),
    )
    .await;
    assert_eq!(detail["affected_components"], json!([]));
    // Missing things look the same.
    for path in [
        "/api/organizations/initech/projects",
        "/api/organizations/acme/projects/missing/findings",
        "/api/findings/999999",
        "/api/findings/not-a-number",
    ] {
        refused(
            server,
            path,
            Caller::Bearer(&setup.acme_read),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
}

/// A project token, of either scope, reads its project and nothing else of its organization.
#[tokio::test]
async fn project_tokens_read_their_project_only() {
    let setup = setup().await;
    let server = &setup.server;
    let api_finding = finding_id(&setup, "acme", "api", LODASH).await;
    let web_finding = finding_id(&setup, "acme", "web", LODASH).await;
    for token in [&setup.acme_web_read, &setup.acme_web_upload] {
        let caller = Caller::Bearer(token);
        let organizations = read(server, "/api/organizations", caller).await;
        assert_eq!(organizations["items"][0]["slug"], "acme");
        let projects = read(server, "/api/organizations/acme/projects", caller).await;
        assert_eq!(projects["items"].as_array().unwrap().len(), 1);
        assert_eq!(projects["items"][0]["slug"], "web");
        read(
            server,
            "/api/organizations/acme/projects/web/findings",
            caller,
        )
        .await;
        read(
            server,
            "/api/organizations/acme/projects/web/components",
            caller,
        )
        .await;
        for path in [
            "/api/organizations/acme/projects/api/findings".to_owned(),
            "/api/organizations/acme/projects/api/components".to_owned(),
            "/api/organizations/acme/projects/api/uploads".to_owned(),
            "/api/organizations/acme/projects/api/vex".to_owned(),
            format!("/api/findings/{api_finding}"),
        ] {
            refused(server, &path, caller, StatusCode::NOT_FOUND).await;
        }
        let detail = read(server, &format!("/api/findings/{web_finding}"), caller).await;
        assert_eq!(detail["affected_components"], json!([]));
        let matches = read(server, "/api/components?q=lodash", caller).await;
        assert_eq!(matches["items"].as_array().unwrap().len(), 1);
        assert_eq!(matches["items"][0]["project"], "web");
        // The upload run of `web`, not that of `api`.
        let runs = read(server, "/api/organizations/acme/runs", caller).await;
        assert_eq!(runs["items"].as_array().unwrap().len(), 1, "{runs}");
    }
}

async fn project_count(server: &TestServer) -> u64 {
    projects::Entity::find()
        .count(&server.database)
        .await
        .unwrap()
}

/// Read tokens upload nothing, import nothing and create no project, on any route.
#[tokio::test]
async fn read_tokens_never_write() {
    let setup = setup().await;
    let server = &setup.server;
    let projects_before = project_count(server).await;
    for token in [&setup.acme_read, &setup.acme_web_read] {
        for path in [
            "/api/organizations/acme/projects/web/sbom",
            "/api/organizations/acme/projects/new/sbom",
        ] {
            let response = server
                .send(request(
                    "PUT",
                    path,
                    Caller::Bearer(token),
                    Body::from(sbom_document("cyclonedx-npm.json")),
                ))
                .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "PUT {path}");
            let body = body_json(response).await;
            assert!(
                body["error"].as_str().unwrap().contains("read-only"),
                "{body}"
            );
        }

        let vex = serde_json::to_vec(&json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "vulnerabilities": [{
                "id": "CVE-2021-23337",
                "analysis": {"state": "not_affected", "justification": "code_not_reachable"},
                "affects": [{"ref": LODASH}]
            }]
        }))
        .unwrap();
        let response = server
            .send(request(
                "PUT",
                "/api/organizations/acme/projects/web/vex",
                Caller::Bearer(token),
                Body::from(vex),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // The Dependency-Track routes, with the token in X-Api-Key.
        let bom =
            base64::engine::general_purpose::STANDARD.encode(sbom_document("cyclonedx-npm.json"));
        let response = server
            .send(
                Request::put("/api/v1/bom")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("X-Api-Key", token.as_str())
                    .body(Body::from(
                        json!({"projectName": "created", "autoCreate": true, "bom": bom})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(project_count(server).await, projects_before);
    let open = read(
        server,
        "/api/organizations/acme/projects/web/findings?status=open",
        Caller::Bearer(&setup.acme_read),
    )
    .await;
    assert_eq!(open["total"], 2, "the VEX document ignored nothing");

    // Reading is what they are for, VEX export included.
    let response = get(
        server,
        "/api/organizations/acme/projects/web/vex",
        Caller::Bearer(&setup.acme_web_read),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// Upload tokens read what they reach, like read tokens; uploading still works.
#[tokio::test]
async fn upload_tokens_also_read() {
    let setup = setup().await;
    let server = &setup.server;
    let caller = Caller::Bearer(&setup.acme_upload);
    let organizations = read(server, "/api/organizations", caller).await;
    assert_eq!(organizations["items"][0]["role"], "viewer");
    let projects = read(server, "/api/organizations/acme/projects", caller).await;
    assert_eq!(projects["items"].as_array().unwrap().len(), 2);
    upload(server, &setup.acme_upload, "acme", "web").await;
}

#[tokio::test]
async fn callers_authenticate_with_a_token_or_the_session() {
    let setup = setup().await;
    let server = &setup.server;
    let path = "/api/organizations/acme/projects";

    let session = read(server, "/api/organizations", Caller::Session(&setup.cookie)).await;
    // Alice's personal organization comes along; globex does not.
    let items = session["items"].as_array().unwrap();
    assert!(items.contains(&json!({"slug": "acme", "name": "Acme", "role": "owner"})));
    assert!(
        items
            .iter()
            .all(|organization| organization["slug"] != "globex")
    );
    read(server, path, Caller::Session(&setup.cookie)).await;
    read(server, path, Caller::ApiKey(&setup.acme_read)).await;

    let response = get(server, path, Caller::Anonymous).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
    assert!(body_json(response).await["error"].is_string());
    for caller in [
        Caller::Bearer("nanobom_0000"),
        Caller::ApiKey("nanobom_0000"),
        Caller::Bearer(""),
    ] {
        refused(server, path, caller, StatusCode::UNAUTHORIZED).await;
    }
    // A wrong token does not fall back to the session.
    let response = server
        .send(
            Request::get(path)
                .header(header::COOKIE, &setup.cookie)
                .header(header::AUTHORIZATION, "Bearer nanobom_0000")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A revoked token stops working.
    let listed = tokens::list(
        &server.database,
        &setup.alice,
        organizations::find(&server.database, &setup.alice, "acme")
            .await
            .unwrap()
            .id,
    )
    .await
    .unwrap();
    let read_token = listed
        .iter()
        .find(|token| setup.acme_read.starts_with(&token.prefix))
        .unwrap();
    tokens::revoke(&server.database, &setup.alice, read_token.id)
        .await
        .unwrap();
    refused(
        server,
        path,
        Caller::Bearer(&setup.acme_read),
        StatusCode::UNAUTHORIZED,
    )
    .await;

    refused(
        server,
        "/api/components",
        Caller::Session(&setup.cookie),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
}

#[tokio::test]
async fn unchanged_responses_are_not_sent_again() {
    let setup = setup().await;
    let server = &setup.server;
    let path = "/api/organizations/acme/projects/web/findings";
    let caller = Caller::Bearer(&setup.acme_read);
    let response = get(server, path, caller).await;
    let etag = response.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(etag.starts_with("W/\""), "{etag}");

    let conditional = |etag: String| {
        Request::get(path)
            .header(header::AUTHORIZATION, format!("Bearer {}", setup.acme_read))
            .header(header::IF_NONE_MATCH, etag)
            .body(Body::empty())
            .unwrap()
    };
    let response = server.send(conditional(etag.clone())).await;
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(response.headers()[header::ETAG], etag.as_str());

    // Weak comparison (RFC 9110): the `W/` prefix counts on neither side, and a list matches
    // when any of its tags does. Proxies and clients that strip the prefix still get `304`.
    let strong = etag.trim_start_matches("W/").to_owned();
    for matching in [
        strong.clone(),
        format!("\"other\", {etag}"),
        format!("W/\"other\",{strong}"),
        "*".to_owned(),
    ] {
        let response = server.send(conditional(matching.clone())).await;
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED, "{matching}");
    }
    for other in ["\"other\"", "W/\"other\"", ""] {
        let response = server.send(conditional(other.to_owned())).await;
        assert_eq!(response.status(), StatusCode::OK, "{other:?}");
    }

    findings::ignore(
        &server.database,
        &setup.alice,
        finding_id(&setup, "acme", "web", LODASH).await,
        "accepted",
        None,
        None,
    )
    .await
    .unwrap();
    let response = server.send(conditional(etag.clone())).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_ne!(response.headers()[header::ETAG], etag.as_str());
}

/// Every response of the read API, errors and `304` included, and the VEX export are private to
/// their caller: a shared cache must not serve what a cookie or token obtained to someone else.
#[tokio::test]
async fn responses_are_private_to_the_caller() {
    let setup = setup().await;
    let server = &setup.server;
    let token = Caller::Bearer(&setup.acme_read);
    let session = Caller::Session(&setup.cookie);
    let vex = "/api/organizations/acme/projects/web/vex";
    let cases = [
        ("/api/organizations", token, StatusCode::OK),
        ("/api/organizations", session, StatusCode::OK),
        ("/api/organizations/acme/projects", session, StatusCode::OK),
        ("/api/organizations/acme/runs", token, StatusCode::OK),
        (
            "/api/organizations/acme/projects/web/components",
            token,
            StatusCode::OK,
        ),
        ("/api/components?q=lodash", session, StatusCode::OK),
        (
            "/api/organizations/acme/projects",
            Caller::Anonymous,
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/api/organizations/globex/projects",
            token,
            StatusCode::NOT_FOUND,
        ),
        ("/api/components", token, StatusCode::UNPROCESSABLE_ENTITY),
        (
            "/api/components?q=+&license=+",
            token,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        ("/api/openapi.json", Caller::Anonymous, StatusCode::OK),
        (vex, token, StatusCode::OK),
        (vex, session, StatusCode::OK),
        (vex, Caller::Anonymous, StatusCode::UNAUTHORIZED),
        (
            "/api/organizations/globex/projects/web/vex",
            token,
            StatusCode::NOT_FOUND,
        ),
    ];
    for (path, caller, status) in cases {
        let response = get(server, path, caller).await;
        assert_eq!(response.status(), status, "GET {path}");
        assert_private(&response, path);
    }

    // Also a `304`, which the cache would otherwise refresh with.
    let first = get(server, "/api/organizations/acme/runs", token).await;
    let response = server
        .send(
            Request::get("/api/organizations/acme/runs")
                .header(header::AUTHORIZATION, format!("Bearer {}", setup.acme_read))
                .header(header::IF_NONE_MATCH, first.headers()[header::ETAG].clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_private(&response, "a 304");
}

fn assert_private(response: &Response<Body>, what: &str) {
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "private, no-cache",
        "{what}"
    );
    let vary = response.headers()[header::VARY]
        .to_str()
        .unwrap()
        .to_ascii_lowercase();
    for name in ["cookie", "authorization", "x-api-key"] {
        assert!(vary.contains(name), "{what}: Vary is {vary}");
    }
}

/// Runs of the whole instance span every organization: their error and their counts are for
/// instance administrators only, whoever asks and however.
#[tokio::test]
async fn whole_instance_run_counts_are_for_instance_administrators() {
    let setup = setup().await;
    let server = &setup.server;
    let now = Utc::now().fixed_offset();
    runs::ActiveModel {
        trigger: Set("scheduled".to_owned()),
        scope: Set("all".to_owned()),
        organization_id: Set(None),
        project_id: Set(None),
        triggered_by_user_id: Set(None),
        started_at: Set(now + chrono::Duration::hours(1)),
        finished_at: Set(Some(now + chrono::Duration::hours(1))),
        status: Set("failed".to_owned()),
        error: Set(Some("cannot reach pkg:npm/globex-secret".to_owned())),
        component_count: Set(10),
        vulnerability_count: Set(4),
        new_findings: Set(7),
        fixed_findings: Set(3),
        ..Default::default()
    }
    .insert(&server.database)
    .await
    .unwrap();
    let path = "/api/organizations/acme/runs";

    // The newest run is the instance-wide one.
    for caller in [
        Caller::Bearer(&setup.acme_read),
        Caller::Bearer(&setup.acme_upload),
        Caller::Bearer(&setup.acme_web_read),
        Caller::Session(&setup.cookie),
    ] {
        let page = read(server, path, caller).await;
        let run = &page["items"][0];
        assert_eq!(run["scope"], "all", "{page}");
        assert_eq!(run["new_findings"], Value::Null, "{run}");
        assert_eq!(run["fixed_findings"], Value::Null, "{run}");
        assert_eq!(run["error"], "the run could not complete", "{run}");
        assert_documented("/api/organizations/{organization}/runs", &page);
        // Runs of the organization keep theirs.
        let own = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|run| run["scope"] == "project")
            .expect("a project run");
        assert!(own["new_findings"].is_u64(), "{own}");
    }

    let root = users::create(
        &server.database,
        NewUser {
            username: "root".to_owned(),
            password_hash: Some(passwords::hash(PASSWORD.to_owned()).await),
            is_instance_administrator: true,
            ..NewUser::default()
        },
        false,
    )
    .await
    .unwrap();
    assert!(root.is_instance_administrator);
    let cookie = sign_in(server, "root").await;
    let page = read(server, path, Caller::Session(&cookie)).await;
    assert_documented("/api/organizations/{organization}/runs", &page);
    let run = &page["items"][0];
    assert_eq!(run["new_findings"], 7);
    assert_eq!(run["fixed_findings"], 3);
    assert_eq!(run["error"], "cannot reach pkg:npm/globex-secret");
}

#[tokio::test]
async fn runs_refuse_an_offset_and_bad_paths_are_json() {
    let setup = setup().await;
    let server = &setup.server;
    let token = Caller::Bearer(&setup.acme_read);
    // No pagination: an offset would be ignored and clients would loop on the first page.
    refused(
        server,
        "/api/organizations/acme/runs?offset=1",
        token,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    refused(
        server,
        "/api/organizations/acme/runs?offset=0&limit=5",
        token,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;

    // A segment that is not UTF-8 once decoded: JSON, like every other error.
    for path in [
        "/api/organizations/%FF/projects",
        "/api/organizations/acme/projects/%FF/findings",
        "/api/findings/%FF",
        "/api/organizations/%FF/projects/web/vex",
    ] {
        refused(server, path, token, StatusCode::BAD_REQUEST).await;
    }
}

/// A search that matched more than it returns says so.
#[tokio::test]
async fn searches_say_when_they_were_cut() {
    let setup = setup().await;
    let server = &setup.server;
    let components: Vec<Value> = (0..=inventory::MAXIMUM_SEARCH_RESULTS)
        .map(|index| {
            json!({
                "type": "library",
                "name": format!("widget-{index:03}"),
                "version": "1.0.0",
                "purl": format!("pkg:npm/widget-{index:03}@1.0.0"),
            })
        })
        .collect();
    let document = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    })
    .to_string();
    let token = tokens::authenticate(&server.database, &setup.acme_upload)
        .await
        .unwrap()
        .unwrap();
    inventory::ingest(
        &server.database,
        &token,
        "acme",
        "web",
        inventory::parse(document.as_bytes()).unwrap(),
        UploadSource::default(),
    )
    .await
    .unwrap();
    let found = read(
        server,
        "/api/components?q=widget",
        Caller::Bearer(&setup.acme_read),
    )
    .await;
    assert_documented("/api/components", &found);
    assert_eq!(
        found["items"].as_array().unwrap().len(),
        inventory::MAXIMUM_SEARCH_RESULTS
    );
    assert_eq!(found["truncated"], true);
    let narrower = read(
        server,
        "/api/components?q=widget-000",
        Caller::Bearer(&setup.acme_read),
    )
    .await;
    assert_eq!(narrower["truncated"], false);
}

/// The interface's server functions are served at `/api/{name}`: none may share a path with a
/// route of the read API, or the router would panic at start-up or answer the wrong handler.
#[test]
fn server_functions_never_collide_with_the_read_api() {
    let functions: Vec<&str> = leptos::server_fn::axum::server_fn_paths()
        .map(|(path, _)| path)
        .collect();
    assert!(
        functions.contains(&"/api/load_organizations"),
        "the server functions are registered: {functions:?}"
    );
    // Two paths collide when they have as many segments and each matches, a `{parameter}`
    // matching anything.
    let collides = |function: &str, route: &str| {
        let function: Vec<&str> = function.split('/').collect();
        let route: Vec<&str> = route.split('/').collect();
        function.len() == route.len()
            && function
                .iter()
                .zip(&route)
                .all(|(function, route)| function == route || route.starts_with('{'))
    };
    for function in &functions {
        for route in PATHS {
            assert!(
                !collides(function, route),
                "the server function {function} collides with {route}"
            );
        }
    }
}

/// Read tokens are refused on the Dependency-Track multipart upload before the form is read.
#[tokio::test]
async fn read_tokens_are_refused_on_the_multipart_upload() {
    let setup = setup().await;
    let server = &setup.server;
    let projects_before = project_count(server).await;
    const BOUNDARY: &str = "----formdata-test";
    let bom = String::from_utf8(sbom_document("cyclonedx-npm.json")).unwrap();
    let form = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"projectName\"\r\n\r\ncreated\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"autoCreate\"\r\n\r\ntrue\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"bom\"; filename=\"bom\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n{bom}\r\n--{BOUNDARY}--\r\n"
    );
    for token in [&setup.acme_read, &setup.acme_web_read] {
        let response = server
            .send(
                Request::post("/api/v1/bom")
                    .header(
                        header::CONTENT_TYPE,
                        format!("multipart/form-data; boundary={BOUNDARY}"),
                    )
                    .header("X-Api-Key", token.as_str())
                    .body(Body::from(form.clone()))
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(project_count(server).await, projects_before);

    // The same form with an upload token goes through.
    let response = server
        .send(
            Request::post("/api/v1/bom")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                )
                .header("X-Api-Key", &setup.acme_upload)
                .body(Body::from(form))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn license_policies_and_violations_are_read() {
    use nanobom_domain::licenses::{self, Action, Policy, Rule};
    let setup = setup().await;
    let server = &setup.server;
    let token = Caller::Bearer(&setup.acme_read);
    let policy_path = "/api/organizations/acme/license-policy";
    let violations_path = "/api/organizations/acme/projects/web/license-violations";

    let policy = read(server, policy_path, token).await;
    assert_documented("/api/organizations/{organization}/license-policy", &policy);
    assert_eq!(
        policy,
        json!({"active": false, "unlisted": "allow", "unknown": "allow", "rules": []})
    );
    let violations = read(server, violations_path, token).await;
    assert_documented(
        "/api/organizations/{organization}/projects/{project}/license-violations",
        &violations,
    );
    assert_eq!(
        violations,
        json!({"items": [], "total": 0, "limit": 100, "offset": 0, "active": false, "forbidden": 0, "warned": 0})
    );

    let acme = organizations::find(&server.database, &setup.alice, "acme")
        .await
        .unwrap();
    // Every component of the npm fixture is MIT.
    licenses::set_policy(
        &server.database,
        &setup.alice,
        acme.id,
        &Policy {
            unlisted: Action::Forbid,
            unknown: Action::Warn,
            rules: vec![
                Rule {
                    license: "mit".to_owned(),
                    action: Action::Warn,
                },
                Rule {
                    license: "Apache-2.0".to_owned(),
                    action: Action::Allow,
                },
            ],
        },
    )
    .await
    .unwrap();
    let policy = read(server, policy_path, Caller::Session(&setup.cookie)).await;
    assert_documented("/api/organizations/{organization}/license-policy", &policy);
    assert_eq!(
        policy,
        json!({
            "active": true,
            "unlisted": "forbid",
            "unknown": "warn",
            "rules": [
                {"license": "Apache-2.0", "action": "allow"},
                {"license": "MIT", "action": "warn"},
            ],
        })
    );

    let page = read(server, &format!("{violations_path}?limit=2"), token).await;
    assert_documented(
        "/api/organizations/{organization}/projects/{project}/license-violations",
        &page,
    );
    assert_eq!(page["total"], 3);
    assert_eq!(
        (page["forbidden"].clone(), page["warned"].clone()),
        (json!(0), json!(3))
    );
    assert_eq!(page["active"], true);
    assert_eq!(
        page["items"][0],
        json!({
            "component": {
                "purl": "pkg:npm/%40babel/helper-string-parser@7.25.9",
                "name": "@babel/helper-string-parser",
                "version": "7.25.9",
                "ecosystem": "npm",
                "license": "MIT",
            },
            "verdict": "warn",
            "licenses": ["MIT"],
        })
    );
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    let rest = read(server, &format!("{violations_path}?offset=2"), token).await;
    let names: Vec<&str> = rest["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["component"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["minimist"]);
    refused(
        server,
        &format!("{violations_path}?limit=0"),
        token,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;

    // Revalidation, as on every route.
    let response = get(server, violations_path, token).await;
    let etag = response.headers()[header::ETAG].clone();
    let response = server
        .send(
            Request::get(violations_path)
                .header(header::AUTHORIZATION, format!("Bearer {}", setup.acme_read))
                .header(header::IF_NONE_MATCH, etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);

    // Isolation: another organization's token, and a project token outside its project.
    for path in [policy_path, violations_path] {
        refused(
            server,
            path,
            Caller::Bearer(&setup.globex_read),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    read(
        server,
        violations_path,
        Caller::Bearer(&setup.acme_web_read),
    )
    .await;
    refused(
        server,
        "/api/organizations/acme/projects/api/license-violations",
        Caller::Bearer(&setup.acme_web_read),
        StatusCode::NOT_FOUND,
    )
    .await;
    refused(
        server,
        policy_path,
        Caller::Anonymous,
        StatusCode::UNAUTHORIZED,
    )
    .await;
}

#[tokio::test]
async fn reporting_candidates_are_read_with_their_drafts() {
    let setup = setup().await;
    let server = &setup.server;
    let token = Caller::Bearer(&setup.acme_read);
    let path = "/api/organizations/acme/reporting-candidates";
    let documented = "/api/organizations/{organization}/reporting-candidates";
    let list = read(server, path, token).await;
    assert_documented(documented, &list);
    assert_eq!(list, json!({"enabled": false, "items": []}));
    let acme = organizations::find(&server.database, &setup.alice, "acme")
        .await
        .unwrap();
    reporting::set_enabled(&server.database, &setup.alice, acme.id, true)
        .await
        .unwrap();
    let list = read(server, path, token).await;
    assert_documented(documented, &list);
    let items = list["items"].as_array().unwrap();
    // Lodash is known exploited in both projects: one candidate per product.
    let projects: Vec<&str> = items
        .iter()
        .map(|item| item["project_slug"].as_str().unwrap())
        .collect();
    assert_eq!(projects, ["api", "web"]);
    assert!(
        items
            .iter()
            .all(|item| item["vulnerability_id"] == "CVE-2021-23337")
    );
    let id = items[0]["id"].as_i64().unwrap();

    let candidate = format!("/api/reporting-candidates/{id}");
    let detail = read(server, &candidate, token).await;
    assert_documented("/api/reporting-candidates/{candidate}", &detail);
    assert_eq!(detail["can_manage"], false);
    assert_eq!(detail["evidence"][0]["source"], "kev");
    assert_eq!(detail["to_complete"], "to complete");
    assert_eq!(detail["drafts"][0]["step"], "early_warning");
    assert_eq!(
        detail["drafts"][0]["fields"][0],
        json!({"label": "Product", "value": "api", "hint": null})
    );
    let french = read(server, &format!("{candidate}?language=fr"), token).await;
    assert_eq!(french["drafts"][0]["fields"][0]["label"], "Produit");
    refused(
        server,
        &format!("{candidate}?language=de"),
        token,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;

    // Out of reach: another organization, another project, not a number.
    let globex = Caller::Bearer(&setup.globex_read);
    refused(server, &candidate, globex, StatusCode::NOT_FOUND).await;
    refused(server, path, globex, StatusCode::NOT_FOUND).await;
    let web_only = Caller::Bearer(&setup.acme_web_read);
    refused(server, &candidate, web_only, StatusCode::NOT_FOUND).await;
    let web_list = read(server, path, web_only).await;
    assert_eq!(web_list["items"].as_array().unwrap().len(), 1);
    refused(
        server,
        "/api/reporting-candidates/first",
        token,
        StatusCode::NOT_FOUND,
    )
    .await;
}
