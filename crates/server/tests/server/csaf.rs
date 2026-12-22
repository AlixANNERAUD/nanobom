//! The CSAF export of the API.

use crate::common::{TestServer, body_json, sbom_document, server, user};
use axum::{
    body::Body,
    http::{Request, Response, StatusCode, header},
};
use nanobom_domain::{organizations, tokens};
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
    token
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
