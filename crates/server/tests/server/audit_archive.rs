//! The audit archive download.

use std::{collections::BTreeMap, io::Read};

use crate::common::{TestServer, body_json, sbom_document, server, user};
use axum::{
    body::{Body, to_bytes},
    http::{Request, Response, StatusCode, header},
};
use flate2::read::DeflateDecoder;
use nanobom_domain::{
    organizations,
    tokens::{self, Scope},
};
use serde_json::Value;

const PATH: &str = "/api/organizations/acme/projects/web/audit-archive";

fn put(token: &str, path: &str, body: Vec<u8>) -> Request<Body> {
    Request::put(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body))
        .unwrap()
}

fn get(token: Option<&str>, path: &str) -> Request<Body> {
    let mut request = Request::get(path);
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    request.body(Body::empty()).unwrap()
}

fn le16(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()))
}

fn le32(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

/// The entries of a ZIP archive, read through its central directory.
fn read_entries(archive: &[u8]) -> BTreeMap<String, Vec<u8>> {
    // The end record has no comment: it is the last 22 bytes.
    let end = archive.len() - 22;
    assert_eq!(le32(archive, end), 0x0605_4b50);
    let count = le16(archive, end + 10);
    let mut at = le32(archive, end + 16);
    let mut entries = BTreeMap::new();
    for _ in 0..count {
        assert_eq!(le32(archive, at), 0x0201_4b50);
        let compressed = le32(archive, at + 20);
        let size = le32(archive, at + 24);
        let name_length = le16(archive, at + 28);
        let skipped = le16(archive, at + 30) + le16(archive, at + 32);
        let local = le32(archive, at + 42);
        let name = String::from_utf8(archive[at + 46..at + 46 + name_length].to_vec()).unwrap();
        let data = local + 30 + le16(archive, local + 26) + le16(archive, local + 28);
        let mut content = Vec::new();
        DeflateDecoder::new(&archive[data..data + compressed])
            .read_to_end(&mut content)
            .unwrap();
        assert_eq!(content.len(), size, "{name}");
        entries.insert(name, content);
        at += 46 + name_length + skipped;
    }
    entries
}

async fn bytes(response: Response<Body>) -> Vec<u8> {
    to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

struct Setup {
    server: TestServer,
    upload: String,
    read: String,
}

async fn setup() -> Setup {
    let server = server(&[]).await;
    let owner = user(&server.database, "owner").await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let mut secrets = Vec::new();
    for scope in [Scope::Upload, Scope::Read] {
        secrets.push(
            tokens::create_with_scope(
                &server.database,
                &owner,
                organization.id,
                None,
                "token",
                scope,
            )
            .await
            .unwrap()
            .secret,
        );
    }
    Setup {
        server,
        read: secrets.pop().unwrap(),
        upload: secrets.pop().unwrap(),
    }
}

#[tokio::test]
async fn the_archive_holds_every_document_of_the_version() {
    let setup = setup().await;
    let first = sbom_document("cyclonedx-npm.json");
    let second = sbom_document("cyclonedx-py.json");
    for document in [&first, &second] {
        let response = setup
            .server
            .send(put(
                &setup.upload,
                "/api/organizations/acme/projects/web/sbom?version=1.0",
                document.clone(),
            ))
            .await;
        assert!(response.status().is_success());
    }

    let response = setup
        .server
        .send(get(Some(&setup.read), &format!("{PATH}?version=1.0")))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/zip");
    assert_eq!(
        response.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=\"acme-web-1.0-audit.zip\""
    );
    assert!(
        response.headers()[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("private")
    );
    let entries = read_entries(&bytes(response).await);
    let documents: Vec<&Vec<u8>> = entries
        .iter()
        .filter(|(name, _)| name.starts_with("sbom/"))
        .map(|(_, content)| content)
        .collect();
    assert_eq!(documents.len(), 2);
    assert!(documents.contains(&&first) && documents.contains(&&second));
    for name in [
        "manifest.json",
        "vex.cdx.json",
        "report.html",
        "finding-history.json",
    ] {
        assert!(entries.contains_key(name), "{name}");
    }
    let report = String::from_utf8(entries["report.html"].clone()).unwrap();
    assert!(report.contains("<html") && report.contains("web"));
    let manifest: Value = serde_json::from_slice(&entries["manifest.json"]).unwrap();
    assert_eq!(manifest["version"], "1.0");
    assert_eq!(manifest["documents"], "all");

    // Only the newest document, when the version has many.
    let response = setup
        .server
        .send(get(
            Some(&setup.read),
            &format!("{PATH}?version=1.0&documents=latest"),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let entries = read_entries(&bytes(response).await);
    let documents: Vec<&Vec<u8>> = entries
        .iter()
        .filter(|(name, _)| name.starts_with("sbom/"))
        .map(|(_, content)| content)
        .collect();
    assert_eq!(documents, [&second]);
}

#[tokio::test]
async fn the_archive_needs_access_and_valid_parameters() {
    let setup = setup().await;
    let response = setup
        .server
        .send(put(
            &setup.upload,
            "/api/organizations/acme/projects/web/sbom",
            sbom_document("syft.json"),
        ))
        .await;
    assert!(response.status().is_success());

    let response = setup.server.send(get(None, PATH)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let stranger = user(&setup.server.database, "stranger").await;
    let globex = organizations::create(&setup.server.database, &stranger, "globex", "Globex")
        .await
        .unwrap();
    let other = tokens::create_with_scope(
        &setup.server.database,
        &stranger,
        globex.id,
        None,
        "token",
        Scope::Read,
    )
    .await
    .unwrap()
    .secret;
    let response = setup.server.send(get(Some(&other), PATH)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(body_json(response).await["error"].is_string());

    let response = setup
        .server
        .send(get(Some(&setup.read), &format!("{PATH}?version=9.9")))
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let response = setup
        .server
        .send(get(Some(&setup.read), &format!("{PATH}?documents=some")))
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body_json(response).await["error"],
        "documents must be all or latest"
    );
}
