//! The download of the SBOM documents kept with uploads.

use crate::common::{TestServer, body_json, sbom_document, server, user};
use axum::{
    body::{Body, to_bytes},
    http::{Request, Response, StatusCode, header},
};
use base64::Engine;
use nanobom_domain::{
    organizations,
    tokens::{self, Scope},
};
use nanobom_entity::{sbom_documents, sbom_uploads};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, EntityTrait, IntoActiveModel, QueryOrder};
use serde_json::json;
use sha2::{Digest, Sha256};

const SBOM: &str = "/api/organizations/acme/projects/web/sbom";

fn put(token: &str, path: &str, body: Vec<u8>) -> Request<Body> {
    Request::put(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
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

async fn bytes(response: Response<Body>) -> Vec<u8> {
    to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

fn header_text<'a>(response: &'a Response<Body>, name: &str) -> &'a str {
    response
        .headers()
        .get(name)
        .unwrap_or_else(|| panic!("the header {name}"))
        .to_str()
        .unwrap()
}

struct Setup {
    server: TestServer,
    /// An upload token of the organization.
    upload: String,
    /// A read token of the organization.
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

/// The ids of every upload, oldest first.
async fn upload_ids(server: &TestServer) -> Vec<i64> {
    sbom_uploads::Entity::find()
        .order_by_asc(sbom_uploads::Column::Id)
        .all(&server.database)
        .await
        .unwrap()
        .into_iter()
        .map(|upload| upload.id)
        .collect()
}

fn upload_path(id: i64) -> String {
    format!("/api/organizations/acme/projects/web/uploads/{id}/sbom")
}

#[tokio::test]
async fn the_document_comes_back_exactly_as_received() {
    let setup = setup().await;
    let first = sbom_document("cyclonedx-npm.json");
    let second = sbom_document("cyclonedx-py.json");
    for document in [&first, &second] {
        let response = setup
            .server
            .send(put(
                &setup.upload,
                &format!("{SBOM}?version=1.0"),
                document.clone(),
            ))
            .await;
        // `201` when the upload creates the project, `200` after.
        assert!(response.status().is_success(), "{}", response.status());
    }

    // The latest upload of the version, for a read token.
    let response = setup
        .server
        .send(get(Some(&setup.read), &format!("{SBOM}?version=1.0")))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_text(&response, "content-type"),
        "application/vnd.cyclonedx+json"
    );
    assert_eq!(
        header_text(&response, "content-length"),
        second.len().to_string()
    );
    let disposition = header_text(&response, "content-disposition");
    assert!(disposition.starts_with("attachment; filename=\"acme-web-1.0-"));
    assert!(disposition.ends_with(".cdx.json\""));
    assert!(header_text(&response, "cache-control").contains("private"));
    let digest = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&second));
    assert_eq!(
        header_text(&response, "repr-digest"),
        format!("sha-256=:{digest}:")
    );
    let hexadecimal: String = Sha256::digest(&second)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(header_text(&response, "etag"), format!("\"{hexadecimal}\""));
    assert_eq!(bytes(response).await, second);

    // Without a version, the latest version of the project.
    let response = setup.server.send(get(Some(&setup.read), SBOM)).await;
    assert_eq!(bytes(response).await, second);

    // Each upload keeps its own document.
    let ids = upload_ids(&setup.server).await;
    assert_eq!(ids.len(), 2);
    for (id, document) in ids.into_iter().zip([&first, &second]) {
        let response = setup
            .server
            .send(get(Some(&setup.read), &upload_path(id)))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(&bytes(response).await, document);
    }
}

#[tokio::test]
async fn an_spdx_document_keeps_its_media_type() {
    let setup = setup().await;
    let document = sbom_document("syft-spdx.json");
    let response = setup
        .server
        .send(put(&setup.upload, SBOM, document.clone()))
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);

    let response = setup.server.send(get(Some(&setup.read), SBOM)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_text(&response, "content-type"),
        "application/spdx+json"
    );
    assert!(header_text(&response, "content-disposition").ends_with(".spdx.json\""));
    assert_eq!(bytes(response).await, document);
}

#[tokio::test]
async fn a_dependency_track_upload_keeps_the_decoded_document() {
    let setup = setup().await;
    let document = sbom_document("cyclonedx-py.json");
    // Some clients put a byte order mark before the document.
    let mut sent = b"\xEF\xBB\xBF".to_vec();
    sent.extend(&document);
    let request = json!({
        "projectName": "web",
        "autoCreate": true,
        "bom": base64::engine::general_purpose::STANDARD.encode(&sent),
    });
    let response = setup
        .server
        .send(
            Request::put("/api/v1/bom")
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-Api-Key", &setup.upload)
                .body(Body::from(request.to_string()))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = setup.server.send(get(Some(&setup.read), SBOM)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(bytes(response).await, document);
}

#[tokio::test]
async fn a_caller_needs_access_to_the_project() {
    let setup = setup().await;
    let response = setup
        .server
        .send(put(&setup.upload, SBOM, sbom_document("syft.json")))
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let id = upload_ids(&setup.server).await[0];

    // No credentials, or an invalid token.
    for token in [None, Some("nbm_invalid")] {
        for path in [SBOM.to_owned(), upload_path(id)] {
            let response = setup.server.send(get(token, &path)).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
    }

    // A token of another organization finds nothing, as if the project did not exist.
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
    for path in [SBOM.to_owned(), upload_path(id)] {
        let response = setup.server.send(get(Some(&other), &path)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert!(body_json(response).await["error"].is_string());
    }

    // Unknown upload, unknown version, and an upload that does not belong to the project.
    for path in [
        upload_path(id + 1000),
        format!("{SBOM}?version=missing"),
        "/api/organizations/acme/projects/other/sbom".to_owned(),
        format!("/api/organizations/acme/projects/other/uploads/{id}/sbom"),
    ] {
        let response = setup.server.send(get(Some(&setup.read), &path)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }

    // The upload route still answers PUT only.
    let response = setup
        .server
        .send(
            Request::delete(SBOM)
                .header(header::AUTHORIZATION, format!("Bearer {}", setup.read))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn a_client_that_accepts_gzip_still_gets_the_document_as_stored() {
    let setup = setup().await;
    let document = sbom_document("cyclonedx-npm.json");
    let response = setup
        .server
        .send(put(&setup.upload, SBOM, document.clone()))
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);

    let response = setup
        .server
        .send(
            Request::get(SBOM)
                .header(header::AUTHORIZATION, format!("Bearer {}", setup.read))
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    // The strong `ETag` keeps the compression layer away: the length and the digest stay true.
    assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
    assert_eq!(
        header_text(&response, "content-length"),
        document.len().to_string()
    );
    assert!(response.headers().contains_key(header::ETAG));
    assert_eq!(bytes(response).await, document);
}

#[tokio::test]
async fn a_damaged_document_aborts_the_response() {
    let setup = setup().await;
    let document = sbom_document("cyclonedx-npm.json");
    let response = setup.server.send(put(&setup.upload, SBOM, document)).await;
    assert_eq!(response.status(), StatusCode::CREATED);

    // Cut the stored content in half.
    let row = sbom_documents::Entity::find()
        .one(&setup.server.database)
        .await
        .unwrap()
        .unwrap();
    let mut content = row.content.clone().expect("the content");
    content.truncate(content.len() / 2);
    let mut damaged = row.into_active_model();
    damaged.content = Set(Some(content));
    damaged.update(&setup.server.database).await.unwrap();

    let response = setup.server.send(get(Some(&setup.read), SBOM)).await;
    // The headers are sent before the content is read; the body fails instead of ending short.
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        to_bytes(response.into_body(), usize::MAX).await.is_err(),
        "a truncated document must not look complete"
    );
}

#[tokio::test]
async fn the_retention_pass_removes_old_documents_and_keeps_the_latest() {
    let setup = setup().await;
    let old = sbom_document("cyclonedx-npm.json");
    let newest = sbom_document("cyclonedx-py.json");
    for document in [&old, &newest] {
        let response = setup
            .server
            .send(put(&setup.upload, SBOM, document.clone()))
            .await;
        assert!(response.status().is_success());
    }
    let ids = upload_ids(&setup.server).await;
    // Both uploads are a year old: the latest one is kept all the same.
    for id in &ids {
        let mut row: sbom_uploads::ActiveModel = sbom_uploads::Entity::find_by_id(*id)
            .one(&setup.server.database)
            .await
            .unwrap()
            .unwrap()
            .into();
        row.uploaded_at = sea_orm::ActiveValue::Set(
            (chrono::Utc::now() - chrono::Duration::days(365)).fixed_offset(),
        );
        sea_orm::ActiveModelTrait::update(row, &setup.server.database)
            .await
            .unwrap();
    }

    // Zero days keeps everything: the loop is not even started.
    assert!(nanobom::document_retention::start(setup.server.database.clone(), 0).is_none());
    assert_eq!(
        nanobom::document_retention::run_once(&setup.server.database, 30).await,
        1
    );

    let response = setup
        .server
        .send(get(Some(&setup.read), &upload_path(ids[0])))
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = setup
        .server
        .send(get(Some(&setup.read), &upload_path(ids[1])))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(bytes(response).await, newest);
    // The history still says what was uploaded, and that the content is gone.
    let uploads = body_json(
        setup
            .server
            .send(get(
                Some(&setup.read),
                "/api/organizations/acme/projects/web/uploads",
            ))
            .await,
    )
    .await;
    let removed = uploads["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|upload| upload["id"] == ids[0])
        .unwrap();
    assert_eq!(removed["document"]["available"], false);
    assert!(removed["document"]["removed_at"].is_string());
    assert_eq!(removed["document"]["size"], old.len());
}
