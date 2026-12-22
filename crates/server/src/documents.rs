//! Downloads of the SBOM documents kept with uploads ([`nanobom_domain::documents`]):
//!
//! - `GET /api/organizations/{organization}/projects/{project}/sbom?version=` is the document of
//!   the latest upload of a project version, the latest version when `version` is absent.
//! - `GET /api/organizations/{organization}/projects/{project}/uploads/{upload}/sbom` is the
//!   document of one upload.
//!
//! The response is the document exactly as received, with the media type it was received as, its
//! SHA-256 digest in the `Repr-Digest` header (`sha-256=:<base64>:`, RFC 9530) and the same digest
//! in hexadecimal as a strong `ETag`. A strong `ETag` keeps [`crate::http`] from compressing the
//! response: the `Content-Length` and the digest describe the document as stored, so they stay
//! true. Callers are those of the read API ([`read_api::reader`]): a token of either scope, or
//! the session cookie, so the project page can link to the routes. A document that does not exist
//! (an upload made before documents were kept, or one the retention removed) is `404`, like one
//! of another organization.
//!
//! The first route shares its path with the upload route of [`crate::api`], which answers `PUT`
//! only. The routes sit behind the session layer, like [`crate::vex`].
//!
//! The document is inflated a chunk at a time, when the server polls the response body: the
//! memory used does not grow with the size of the document, a slow client holds back the
//! inflating, and no thread waits for the client. Damaged stored content ends the body with an
//! error, which aborts the connection, so that the client does not take a truncated document for
//! a complete one.

use std::{
    io::Read,
    pin::Pin,
    task::{Context, Poll},
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use nanobom_authentication::AuthenticationSession;
use nanobom_domain::documents::{self, Document, DocumentReader};

use crate::{
    api::ApiError,
    read_api::{self, ApiPath, VersionParameter},
    state::AppState,
};

/// The size of the chunks sent to the client.
const CHUNK_BYTES: usize = 64 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/organizations/{organization}/projects/{project}/sbom",
            get(latest),
        )
        .route(
            "/api/organizations/{organization}/projects/{project}/uploads/{upload}/sbom",
            get(upload),
        )
}

/// `GET …/sbom`: the document of the latest upload of a version.
async fn latest(
    State(state): State<AppState>,
    ApiPath((organization, project)): ApiPath<(String, String)>,
    parameters: Result<Query<VersionParameter>, QueryRejection>,
    headers: HeaderMap,
    session: AuthenticationSession,
) -> Response {
    let result = async {
        let Query(parameters) = parameters.map_err(read_api::query_error)?;
        let reader = read_api::reader(&state, &headers, &session).await?;
        let document = documents::latest_of_version(
            &state.database,
            reader,
            &organization,
            &project,
            parameters.version(),
        )
        .await?;
        Ok::<_, ApiError>(download(document))
    }
    .await;
    finish(result)
}

/// `GET …/uploads/{upload}/sbom`: the document of one upload.
async fn upload(
    State(state): State<AppState>,
    ApiPath((organization, project, upload)): ApiPath<(String, String, i64)>,
    headers: HeaderMap,
    session: AuthenticationSession,
) -> Response {
    let result = async {
        let reader = read_api::reader(&state, &headers, &session).await?;
        let document =
            documents::of_upload(&state.database, reader, &organization, &project, upload).await?;
        Ok::<_, ApiError>(download(document))
    }
    .await;
    finish(result)
}

/// Like the other read routes, the response is private to its caller, errors included.
fn finish(result: Result<Response, ApiError>) -> Response {
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    read_api::private(&mut response);
    response
}

fn download(mut document: Document) -> Response {
    let file_name = format!("{}.{}", file_stem(&document), document.extension());
    let mut response = Response::new(Body::from_stream(Inflate::new(document.take_reader())));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&document.media_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(document.size));
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{file_name}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    // The digest is stored in hexadecimal; RFC 9530 wants the bytes in base64.
    if let Some(value) = digest_header(&document.digest) {
        headers.insert("repr-digest", value);
    }
    if let Ok(value) = HeaderValue::from_str(&format!("\"{}\"", document.digest)) {
        headers.insert(header::ETAG, value);
    }
    response
}

/// `organization-project-version-upload`, with every character that is not safe in a file name
/// replaced by a hyphen. The slugs are the stored ones, not the ones in the path, which the
/// caller may have typed in another case. Slugs are already safe; the version is free text.
fn file_stem(document: &Document) -> String {
    let mut stem = format!("{}-{}", document.organization_slug, document.project_slug);
    if !document.version.is_empty() {
        stem = format!("{stem}-{}", document.version);
    }
    safe_file_name(&format!("{stem}-{}", document.upload.id))
}

/// `name` with every character that is not safe in a file name replaced by a hyphen.
pub(crate) fn safe_file_name(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character
            } else {
                '-'
            }
        })
        .collect()
}

fn digest_header(hexadecimal: &str) -> Option<HeaderValue> {
    let bytes: Option<Vec<u8>> = hexadecimal
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(pair, 16).ok()
        })
        .collect();
    HeaderValue::from_str(&format!("sha-256=:{}:", STANDARD.encode(bytes?))).ok()
}

/// The inflated document, one chunk for each poll. Inflating a chunk takes well under a
/// millisecond, so it runs in the poll itself, without a thread of the blocking pool or a
/// channel.
struct Inflate {
    reader: DocumentReader,
    finished: bool,
}

impl Inflate {
    fn new(reader: DocumentReader) -> Self {
        Self {
            reader,
            finished: false,
        }
    }
}

impl futures_core::Stream for Inflate {
    type Item = std::io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.finished {
            return Poll::Ready(None);
        }
        let mut chunk = vec![0; CHUNK_BYTES];
        match self.reader.read(&mut chunk) {
            Ok(0) => {
                self.finished = true;
                Poll::Ready(None)
            }
            Ok(count) => {
                chunk.truncate(count);
                Poll::Ready(Some(Ok(Bytes::from(chunk))))
            }
            Err(error) => {
                // The response already started: the error aborts it.
                self.finished = true;
                Poll::Ready(Some(Err(error)))
            }
        }
    }
}
