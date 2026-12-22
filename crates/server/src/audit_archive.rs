//! The audit archive of a project version ([`nanobom_domain::audit_archive`]), on
//! `GET /api/organizations/{organization}/projects/{project}/audit-archive`.
//!
//! The response is a ZIP file with the SBOM documents of the version, its VEX document, its
//! vulnerability report and the history of its findings. Parameters:
//!
//! - `version`, the project version; the latest version when absent. An unknown version is
//!   `404`.
//! - `documents`, `all` (the default) for the document of every upload to the version, or
//!   `latest` for the newest one. Another value is `422`.
//!
//! It accepts the callers of the read API ([`read_api::reader`]): a token of either scope, or
//! the session cookie, so that the project page can link to it. Everything that can fail on
//! authorization or on the version is checked before the first byte is sent, and so are the
//! limits of ZIP: an archive of more than 65,534 files, or of about 4 GiB, is `422`. The archive
//! is then built and streamed one entry at a time through a bounded channel. Nanobom does not
//! load all the documents at once; the manifest and the list of entries grow with the number of
//! uploads. It has no `Content-Length`: the size of a stored document
//! is known only once it is read. If the archive cannot be completed, for example because a
//! document was removed meanwhile, the response is aborted and the client sees a failed
//! download, never a truncated archive that looks whole.
//!
//! The report is in the language of `Accept-Language`, as on [`crate::report`].

use std::{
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
use chrono::Utc;
use nanobom_authentication::AuthenticationSession;
use nanobom_domain::{
    audit_archive::{self, Archive, Selection},
    report,
};
use serde::Deserialize;
use tokio::sync::mpsc;

use crate::{
    api::ApiError,
    documents::safe_file_name,
    read_api::{self, ApiPath},
    state::AppState,
};

/// Chunks waiting for the client at most.
const QUEUED_CHUNKS: usize = 2;

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/api/organizations/{organization}/projects/{project}/audit-archive",
        get(export),
    )
}

#[derive(Debug, Default, Deserialize)]
struct Parameters {
    version: Option<String>,
    documents: Option<String>,
}

/// `GET …/audit-archive`. Like the read API's, the response is private to its caller
/// ([`read_api::private`]), errors included.
async fn export(
    state: State<AppState>,
    path: ApiPath<(String, String)>,
    parameters: Result<Query<Parameters>, QueryRejection>,
    headers: HeaderMap,
    session: AuthenticationSession,
) -> Response {
    let mut response = build(state, path, parameters, headers, session)
        .await
        .unwrap_or_else(IntoResponse::into_response);
    read_api::private(&mut response);
    // The report follows Accept-Language, so a cache must key on it too.
    response.headers_mut().insert(
        header::VARY,
        HeaderValue::from_static("Cookie, Authorization, X-Api-Key, Accept-Language"),
    );
    response
}

async fn build(
    State(state): State<AppState>,
    ApiPath((organization, project)): ApiPath<(String, String)>,
    parameters: Result<Query<Parameters>, QueryRejection>,
    headers: HeaderMap,
    session: AuthenticationSession,
) -> Result<Response, ApiError> {
    let Query(parameters) = parameters.map_err(read_api::query_error)?;
    let selection = match parameters.documents.as_deref().map(str::trim) {
        None => Selection::All,
        Some(value) => Selection::parse(value).ok_or_else(|| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "documents must be all or latest",
            )
        })?,
    };
    let version = parameters.version.as_deref().map(str::trim);
    let reader = read_api::reader(&state, &headers, &session).await?;
    let collected = audit_archive::collect(
        &state.database,
        reader,
        &organization,
        &project,
        version,
        selection,
    )
    .await?;
    // The report is of the version `collect` found, not of the latest one a second time: an
    // upload between the two calls must not put another version in the report.
    let report = report::build(
        &state.database,
        reader,
        &organization,
        &project,
        Some(collected.version.as_str()),
        state.options.stale_after_days,
    )
    .await?;
    let accept_language = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok());
    let html = crate::report::html(&state, report, accept_language).await;

    let mut stem = format!("{organization}-{project}");
    if !collected.version.is_empty() {
        stem = format!("{stem}-{}", collected.version);
    }
    let file_name = safe_file_name(&format!("{stem}-audit"));
    // Refuses an archive that ZIP cannot hold (`422`) while the response has not started.
    let archive = Archive::new(collected, html.into_bytes(), Utc::now())?;

    let (sender, receiver) = mpsc::channel(QUEUED_CHUNKS);
    let stream = ChunkStream(receiver);
    let database = state.database.clone();
    tokio::spawn(stream_archive(archive, database, sender));
    let mut response = Response::new(Body::from_stream(stream));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{file_name}.zip\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

/// Sends the archive chunk by chunk, until it is complete, the client leaves or it fails.
async fn stream_archive(
    mut archive: Archive,
    database: sea_orm::DatabaseConnection,
    sender: tokio::sync::mpsc::Sender<std::io::Result<Bytes>>,
) {
    loop {
        match archive.next_chunk(&database).await {
            Ok(Some(chunk)) => {
                if sender.send(Ok(Bytes::from(chunk))).await.is_err() {
                    // The client went away.
                    return;
                }
            }
            Ok(None) => return,
            Err(error) => {
                tracing::error!(%error, "cannot complete an audit archive");
                let _ = sender.send(Err(error)).await;
                return;
            }
        }
    }
}

/// The chunks of the archive, which [`stream_archive`] sends through a bounded channel. An
/// error ends the body abnormally, so that a client does not take a truncated archive for a
/// complete one.
struct ChunkStream(mpsc::Receiver<std::io::Result<Bytes>>);

impl futures_core::Stream for ChunkStream {
    type Item = std::io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(context)
    }
}
