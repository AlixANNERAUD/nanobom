//! CSAF documents of projects ([`nanobom_domain::csaf`]): `GET
//! /api/organizations/{organization}/projects/{project}/csaf` exports the findings of a project
//! version as a CSAF 2.0 document with the VEX profile. It accepts the callers of the read API
//! ([`read_api::reader`]) and `?version=` (the latest version when absent), like the VEX export
//! ([`crate::vex`]), and sits behind the session layer for the same reason.
//!
//! The publisher of the instance comes from `--csaf-publisher-name` and
//! `--csaf-publisher-namespace` ([`publisher`]). An organization can replace it in its own
//! documents ([`nanobom_domain::csaf_publisher`]).

use axum::{
    Json, Router,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
    routing::get,
};
use nanobom_authentication::AuthenticationSession;
use nanobom_domain::csaf;

use crate::{
    api::ApiError,
    command_line::ServeOptions,
    read_api::{self, ApiPath, VersionParameter},
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/api/organizations/{organization}/projects/{project}/csaf",
        get(export),
    )
}

/// The publisher of CSAF documents: the configured name and namespace, by default the host and
/// the origin of the public URL, since the instance is what serves the documents.
pub fn publisher(options: &ServeOptions) -> csaf::Publisher {
    let public_url = &options.public_url;
    // One form for the namespace, configured or not: no trailing slash, so that
    // `https://example.com` and `https://example.com/` name the same publisher.
    let namespace = options.csaf_publisher_namespace.as_ref().map_or_else(
        || public_url.origin().ascii_serialization(),
        |url| url.as_str().trim_end_matches('/').to_owned(),
    );
    csaf::Publisher {
        name: options
            .csaf_publisher_name
            .clone()
            .unwrap_or_else(|| public_url.host_str().unwrap_or("nanobom").to_owned()),
        namespace,
    }
}

/// `GET …/csaf`: the project's findings as a CSAF document, as a download named per the
/// specification. Private to its caller like the read API's responses, errors included.
async fn export(
    state: State<AppState>,
    path: ApiPath<(String, String)>,
    parameters: Result<Query<VersionParameter>, QueryRejection>,
    headers: HeaderMap,
    session: AuthenticationSession,
) -> Response {
    let mut response = export_document(state, path, parameters, headers, session)
        .await
        .into_response();
    read_api::private(&mut response);
    response
}

async fn export_document(
    State(state): State<AppState>,
    ApiPath((organization, project)): ApiPath<(String, String)>,
    parameters: Result<Query<VersionParameter>, QueryRejection>,
    headers: HeaderMap,
    session: AuthenticationSession,
) -> Result<Response, ApiError> {
    let Query(parameters) = parameters.map_err(read_api::query_error)?;
    let reader = read_api::reader(&state, &headers, &session).await?;
    let document = csaf::export(
        &state.database,
        reader,
        &organization,
        &project,
        parameters.version(),
        &publisher(&state.options),
    )
    .await?;
    let file_name = csaf::file_name(&document.document.tracking.id);
    let mut response = Json(document).into_response();
    // The file name has only lowercase letters, digits, `+`, `-`, `_` and `.`: no quoting rules.
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{file_name}\"")) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}
