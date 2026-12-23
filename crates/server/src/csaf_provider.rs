//! The CSAF provider of the instance ([`nanobom_domain::csaf_provider`]): `GET
//! /.well-known/csaf/…`, the directory distribution of section 7.1 of the CSAF 2.0
//! specification, for the projects listed in it.
//!
//! | Path under `/.well-known/csaf/` | Content |
//! | --- | --- |
//! | (empty) | Listing: `provider-metadata.json`, `white/` |
//! | `provider-metadata.json` | The provider metadata |
//! | `white/` | Listing: `index.txt`, `changes.csv`, the year folders |
//! | `white/index.txt`, `white/changes.csv` | The lists of requirements 12 and 13 |
//! | `white/{year}/` | Listing: the documents and their hashes |
//! | `white/{year}/{file}.json`, `….json.sha256` | A public document and its SHA-256 |
//!
//! Everything is public and served outside the session layer, like the public pages
//! ([`crate::public_pages`]). While no project is listed, every path is the same empty `404` as
//! any unknown path. Responses are `Cache-Control: public, max-age=300`; a document and its hash
//! come from the same kept bytes (see below), but two requests some minutes apart may disagree.
//!
//! # Cost
//!
//! Anyone can send requests here, so the work of each one is bounded:
//!
//! - The listings, `index.txt`, `changes.csv` and the metadata read the entries of the
//!   documents ([`csaf_provider::entries`]): dates from the revision histories, no document is
//!   built. One request at a time computes them, and the result is kept for
//!   [`LISTING_LIFETIME`], so a newly listed version can take that long to appear.
//! - A document or a hash is built only when the entries list it, so an unknown name is a `404`
//!   that builds nothing. At most [`CONCURRENT_DOCUMENTS`] documents are built at once, and the
//!   bytes are kept for [`LISTING_LIFETIME`], up to [`KEPT_BYTES`] in all, so requests that
//!   repeat one document do not hold the build slots (a larger document is built each time). A
//!   kept document is served only after [`csaf_provider::check`]: a project that leaves the
//!   provider leaves it at once.
//! - A request that waits longer than [`WAIT`] for the entries or for a build is answered
//!   `503 Service Unavailable` with `Retry-After`, instead of queueing without limit.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use nanobom_domain::{
    Error,
    csaf::Publisher,
    csaf_provider::{self, Aggregators, ProviderEntry},
};
use sea_orm::DatabaseConnection;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Semaphore, SemaphorePermit};

use crate::{command_line::ServeOptions, state::AppState};

/// The folder of TLP:WHITE documents, the only ones the provider serves.
const WHITE: &str = "white";

/// How long the entries of the documents, and each built document, are reused.
pub const LISTING_LIFETIME: Duration = Duration::from_secs(60);

/// How many documents are built at once.
pub const CONCURRENT_DOCUMENTS: usize = 2;

/// The most memory that the kept documents take, in bytes.
pub const KEPT_BYTES: usize = 32 * 1024 * 1024;

/// How long a request waits for the entries or a build before it is answered `503`.
pub const WAIT: Duration = Duration::from_secs(5);

const JSON: &str = "application/json";
const TEXT: &str = "text/plain; charset=utf-8";
const CSV: &str = "text/csv; charset=utf-8";
const HTML: &str = "text/html; charset=utf-8";

/// The provider's share of the application state: the entries and the documents kept for
/// [`LISTING_LIFETIME`], and the build slots of documents.
#[derive(Clone)]
pub struct Provider {
    entries: Arc<Mutex<Option<Kept<Entries>>>>,
    /// By file name.
    documents: Arc<Mutex<BTreeMap<String, Kept<Bytes>>>>,
    builds: Arc<Semaphore>,
}

impl Default for Provider {
    fn default() -> Self {
        Self {
            entries: Arc::default(),
            documents: Arc::default(),
            builds: Arc::new(Semaphore::new(CONCURRENT_DOCUMENTS)),
        }
    }
}

/// A value and when it was made.
type Kept<T> = (Instant, T);

type Entries = Arc<Vec<ProviderEntry>>;

/// Why a request is not answered with content.
enum Failure {
    NotFound,
    /// The wait for the entries or a build was too long.
    Busy,
    Domain(Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        match error {
            Error::NotFound => Failure::NotFound,
            error => Failure::Domain(error),
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        match self {
            Failure::NotFound => not_found(),
            Failure::Busy => (
                StatusCode::SERVICE_UNAVAILABLE,
                [
                    (header::RETRY_AFTER, "10"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
            )
                .into_response(),
            Failure::Domain(error) => {
                tracing::error!(%error, "cannot serve the CSAF provider");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }
}

impl Provider {
    /// The entries of the documents, read again when older than [`LISTING_LIFETIME`]. Holding
    /// the lock while they are read makes concurrent requests wait for one reading.
    async fn entries(
        &self,
        database: &DatabaseConnection,
        publisher: &Publisher,
    ) -> Result<Entries, Failure> {
        let mut kept = tokio::time::timeout(WAIT, self.entries.lock())
            .await
            .map_err(|_| Failure::Busy)?;
        if let Some((read_at, entries)) = kept.as_ref()
            && read_at.elapsed() < LISTING_LIFETIME
        {
            return Ok(entries.clone());
        }
        let entries = Arc::new(csaf_provider::entries(database, publisher).await?);
        *kept = Some((Instant::now(), entries.clone()));
        Ok(entries)
    }

    /// The bytes of the document at `{year}/{file_name}`, built again when older than
    /// [`LISTING_LIFETIME`].
    async fn document(
        &self,
        state: &AppState,
        year: i32,
        file_name: &str,
    ) -> Result<Bytes, Failure> {
        let database = &state.database;
        let publisher = crate::csaf::publisher(&state.options);
        csaf_provider::check(database, &publisher, file_name).await?;
        if let Some(body) = self.kept_document(file_name).await {
            return Ok(body);
        }
        let _slot = self.build_slot().await?;
        // Another request may have built it during the wait.
        if let Some(body) = self.kept_document(file_name).await {
            return Ok(body);
        }
        let document = csaf_provider::document(database, &publisher, year, file_name).await?;
        let body = Bytes::from(json(&document));
        if body.len() <= KEPT_BYTES {
            let mut documents = self.documents.lock().await;
            documents.insert(file_name.to_owned(), (Instant::now(), body.clone()));
            drop_excess(&mut documents, KEPT_BYTES);
        }
        Ok(body)
    }

    /// One of the [`CONCURRENT_DOCUMENTS`] build slots, free again when dropped.
    async fn build_slot(&self) -> Result<SemaphorePermit<'_>, Failure> {
        tokio::time::timeout(WAIT, self.builds.acquire())
            .await
            .map_err(|_| Failure::Busy)?
            .map_err(|_| Failure::Busy)
    }

    async fn kept_document(&self, file_name: &str) -> Option<Bytes> {
        let documents = self.documents.lock().await;
        let (built_at, body) = documents.get(file_name)?;
        (built_at.elapsed() < LISTING_LIFETIME).then(|| body.clone())
    }
}

/// Drops the documents older than [`LISTING_LIFETIME`], then the oldest ones until the rest
/// takes at most `limit` bytes.
fn drop_excess(documents: &mut BTreeMap<String, Kept<Bytes>>, limit: usize) {
    documents.retain(|_, (built_at, _)| built_at.elapsed() < LISTING_LIFETIME);
    while documents
        .values()
        .map(|(_, body)| body.len())
        .sum::<usize>()
        > limit
    {
        let oldest = documents
            .iter()
            .min_by_key(|(_, (built_at, _))| *built_at)
            .map(|(name, _)| name.clone());
        let Some(oldest) = oldest else { break };
        documents.remove(&oldest);
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/.well-known/csaf/", get(root))
        .route("/.well-known/csaf/{*path}", get(file))
}

/// Warns at startup when listed projects are served without TLS: requirement 3 of section 7.1
/// wants HTTPS, and CSAF tools refuse a provider without it.
pub async fn warn_without_tls(database: &DatabaseConnection, options: &ServeOptions) {
    let publisher = crate::csaf::publisher(options);
    if options.public_url.scheme() != "https"
        && matches!(csaf_provider::active(database, &publisher).await, Ok(true))
    {
        tracing::warn!(
            "NANOBOM_PUBLIC_URL is not https, but projects are listed in the CSAF provider: \
             CSAF tools refuse a provider without TLS"
        );
    }
}

/// `GET /.well-known/csaf/`.
async fn root(state: State<AppState>) -> Response {
    file(state, Path(String::new())).await
}

/// `GET /.well-known/csaf/{path}`.
async fn file(State(state): State<AppState>, Path(path): Path<String>) -> Response {
    match serve(&state, &path).await {
        Ok((media_type, body)) => found(media_type, body),
        Err(failure) => failure.into_response(),
    }
}

/// The media type and body at `path`.
async fn serve(state: &AppState, path: &str) -> Result<(&'static str, Bytes), Failure> {
    let database = &state.database;
    let segments: Vec<&str> = path.split('/').collect();
    // Paths that never exist are refused before any database access.
    let known = match segments.as_slice() {
        [""] | ["provider-metadata.json"] => true,
        [WHITE, "" | "index.txt" | "changes.csv"] => true,
        [WHITE, year, _] => year_folder(year).is_some(),
        _ => false,
    };
    let publisher = crate::csaf::publisher(&state.options);
    if !known || !csaf_provider::active(database, &publisher).await? {
        return Err(Failure::NotFound);
    }
    let provider = &state.csaf_provider;
    let (media_type, body) = match segments.as_slice() {
        [""] => (
            HTML,
            listing("/.well-known/csaf/", &["provider-metadata.json", "white/"]),
        ),
        ["provider-metadata.json"] => {
            let entries = provider.entries(database, &publisher).await?;
            let root = state
                .options
                .public_url
                .join(".well-known/csaf/")
                .map_err(|_| Failure::NotFound)?;
            let aggregators = Aggregators {
                list: state.options.csaf_list_on_aggregators,
                mirror: state.options.csaf_mirror_on_aggregators,
            };
            let metadata =
                csaf_provider::metadata(root.as_str(), &publisher, aggregators, &entries);
            (JSON, json(&metadata))
        }
        [WHITE, ""] => {
            let entries = provider.entries(database, &publisher).await?;
            let mut names = vec!["index.txt".to_owned(), "changes.csv".to_owned()];
            names.extend(years(&entries).into_iter().map(|year| format!("{year}/")));
            (HTML, listing("/.well-known/csaf/white/", &names))
        }
        [WHITE, "index.txt"] => {
            let entries = provider.entries(database, &publisher).await?;
            let mut paths: Vec<String> = entries.iter().map(ProviderEntry::path).collect();
            paths.sort();
            (TEXT, lines(paths))
        }
        [WHITE, "changes.csv"] => {
            let all = provider.entries(database, &publisher).await?;
            let mut entries: Vec<&ProviderEntry> = all.iter().collect();
            // Latest first (requirement 13); the dates are UTC in one format, so they sort as
            // text.
            entries.sort_by(|left, right| {
                right
                    .current_release_date
                    .cmp(&left.current_release_date)
                    .then_with(|| left.path().cmp(&right.path()))
            });
            let rows = entries
                .iter()
                .map(|entry| format!("\"{}\",\"{}\"", entry.path(), entry.current_release_date))
                .collect();
            (CSV, lines(rows))
        }
        [WHITE, year, ""] => {
            let year = year_folder(year).ok_or(Failure::NotFound)?;
            let entries = provider.entries(database, &publisher).await?;
            let mut names = Vec::new();
            for entry in entries.iter().filter(|entry| entry.year == year) {
                names.push(entry.file_name.clone());
                names.push(format!("{}.sha256", entry.file_name));
            }
            if names.is_empty() {
                return Err(Failure::NotFound);
            }
            names.sort();
            (
                HTML,
                listing(&format!("/.well-known/csaf/white/{year}/"), &names),
            )
        }
        [WHITE, year, name] => {
            let year = year_folder(year).ok_or(Failure::NotFound)?;
            let (file_name, hash) = match name.strip_suffix(".sha256") {
                Some(file_name) => (file_name, true),
                None => (*name, false),
            };
            let entries = provider.entries(database, &publisher).await?;
            if !entries
                .iter()
                .any(|entry| entry.year == year && entry.file_name == file_name)
            {
                return Err(Failure::NotFound);
            }
            let body = provider.document(state, year, file_name).await?;
            if !hash {
                return Ok((JSON, body));
            }
            let digest = hex(&Sha256::digest(&body));
            (TEXT, format!("{digest}  {file_name}\n").into_bytes())
        }
        _ => return Err(Failure::NotFound),
    };
    Ok((media_type, body.into()))
}

/// The year of a year folder: four digits, as section 7.1.11 names them.
fn year_folder(text: &str) -> Option<i32> {
    if text.len() != 4 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn years(entries: &[ProviderEntry]) -> Vec<i32> {
    let mut years: Vec<i32> = entries.iter().map(|entry| entry.year).collect();
    years.sort_unstable();
    years.dedup();
    years
}

/// The bytes served for a JSON value; a document's hash is computed over these same bytes.
fn json(value: &impl serde::Serialize) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

fn lines(lines: Vec<String>) -> Vec<u8> {
    lines
        .into_iter()
        .map(|line| line + "\n")
        .collect::<String>()
        .into_bytes()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A directory listing (requirement 14). The entries are file and folder names that nanobom
/// makes, of letters, digits, `-`, `.` and `/`: nothing to escape.
fn listing(title: &str, entries: &[impl AsRef<str>]) -> Vec<u8> {
    let items: String = entries
        .iter()
        .map(|entry| {
            let entry = entry.as_ref();
            format!("<li><a href=\"{entry}\">{entry}</a></li>")
        })
        .collect();
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>\
         </head><body><h1>{title}</h1><ul>{items}</ul></body></html>"
    )
    .into_bytes()
}

fn found(media_type: &'static str, body: Bytes) -> Response {
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    response
}

/// Not stored by caches, so a project listed again is served at once.
fn not_found() -> Response {
    (StatusCode::NOT_FOUND, [(header::CACHE_CONTROL, "no-store")]).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_documents_stay_under_the_limit() {
        let now = Instant::now();
        let mut documents: BTreeMap<String, Kept<Bytes>> = [("a", 3), ("b", 1), ("c", 2)]
            .into_iter()
            .map(|(name, age)| {
                let built_at = now.checked_sub(Duration::from_secs(age)).unwrap();
                (name.to_owned(), (built_at, Bytes::from_static(&[0; 10])))
            })
            .collect();
        drop_excess(&mut documents, 30);
        assert_eq!(documents.len(), 3);
        // The oldest leaves first.
        drop_excess(&mut documents, 20);
        assert_eq!(documents.keys().collect::<Vec<_>>(), ["b", "c"]);
    }

    /// Checks the answer to a request that waited too long.
    fn assert_busy<T>(result: Result<T, Failure>) {
        let Err(failure) = result else {
            panic!("the request waits too long");
        };
        let response = failure.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "10");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    // The clock is paused: it advances to the end of a wait as soon as nothing else can run.
    #[tokio::test(start_paused = true)]
    async fn a_long_wait_for_the_entries_is_answered_503() {
        let provider = Provider::default();
        // Not connected: the wait ends before any query.
        let database = DatabaseConnection::default();
        let publisher = Publisher {
            name: "Example".to_owned(),
            namespace: "https://example.com".to_owned(),
        };
        let mut reading = provider.entries.lock().await;
        let started_at = tokio::time::Instant::now();
        assert_busy(provider.entries(&database, &publisher).await);
        assert_eq!(started_at.elapsed(), WAIT);

        // Entries read during the wait are served.
        *reading = Some((Instant::now(), Entries::default()));
        let (entries, ()) = tokio::join!(provider.entries(&database, &publisher), async {
            tokio::time::sleep(WAIT / 2).await;
            drop(reading);
        });
        assert!(entries.is_ok_and(|entries| entries.is_empty()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_wait_for_a_build_is_answered_503() {
        let provider = Provider::default();
        let mut slots = Vec::new();
        for _ in 0..CONCURRENT_DOCUMENTS {
            slots.push(provider.build_slot().await.ok().expect("a free slot"));
        }
        let started_at = tokio::time::Instant::now();
        assert_busy(provider.build_slot().await);
        assert_eq!(started_at.elapsed(), WAIT);

        // One finished build frees its slot.
        slots.pop();
        assert!(provider.build_slot().await.is_ok());
    }
}
