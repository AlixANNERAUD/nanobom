//! State shared by every request handler.
//!
//! Cloned for every request, so every field is cheap to clone (handles and `Arc`s). Interface
//! pages do not see it: [`crate::serve`] gives them a narrower `InterfaceContext` from the app
//! crate.

use std::sync::Arc;

use axum::extract::FromRef;
use leptos::config::LeptosOptions;
use nanobom_authentication::OpenId;
use nanobom_domain::email::Mailer;
use sea_orm::DatabaseConnection;
use tokio::sync::Semaphore;

use crate::{command_line::ServeOptions, dependency_track::ProcessingTokens, runner::Runner};

/// Handles to the database, the configuration and the background services.
#[derive(Clone)]
pub struct AppState {
    pub database: DatabaseConnection,
    /// The `serve` options, with the public URL normalized by [`crate::serve::run`].
    pub options: Arc<ServeOptions>,
    pub leptos_options: LeptosOptions,
    /// Bounds how many SBOMs are parsed at once, which bounds memory use.
    pub sbom_parsing: Arc<Semaphore>,
    /// Bounds how many uploads wait for their evaluation at once (`--max-waiting-uploads`),
    /// which bounds the connections and memory a burst of CI jobs holds.
    pub waiting_uploads: Arc<Semaphore>,
    /// Queues runs; see [`crate::runner`].
    pub runner: Runner,
    /// The OpenID Connect provider, when configured.
    pub openid: Option<Arc<OpenId>>,
    /// Uploads through the Dependency-Track API whose run has not finished.
    pub processing_tokens: ProcessingTokens,
    /// Sends email notifications and test emails; `None` when no SMTP server is configured.
    pub mailer: Option<Mailer>,
    /// The entries and build slots of the CSAF provider.
    pub csaf_provider: crate::csaf_provider::Provider,
}

/// SBOMs parsed concurrently; others wait their turn.
const CONCURRENT_SBOM_PARSING: usize = 2;

impl AppState {
    pub fn new(
        database: DatabaseConnection,
        options: ServeOptions,
        leptos_options: LeptosOptions,
        runner: Runner,
        openid: Option<OpenId>,
        mailer: Option<Mailer>,
    ) -> Self {
        let waiting_uploads = Arc::new(Semaphore::new(options.max_waiting_uploads as usize));
        Self {
            database,
            options: Arc::new(options),
            leptos_options,
            sbom_parsing: Arc::new(Semaphore::new(CONCURRENT_SBOM_PARSING)),
            waiting_uploads,
            runner,
            openid: openid.map(Arc::new),
            processing_tokens: ProcessingTokens::default(),
            mailer,
            csaf_provider: crate::csaf_provider::Provider::default(),
        }
    }
}

impl FromRef<AppState> for LeptosOptions {
    fn from_ref(state: &AppState) -> Self {
        state.leptos_options.clone()
    }
}
