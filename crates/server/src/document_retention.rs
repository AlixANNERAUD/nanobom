//! The retention of the stored SBOM documents ([`nanobom_domain::documents`]).
//!
//! With `--document-retention-days` above 0, a pass removes the content of the documents of
//! uploads older than that many days, once a day and at startup. The size, the digest and the
//! media type stay, and so does the document of the latest upload of each project version. With
//! 0, the default, no pass runs and every document is kept.
//!
//! Removing the content frees space for the database to reuse. A SQLite file does not shrink
//! until it is vacuumed, and PostgreSQL returns the space after its own vacuum.

use std::time::Duration;

use chrono::Utc;
use nanobom_domain::documents;
use sea_orm::DatabaseConnection;

/// The time between two passes. A pass removes whole days of documents, so a finer interval
/// would only repeat an empty query.
pub const PASS_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Starts the daily pass; `None` when `days` is 0, which keeps every document.
pub fn start(database: DatabaseConnection, days: u32) -> Option<tokio::task::JoinHandle<()>> {
    if days == 0 {
        tracing::info!("stored SBOM documents are kept without limit");
        return None;
    }
    tracing::info!(
        days,
        "stored SBOM documents are removed after the retention"
    );
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PASS_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            // In a task of its own, so that a panic ends this pass only and the loop goes on.
            let database = database.clone();
            let pass = tokio::spawn(async move { run_once(&database, days).await });
            match pass.await {
                Ok(_) => {}
                Err(error) if error.is_panic() => {
                    tracing::error!(%error, "removing old documents panicked; the loop continues");
                }
                Err(error) => tracing::warn!(%error, "removing old documents was cancelled"),
            }
        }
    }))
}

/// One pass: removes the content of the documents older than `days` days. It logs the outcome
/// and never fails: the next pass tries again.
pub async fn run_once(database: &DatabaseConnection, days: u32) -> u64 {
    let period = chrono::Duration::days(i64::from(days));
    match documents::remove_older_than(database, Utc::now().fixed_offset(), period).await {
        Ok(0) => 0,
        Ok(count) => {
            tracing::info!(count, days, "old SBOM documents removed");
            count
        }
        Err(error) => {
            tracing::warn!(%error, "removing old SBOM documents failed");
            0
        }
    }
}
