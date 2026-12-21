//! Prometheus metrics. Labels stay instance-wide (no organization or project) to keep their
//! number small, and so that `/metrics` reveals nothing about a given organization.
//!
//! Gauges are recomputed from the database at startup ([`initialize`]) and after each run,
//! rather than adjusted incrementally, so they cannot drift. The stale projects gauge depends on
//! the time as well, so [`render`] also recomputes it on each scrape. The recorder is
//! process-global: every function here installs it on first use, and tests in the same process
//! share it.

use std::{sync::OnceLock, time::Duration};

use metrics::{counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use nanobom_domain::{deliveries, evaluation::RunOutcome, exploitation, findings, staleness};
use nanobom_entity::runs;
use nanobom_osv::Severity;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder};

static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

/// The recorder, installed on first use. Its upkeep task (draining histograms) starts only if
/// a Tokio runtime is running at that moment.
pub fn handle() -> &'static PrometheusHandle {
    HANDLE.get_or_init(|| {
        let handle = PrometheusBuilder::new()
            .set_buckets_for_metric(
                Matcher::Full("nanobom_run_duration_seconds".to_owned()),
                &[1.0, 5.0, 15.0, 30.0, 60.0, 120.0, 300.0, 600.0, 1800.0],
            )
            .expect("buckets are not empty")
            .install_recorder()
            .expect("no other metrics recorder is installed");
        describe();
        let upkeep = handle.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(30));
                loop {
                    interval.tick().await;
                    upkeep.run_upkeep();
                }
            });
        }
        handle
    })
}

fn describe() {
    describe_gauge!(
        "nanobom_open_findings",
        "Open findings across the instance, by severity"
    );
    describe_gauge!(
        "nanobom_open_findings_known_exploited",
        "Open findings with a CVE in CISA's Known Exploited Vulnerabilities catalog or in the EUVD list of exploited vulnerabilities"
    );
    describe_gauge!(
        "nanobom_open_findings_euvd_exploited",
        "Open findings with a CVE in the EUVD list of exploited vulnerabilities"
    );
    describe_gauge!(
        "nanobom_stale_projects",
        "Projects whose SBOM stopped coming (older than the stale threshold)"
    );
    describe_counter!(
        "nanobom_exploitation_refresh_failures_total",
        "Refreshes of exploitation data (CISA KEV, ENISA EUVD, FIRST EPSS) that failed"
    );
    describe_gauge!(
        "nanobom_last_successful_run_timestamp_seconds",
        "Unix time at which the last successful run started"
    );
    describe_histogram!(
        "nanobom_run_duration_seconds",
        metrics::Unit::Seconds,
        "Duration of runs"
    );
    describe_counter!("nanobom_runs_total", "Runs, by status");
    describe_counter!("nanobom_run_failures_total", "Runs that could not complete");
    describe_counter!(
        "nanobom_webhook_deliveries_total",
        "Notification delivery attempts, by channel (webhook or email) and outcome: delivered, \
         retried (failed, another attempt is scheduled) or abandoned (failed for good)"
    );
    describe_counter!(
        "nanobom_osv_request_errors_total",
        "Failed requests to OSV, by kind, retries included"
    );
}

/// Records a finished run: its duration, its status and, when it succeeded, its start time as
/// the last successful run.
pub fn record_run(outcome: &RunOutcome) {
    handle();
    histogram!("nanobom_run_duration_seconds").record(outcome.duration_seconds);
    if outcome.succeeded() {
        counter!("nanobom_runs_total", "status" => "succeeded").increment(1);
        #[allow(clippy::cast_precision_loss)]
        gauge!("nanobom_last_successful_run_timestamp_seconds")
            .set(outcome.started_at.timestamp() as f64);
    } else {
        record_failed_run();
    }
}

/// Counts a failed run, including one that stopped before producing a [`RunOutcome`] (on a
/// database error, for example).
pub fn record_failed_run() {
    handle();
    counter!("nanobom_runs_total", "status" => "failed").increment(1);
    counter!("nanobom_run_failures_total").increment(1);
}

/// Counts the outcomes of delivery attempts, webhooks and emails. The metric keeps its name
/// from the time webhooks were the only channel, so existing dashboards go on working.
pub fn record_deliveries(outcomes: &[(deliveries::Channel, deliveries::Outcome)]) {
    handle();
    for (channel, outcome) in outcomes {
        counter!(
            "nanobom_webhook_deliveries_total",
            "channel" => channel.as_str(),
            "outcome" => outcome.as_str()
        )
        .increment(1);
    }
}

/// Counts a failed refresh of exploitation data.
pub fn record_exploitation_refresh_failure() {
    handle();
    counter!("nanobom_exploitation_refresh_failures_total").increment(1);
}

/// Updates the gauges of open findings with an exploited CVE: according to any source, and
/// according to the EUVD.
pub async fn refresh_known_exploited(database: &DatabaseConnection) {
    handle();
    match exploitation::open_known_exploited_count(database).await {
        #[allow(clippy::cast_precision_loss)]
        Ok(count) => gauge!("nanobom_open_findings_known_exploited").set(count as f64),
        Err(error) => tracing::warn!(%error, "counting known exploited findings failed"),
    }
    match exploitation::open_euvd_exploited_count(database).await {
        #[allow(clippy::cast_precision_loss)]
        Ok(count) => gauge!("nanobom_open_findings_euvd_exploited").set(count as f64),
        Err(error) => tracing::warn!(%error, "counting EUVD exploited findings failed"),
    }
}

/// Updates the gauge of stale projects.
pub async fn refresh_stale_projects(database: &DatabaseConnection, stale_after_days: u32) {
    handle();
    match staleness::stale_count(database, stale_after_days).await {
        #[allow(clippy::cast_precision_loss)]
        Ok(count) => gauge!("nanobom_stale_projects").set(count as f64),
        Err(error) => tracing::warn!(%error, "counting stale projects failed"),
    }
}

/// The metrics in Prometheus text format, after recomputing the gauges that change with time
/// alone. Only those: the others change with runs, and recomputing them reads every open
/// finding, too much for each scrape. A failed refresh is logged and the last values are served.
pub async fn render(database: &DatabaseConnection, stale_after_days: u32) -> String {
    refresh_stale_projects(database, stale_after_days).await;
    handle().render()
}

/// Updates the open findings gauges from the database.
pub async fn refresh_open_findings(database: &DatabaseConnection) {
    handle();
    match findings::open_counts(database).await {
        Ok(counts) => {
            for severity in Severity::DESCENDING {
                #[allow(clippy::cast_precision_loss)]
                gauge!("nanobom_open_findings", "severity" => severity.as_str())
                    .set(counts.get(severity) as f64);
            }
        }
        Err(error) => tracing::warn!(%error, "counting open findings failed"),
    }
}

/// Sets the gauges from the database at startup, so a restart does not report zeros until the
/// next run. Database errors are logged, never fatal.
pub async fn initialize(database: &DatabaseConnection, stale_after_days: u32) {
    refresh_open_findings(database).await;
    refresh_stale_projects(database, stale_after_days).await;
    refresh_known_exploited(database).await;
    match runs::Entity::find()
        .filter(runs::Column::Status.eq("succeeded"))
        .order_by_desc(runs::Column::StartedAt)
        .one(database)
        .await
    {
        Ok(Some(run)) => {
            #[allow(clippy::cast_precision_loss)]
            gauge!("nanobom_last_successful_run_timestamp_seconds")
                .set(run.started_at.timestamp() as f64);
        }
        Ok(None) => {}
        Err(error) => tracing::warn!(%error, "reading the last run failed"),
    }
}
