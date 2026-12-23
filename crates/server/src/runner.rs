//! The run queue: runs requested by the schedule, by users or after uploads execute one at a
//! time in the background, then notifications are sent and metrics updated.
//!
//! # Queue
//!
//! [`Runner`] is a handle to a FIFO queue drained by a single worker task. A request for a
//! scope that is already waiting merges into it instead of queueing a second run of the same
//! scope; a run already in progress does not absorb requests, since it may have read the
//! components before the upload that asked for a new run. Different scopes are not merged:
//! a project run queued behind an instance-wide run still happens.
//!
//! # Stages
//!
//! The worker performs each request in stages, in this order:
//!
//! 1. the run itself ([`Evaluator::run`]);
//! 2. the refresh of the exploitation data for the run's scope, bounded by
//!    [`EXPLOITATION_REFRESH_TIMEOUT`];
//! 3. answering the waiters ([`Runner::request_and_wait`]), so an upload gate sees both the new
//!    findings and their exploitation data;
//! 4. gauges and webhooks, which nobody waits for.
//!
//! # Isolation
//!
//! Each stage runs in a task of its own, so a panic ends that stage only: the worker logs it and
//! goes on with the next request. A run that panics or hits a database error after its row was
//! inserted is closed with [`evaluation::fail_unfinished`] and notified like any failed run;
//! one that stops before its row exists has no outcome, and its waiters get
//! [`Waited::NotCompleted`]. Rows left `running` by a crash or a restart are closed at the next
//! start by [`close_interrupted_runs`], which assumes no other process shares the database.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use chrono::Utc;
use croner::Cron;
use nanobom_domain::{
    evaluation::{self, Evaluator, RunOutcome, Scope, Trigger},
    exploitation::{self, Feeds},
    notifications::{self, Delivery, Format, Notifier, RunFailedPayload, Target},
};
use nanobom_osv::VulnerabilitySource;
use reqwest::Url;
use sea_orm::DatabaseConnection;
use tokio::sync::{Notify, oneshot};

use crate::metrics;

/// A run to perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunRequest {
    pub trigger: Trigger,
    pub scope: Scope,
    /// The user who asked for the run, recorded on it; `None` for scheduled and upload runs.
    pub triggered_by: Option<i64>,
}

/// Longest time the exploitation data is refreshed for after a run, while uploads wait. Each
/// feed has its own, shorter budget within the refresh, so a stalled feed does not use it up.
pub const EXPLOITATION_REFRESH_TIMEOUT: Duration = Duration::from_secs(60);

/// Where notifications go, and how long the work after a run may hold waiting uploads.
#[derive(Debug, Clone)]
pub struct NotificationSettings {
    pub public_url: Url,
    pub failure_webhook: Option<Url>,
    /// Days without an SBOM after which a project is stale (0: never).
    pub stale_after_days: u32,
    /// Advance notice steps before the end of support of a version, in days (empty or only
    /// zeros: no notice).
    pub support_notice_days: Vec<u32>,
    /// Longest refresh of the exploitation data after a run (`EXPLOITATION_REFRESH_TIMEOUT`);
    /// a refresh taking longer is abandoned and counts as failed.
    pub exploitation_refresh_timeout: Duration,
}

/// What waiting for a run ended with.
#[derive(Debug, Clone)]
pub enum Waited {
    /// The run finished, successfully or not.
    Finished(RunOutcome),
    /// The run stopped before it had a row (a database error, or a panic), so it has no
    /// outcome. A run that stops once its row exists finishes as failed instead.
    NotCompleted,
    /// The wait ran out of time; the run still happens.
    TimedOut,
}

/// A request waiting in the queue, with whoever waits for its outcome.
struct Queued {
    request: RunRequest,
    waiters: Vec<oneshot::Sender<RunOutcome>>,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<VecDeque<Queued>>,
    /// Requests queued or running.
    pending: AtomicUsize,
    wake: Notify,
    idle: Notify,
}

/// A handle to the run queue.
#[derive(Clone, Default)]
pub struct Runner {
    shared: Arc<Shared>,
}

impl Runner {
    /// Starts the worker that executes requested runs; it lives as long as the runtime. Call
    /// [`close_interrupted_runs`] first. `feeds` is `None` when exploitation data is disabled.
    pub fn start<S: VulnerabilitySource + 'static>(
        database: DatabaseConnection,
        evaluator: Arc<Evaluator<S>>,
        notifier: Notifier,
        settings: NotificationSettings,
        feeds: Option<Arc<Feeds>>,
    ) -> Self {
        let runner = Self::default();
        let shared = Arc::clone(&runner.shared);
        let worker = Arc::new(Worker {
            database,
            evaluator,
            notifier,
            settings,
            feeds,
        });
        tokio::spawn(async move {
            loop {
                let next = shared.queue.lock().expect("not poisoned").pop_front();
                let Some(Queued { request, waiters }) = next else {
                    shared.wake.notified().await;
                    continue;
                };
                Arc::clone(&worker).perform(request, waiters).await;
                if shared.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
                    shared.idle.notify_waiters();
                }
            }
        });
        runner
    }

    /// Queues a run. A request for a scope that is already waiting is merged with it, keeping
    /// the waiting request's trigger and user unless this one is scheduled; returns `false`
    /// then. Never checks permissions: callers do, with [`evaluation::authorize`].
    pub fn request(&self, request: RunRequest) -> bool {
        let mut queue = self.shared.queue.lock().expect("not poisoned");
        if merge(&mut queue, request).is_some() {
            return false;
        }
        queue.push_back(Queued {
            request,
            waiters: Vec::new(),
        });
        self.shared.pending.fetch_add(1, Ordering::SeqCst);
        drop(queue);
        self.shared.wake.notify_one();
        true
    }

    /// Queues a run and waits for the outcome of a run of its scope that starts after this
    /// call: the request merges with a waiting request of the same scope, while a run of that
    /// scope already in progress does not count (it is not in the queue), so the request is
    /// queued anew behind it. When `timeout` elapses first, the run itself still happens.
    pub async fn request_and_wait(&self, request: RunRequest, timeout: Duration) -> Waited {
        let (sender, receiver) = oneshot::channel();
        let queued_anew = {
            let mut queue = self.shared.queue.lock().expect("not poisoned");
            match merge(&mut queue, request) {
                Some(queued) => {
                    queued.waiters.push(sender);
                    false
                }
                None => {
                    queue.push_back(Queued {
                        request,
                        waiters: vec![sender],
                    });
                    self.shared.pending.fetch_add(1, Ordering::SeqCst);
                    true
                }
            }
        };
        if queued_anew {
            self.shared.wake.notify_one();
        }
        match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(outcome)) => Waited::Finished(outcome),
            // The worker dropped the sender without an outcome.
            Ok(Err(_)) => Waited::NotCompleted,
            Err(_) => Waited::TimedOut,
        }
    }

    /// Waits until every queued run has finished.
    pub async fn wait_until_idle(&self) {
        loop {
            let idle = self.shared.idle.notified();
            if self.shared.pending.load(Ordering::SeqCst) == 0 {
                return;
            }
            idle.await;
        }
    }
}

/// What the worker needs to perform runs.
struct Worker<S> {
    database: DatabaseConnection,
    evaluator: Arc<Evaluator<S>>,
    notifier: Notifier,
    settings: NotificationSettings,
    feeds: Option<Arc<Feeds>>,
}

impl<S: VulnerabilitySource + 'static> Worker<S> {
    /// Performs a run and answers its waiters. Each stage runs in a task of its own, so that a
    /// panic ends that stage only and the worker goes on with the next request. A run that
    /// stops after its row exists (a panic, or a database error) is recorded as failed and
    /// notified like any failed run. A waiter dropped without an outcome learns that the run did
    /// not complete.
    async fn perform(
        self: Arc<Self>,
        request: RunRequest,
        waiters: Vec<oneshot::Sender<RunOutcome>>,
    ) {
        let worker = Arc::clone(&self);
        let run = isolated("the run", async move {
            worker
                .evaluator
                .run(request.trigger, request.scope, request.triggered_by)
                .await
        })
        .await;
        let finished = match run {
            Some(Ok(outcome)) => Some(outcome),
            Some(Err(error)) => {
                tracing::error!(%error, "the run could not be recorded");
                self.close_unfinished_run().await
            }
            None => self.close_unfinished_run().await,
        };
        let Some(outcome) = finished else {
            metrics::record_failed_run();
            return;
        };
        metrics::record_run(&outcome);

        // The exploitation data comes before the waiters: an upload waiting with
        // `fail_on=exploited` needs the CVEs first seen in this run.
        let (worker, refreshed) = (Arc::clone(&self), outcome.clone());
        if isolated("refreshing exploitation data", async move {
            worker.refresh_exploitation(&refreshed).await;
        })
        .await
        .is_none()
        {
            metrics::record_exploitation_refresh_failure();
        }
        for waiter in waiters {
            // A waiter that gave up has dropped its receiver.
            let _ = waiter.send(outcome.clone());
        }

        // Gauges and webhooks can be slow; nobody waits for them.
        isolated("notifications after a run", async move {
            notify(&self.database, &self.notifier, &self.settings, &outcome).await;
        })
        .await;
    }

    /// Records the run that stopped before its end as failed, and returns its outcome.
    async fn close_unfinished_run(&self) -> Option<RunOutcome> {
        let run_id = self.evaluator.take_unfinished_run()?;
        match evaluation::fail_unfinished(&self.database, run_id).await {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::error!(%error, run = run_id, "recording the stopped run as failed failed");
                None
            }
        }
    }

    /// Refreshes the exploitation data of a successful run's scope, within
    /// `settings.exploitation_refresh_timeout`.
    async fn refresh_exploitation(&self, outcome: &RunOutcome) {
        let Some(feeds) = self.feeds.as_deref().filter(|_| outcome.succeeded()) else {
            return;
        };
        let refresh = exploitation::refresh(&self.database, feeds, outcome.scope);
        let timeout = self.settings.exploitation_refresh_timeout;
        match tokio::time::timeout(timeout, refresh).await {
            Ok(Ok(summary)) => {
                tracing::info!(
                    cves = summary.cves,
                    kev_listed = summary.known_exploited,
                    euvd_exploited = summary.euvd_exploited,
                    "exploitation data refreshed"
                );
                // One feed was stored, but the other is not current: still a failure, counted
                // once per refresh.
                let errors = [
                    ("KEV", summary.kev_error),
                    ("EUVD", summary.euvd_error),
                    ("EPSS", summary.epss_error),
                ];
                let mut failed = false;
                for (feed, error) in errors {
                    if let Some(error) = error {
                        tracing::warn!(%error, feed, "refreshing exploitation data failed");
                        failed = true;
                    }
                }
                if failed {
                    metrics::record_exploitation_refresh_failure();
                }
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "refreshing exploitation data failed");
                metrics::record_exploitation_refresh_failure();
            }
            Err(_) => {
                tracing::warn!(
                    seconds = timeout.as_secs(),
                    "refreshing exploitation data took too long; the previous data is kept"
                );
                metrics::record_exploitation_refresh_failure();
            }
        }
    }
}

/// Runs `work` in a task of its own and returns its output, or `None`, logged, when it panicked
/// or was cancelled (the runtime shutting down).
async fn isolated<T: Send + 'static>(
    stage: &'static str,
    work: impl Future<Output = T> + Send + 'static,
) -> Option<T> {
    match tokio::spawn(work).await {
        Ok(output) => Some(output),
        Err(error) if error.is_panic() => {
            tracing::error!(%error, stage, "a stage of a run panicked; the worker continues");
            None
        }
        Err(error) => {
            tracing::warn!(%error, stage, "a stage of a run was cancelled");
            None
        }
    }
}

/// Records the runs left `running` by a crash or a restart as failed, and queues the failure
/// webhook for each without posting it: the retry loop delivers it, so an unreachable receiver
/// does not hold the startup. Call it at startup, before the worker starts. It assumes it is
/// the only process using the database: another instance's live run would be closed too.
pub async fn close_interrupted_runs(
    database: &DatabaseConnection,
    settings: &NotificationSettings,
) {
    match notifications::fail_interrupted_runs(
        database,
        settings.failure_webhook.as_ref(),
        &settings.public_url,
    )
    .await
    {
        Ok(outcomes) => {
            for outcome in outcomes {
                tracing::warn!(
                    run = outcome.run_id,
                    "a run interrupted by a restart is recorded as failed"
                );
            }
        }
        Err(error) => tracing::error!(%error, "recording interrupted runs as failed failed"),
    }
}

/// Merges a request into a waiting request of the same scope, returned, if there is one. A
/// scheduled request makes the waiting one scheduled, so that the notifications only scheduled
/// runs send (stale projects) are not lost to a manual request queued just before.
fn merge(queue: &mut VecDeque<Queued>, request: RunRequest) -> Option<&mut Queued> {
    let queued = queue
        .iter_mut()
        .find(|queued| queued.request.scope == request.scope)?;
    if request.trigger == Trigger::Scheduled {
        queued.request.trigger = Trigger::Scheduled;
        queued.request.triggered_by = None;
    }
    Some(queued)
}

/// Instance-wide gauges and notifications after a run, once its waiters are answered.
async fn notify(
    database: &DatabaseConnection,
    notifier: &Notifier,
    settings: &NotificationSettings,
    outcome: &RunOutcome,
) {
    metrics::refresh_open_findings(database).await;
    metrics::refresh_known_exploited(database).await;
    metrics::refresh_stale_projects(database, settings.stale_after_days).await;
    // Every document of a run is queued before the first is posted, so a receiver that hangs
    // delays the others but cannot make them lost to a restart.
    let mut queued = Vec::new();
    // Email is off without an SMTP server: organizations' recipients are then ignored.
    let email = notifier.mailer().is_some();
    if outcome.succeeded() {
        match notifications::queue_new_findings(database, outcome, &settings.public_url, email)
            .await
        {
            Ok(ids) => queued.extend(ids),
            Err(error) => tracing::error!(%error, "preparing notification deliveries failed"),
        }
        // After the exploitation refresh: a vulnerability that became exploited in this run
        // makes a reporting candidate now.
        match notifications::queue_reports_due(database, true, &settings.public_url, email).await {
            Ok(ids) => queued.extend(ids),
            Err(error) => tracing::error!(%error, "preparing reporting deliveries failed"),
        }
        if outcome.trigger == Trigger::Scheduled {
            match notifications::queue_stale(
                database,
                settings.stale_after_days,
                &settings.public_url,
                email,
            )
            .await
            {
                Ok(ids) => queued.extend(ids),
                Err(error) => tracing::error!(%error, "preparing stale project deliveries failed"),
            }
            match notifications::queue_support_ending(
                database,
                &settings.support_notice_days,
                &settings.public_url,
                email,
            )
            .await
            {
                Ok(ids) => queued.extend(ids),
                Err(error) => {
                    tracing::error!(%error, "preparing end of support deliveries failed");
                }
            }
        }
    } else if let Some(delivery) = failure_delivery(settings, outcome) {
        match notifications::enqueue(database, &[delivery]).await {
            Ok(ids) => queued.extend(ids),
            Err(error) => tracing::error!(%error, "recording webhook deliveries failed"),
        }
    }
    // The first attempts; the retry loop takes over failed ones.
    match notifier.attempt_all(database, &queued).await {
        Ok(outcomes) => metrics::record_deliveries(&outcomes),
        Err(error) => tracing::error!(%error, "attempting notification deliveries failed"),
    }
}

/// The delivery of a failed run to the instance's failure webhook, if configured.
fn failure_delivery(
    settings: &NotificationSettings,
    outcome: &RunOutcome,
) -> Option<Delivery<RunFailedPayload>> {
    Some(Delivery {
        organization_id: None,
        target: Target::Webhook {
            url: settings.failure_webhook.as_ref()?.to_string(),
            format: Format::Json,
        },
        payload: notifications::run_failed_payload(outcome, &settings.public_url)?,
    })
}

/// Parses the schedule: a cron expression, or `off`.
pub fn parse_schedule(schedule: &str) -> Result<Option<Cron>, String> {
    let schedule = schedule.trim();
    if schedule.eq_ignore_ascii_case("off") || schedule.is_empty() {
        return Ok(None);
    }
    schedule
        .parse::<Cron>()
        .map(Some)
        .map_err(|error| format!("invalid NANOBOM_SCHEDULE {schedule:?}: {error}"))
}

/// Requests a run of every project at each occurrence of the schedule (UTC).
pub fn start_schedule(runner: Runner, schedule: Cron) {
    tokio::spawn(async move {
        loop {
            let now = Utc::now();
            let next = match schedule.find_next_occurrence(&now, false) {
                Ok(next) => next,
                Err(error) => {
                    tracing::error!(%error, "the schedule has no next occurrence; scheduled runs stop");
                    return;
                }
            };
            tracing::info!(next = %next.to_rfc3339(), "next scheduled run");
            let delay = (next - now).to_std().unwrap_or(Duration::ZERO);
            tokio::time::sleep(delay).await;
            runner.request(RunRequest {
                trigger: Trigger::Scheduled,
                scope: Scope::All,
                triggered_by: None,
            });
        }
    });
}
