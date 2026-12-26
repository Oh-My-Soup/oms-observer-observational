//! Bounded non-blocking outbox, explicit loss accounting, SSRF/TLS security enforcement, and
//! resilient `tokio-tungstenite` WebSocket client with `welcome.knownItemIds` deduplication,
//! cumulative `ack` draining, and jittered exponential backoff reconnect + unacked frame replay
//! (parity with `plugin/channel.ts` of the TypeScript plugin `observational`).

mod connection;
pub mod ssrf;
pub mod tls;

use std::{
    collections::{HashSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::TrajectoryEvent;
use oms_sdk::{SdkError, TrajectoryObserver};
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use uuid::Uuid;

use self::connection::run_ws_worker;
pub use self::{
    connection::compute_jittered_backoff_ms,
    ssrf::{
        DEFAULT_DNS_TIMEOUT, HARD_MAX_DNS_TIMEOUT, MAX_RESOLVED_ADDRS, StaticDnsResolver,
        TokioDnsResolver, ValidatedWsEndpoint, WsDnsResolver, WsSecurityPolicy, WsSsrfGuard,
        validate_hostname, validate_ip, validate_parsed_ws_url, validate_upgrade_response_status,
        validate_ws_url_syntax,
    },
    tls::{MAX_TLS_PEM_BYTES, MAX_TLS_ROOT_CERTS, WsTlsConfig},
};
use crate::{
    error::ObserverError,
    items::{ItemSpec, content_addressed_item_id},
    mask::{SecretScrubber, UsernameMasker},
};

/// Wire protocol version matching `observational/src/shared/protocol.ts`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default maximum number of `known_item_ids` retained in memory before evicting oldest entries.
pub const DEFAULT_MAX_KNOWN_ITEM_IDS: usize = 65_536;

/// Default time for the server to accept the connection, and then to send its `Welcome` frame,
/// before the worker backs off and reconnects.
pub const DEFAULT_WELCOME_TIMEOUT: Duration = Duration::from_secs(15);

/// Configuration for [`ObservationalObserver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserverConfig {
    pub ws_url: String,
    pub max_outbox_frames: usize,
    pub username_to_mask: String,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

/// Policy applied when the bounded in-memory outbox is full while offline or congested.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverflowPolicy {
    /// Evict the oldest unacknowledged frame to make room for the newest (default, parity with `channel.ts`).
    #[default]
    DropOldest,
    /// Drop the incoming frame immediately while retaining older unacknowledged frames.
    DropNewest,
}

/// Explicit atomic loss-accounting and throughput metrics per RFC-0001 §4.4 Slot 2.
///
/// Every frame that is lost adds one to exactly one of the `dropped_*` counters.
#[derive(Debug, Default)]
pub struct ObserverMetrics {
    pub enqueued: AtomicU64,
    pub sent: AtomicU64,
    pub acked: AtomicU64,
    pub deduped_by_welcome: AtomicU64,
    /// Dropped because the bounded outbox was full.
    pub dropped_overflow: AtomicU64,
    /// Refused by the server.
    pub dropped_rejected: AtomicU64,
    /// Observed after the observer was closed.
    pub dropped_closed: AtomicU64,
    /// Still waiting for an acknowledgement when the observer closed. The server may have
    /// received some of them.
    pub dropped_shutdown: AtomicU64,
    /// Could not be scrubbed or encoded as JSON.
    pub dropped_unencodable: AtomicU64,
    pub reconnects: AtomicU64,
    /// Outbound connection attempts blocked by SSRF, TLS verification, plaintext `ws://`, or
    /// `RedirectPolicy::DenyAll`.
    pub blocked_security: AtomicU64,
}

/// Plain-value snapshot of [`ObserverMetrics`] for inspection and assertions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserverMetricsSnapshot {
    pub enqueued: u64,
    pub sent: u64,
    pub acked: u64,
    pub deduped_by_welcome: u64,
    pub dropped_overflow: u64,
    pub dropped_rejected: u64,
    pub dropped_closed: u64,
    pub dropped_shutdown: u64,
    pub dropped_unencodable: u64,
    pub reconnects: u64,
    #[serde(default)]
    pub blocked_security: u64,
}

impl ObserverMetricsSnapshot {
    /// Number of lost frames of all causes.
    pub fn dropped_total(&self) -> u64 {
        [
            self.dropped_overflow,
            self.dropped_rejected,
            self.dropped_closed,
            self.dropped_shutdown,
            self.dropped_unencodable,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }
}

impl ObserverMetrics {
    /// Read a point-in-time snapshot of all atomic counters.
    pub fn snapshot(&self) -> ObserverMetricsSnapshot {
        ObserverMetricsSnapshot {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            sent: self.sent.load(Ordering::Relaxed),
            acked: self.acked.load(Ordering::Relaxed),
            deduped_by_welcome: self.deduped_by_welcome.load(Ordering::Relaxed),
            dropped_overflow: self.dropped_overflow.load(Ordering::Relaxed),
            dropped_rejected: self.dropped_rejected.load(Ordering::Relaxed),
            dropped_closed: self.dropped_closed.load(Ordering::Relaxed),
            dropped_shutdown: self.dropped_shutdown.load(Ordering::Relaxed),
            dropped_unencodable: self.dropped_unencodable.load(Ordering::Relaxed),
            reconnects: self.reconnects.load(Ordering::Relaxed),
            blocked_security: self.blocked_security.load(Ordering::Relaxed),
        }
    }
}

/// Result returned synchronously by [`ObservationalObserver::observe_non_blocking`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserveOutcome {
    /// Enqueued into bounded outbox with the assigned monotonic sequence number.
    Enqueued { seq: u64, item_id: Uuid },
    /// Skipped because the server already reported this `UUIDv8` in `welcome.knownItemIds`.
    DedupedByWelcome { item_id: Uuid },
    /// Dropped immediately due to bounded outbox overflow (`DropNewest` or `max_outbox_frames == 0`).
    DroppedOverflow { item_id: Uuid },
    /// Observer was already shut down; frame dropped and counted in `dropped_closed`.
    Closed,
}

/// Outbound WebSocket frames sent from the observer to the ingest server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    Hello {
        protocol: u32,
        #[serde(rename = "sessionId")]
        session_id: String,
    },
    Item {
        seq: u64,
        item: ItemSpec,
    },
}

/// Inbound WebSocket frames received from the ingest server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Welcome {
        #[serde(default, rename = "sessionId")]
        session_id: Option<String>,
        #[serde(default, rename = "knownItemIds")]
        known_item_ids: Vec<Uuid>,
    },
    Ack {
        seq: u64,
    },
    Reject {
        #[serde(default)]
        seq: Option<u64>,
        #[serde(default)]
        error: String,
    },
}

#[derive(Debug, Clone)]
struct QueuedFrame {
    seq: u64,
    item: ItemSpec,
}

#[derive(Debug)]
struct BoundedKnownIds {
    order: VecDeque<Uuid>,
    set: HashSet<Uuid>,
    cap: usize,
}

impl BoundedKnownIds {
    fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
            cap,
        }
    }

    fn contains(&self, id: &Uuid) -> bool {
        self.set.contains(id)
    }

    fn len(&self) -> usize {
        self.set.len()
    }

    fn insert(&mut self, id: Uuid) {
        if self.cap == 0 {
            return;
        }
        if !self.set.insert(id) {
            return;
        }
        self.order.push_back(id);
        while self.order.len() > self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
    }
}

#[derive(Debug)]
struct OutboxState {
    next_seq: u64,
    outbox: VecDeque<QueuedFrame>,
    known_item_ids: BoundedKnownIds,
    closed: bool,
}

struct SharedState {
    config: ObserverConfig,
    overflow_policy: OverflowPolicy,
    session_id: String,
    welcome_timeout: Duration,
    masker: UsernameMasker,
    scrubber: SecretScrubber,
    security_guard: WsSsrfGuard,
    tls_config: Option<Arc<ClientConfig>>,
    metrics: ObserverMetrics,
    outbox: Mutex<OutboxState>,
    wake_tx: Notify,
    drained_notify: Notify,
}

struct WorkerInit {
    config: ObserverConfig,
    security_guard: WsSsrfGuard,
    tls_config: Option<Arc<ClientConfig>>,
    scrubber: SecretScrubber,
    overflow_policy: OverflowPolicy,
    session_id: String,
    welcome_timeout: Duration,
    max_known_item_ids: usize,
}

struct ObserverInner {
    shared: Arc<SharedState>,
    shutdown_tx: watch::Sender<bool>,
    worker_handle: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for ObserverInner {
    fn drop(&mut self) {
        if let Ok(mut state) = self.shared.outbox.lock() {
            state.closed = true;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "send only fails when the worker has already exited and dropped its receiver"
        )]
        let _ = self.shutdown_tx.send(true);
        self.shared.wake_tx.notify_waiters();
    }
}

/// Non-blocking Observational trajectory observer with bounded ring-buffer outbox,
/// deterministic OS-username masking, mandatory pre-egress `oms-redaction-kernel` secret
/// scrubbing, verified `wss://` TLS + SSRF/DNS-pinning guard, RFC 9562 `UUIDv8` deduplication,
/// and background WebSocket reconnect/replay worker.
#[derive(Clone)]
pub struct ObservationalObserver {
    inner: Arc<ObserverInner>,
}

impl std::fmt::Debug for ObservationalObserver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ObservationalObserver")
            .field("ws_url", &self.inner.shared.config.ws_url)
            .field(
                "max_outbox_frames",
                &self.inner.shared.config.max_outbox_frames,
            )
            .field("metrics", &self.inner.shared.metrics.snapshot())
            .finish()
    }
}

impl ObservationalObserver {
    /// Start an [`ObservationalObserver`] with default [`OverflowPolicy::DropOldest`] and
    /// [`WsSecurityPolicy::default`].
    ///
    /// Spawns a background Tokio WebSocket task that validates the endpoint, connects over
    /// verified `wss://` TLS (or direct loopback `ws://`), exchanges `hello`/`welcome`, streams
    /// secret-scrubbed and username-masked `ItemSpec` frames, processes cumulative `ack`s, and
    /// reconnects with jittered exponential backoff.
    pub fn start(config: ObserverConfig) -> Self {
        Self::start_with_options(config, OverflowPolicy::DropOldest, "oms-observer-session")
    }

    /// Start an [`ObservationalObserver`] with an explicit [`OverflowPolicy`] and session label.
    pub fn start_with_options(
        config: ObserverConfig,
        overflow_policy: OverflowPolicy,
        session_id: impl Into<String>,
    ) -> Self {
        Self::start_with_limits(
            config,
            overflow_policy,
            session_id,
            DEFAULT_WELCOME_TIMEOUT,
            DEFAULT_MAX_KNOWN_ITEM_IDS,
        )
    }

    /// Start an [`ObservationalObserver`] with explicit `welcome_timeout` and `max_known_item_ids` bounds.
    ///
    /// `welcome_timeout` limits both the connection attempt and the wait for `Welcome`.
    pub fn start_with_limits(
        config: ObserverConfig,
        overflow_policy: OverflowPolicy,
        session_id: impl Into<String>,
        welcome_timeout: Duration,
        max_known_item_ids: usize,
    ) -> Self {
        let security_guard = WsSsrfGuard::default();
        let tls_config = security_guard
            .policy()
            .tls_config()
            .build_rustls_config()
            .ok();
        Self::spawn_worker(WorkerInit {
            config,
            security_guard,
            tls_config,
            scrubber: SecretScrubber::new(),
            overflow_policy,
            session_id: session_id.into(),
            welcome_timeout,
            max_known_item_ids,
        })
    }

    /// Validate `config.ws_url` and TLS roots fail-fast under `policy`, then start the observer.
    pub fn try_start(
        config: ObserverConfig,
        policy: WsSecurityPolicy,
    ) -> Result<Self, ObserverError> {
        Self::try_start_with_options(
            config,
            policy,
            OverflowPolicy::DropOldest,
            "oms-observer-session",
            DEFAULT_WELCOME_TIMEOUT,
            DEFAULT_MAX_KNOWN_ITEM_IDS,
        )
    }

    /// Validate `config.ws_url` and TLS roots fail-fast under `policy` with explicit limits.
    pub fn try_start_with_options(
        config: ObserverConfig,
        policy: WsSecurityPolicy,
        overflow_policy: OverflowPolicy,
        session_id: impl Into<String>,
        welcome_timeout: Duration,
        max_known_item_ids: usize,
    ) -> Result<Self, ObserverError> {
        Self::try_start_with_guard(
            config,
            WsSsrfGuard::new(policy),
            SecretScrubber::new(),
            overflow_policy,
            session_id,
            welcome_timeout,
            max_known_item_ids,
        )
    }

    /// Validate `config.ws_url` and TLS roots fail-fast with an explicit [`WsSsrfGuard`] and
    /// [`SecretScrubber`], then spawn the background WebSocket worker.
    pub fn try_start_with_guard(
        config: ObserverConfig,
        security_guard: WsSsrfGuard,
        scrubber: SecretScrubber,
        overflow_policy: OverflowPolicy,
        session_id: impl Into<String>,
        welcome_timeout: Duration,
        max_known_item_ids: usize,
    ) -> Result<Self, ObserverError> {
        let parsed = security_guard.validate_url_syntax(&config.ws_url)?;
        let tls_config = if parsed.scheme() == "wss" {
            Some(security_guard.policy().tls_config().build_rustls_config()?)
        } else {
            security_guard
                .policy()
                .tls_config()
                .build_rustls_config()
                .ok()
        };
        Ok(Self::spawn_worker(WorkerInit {
            config,
            security_guard,
            tls_config,
            scrubber,
            overflow_policy,
            session_id: session_id.into(),
            welcome_timeout,
            max_known_item_ids,
        }))
    }

    fn spawn_worker(init: WorkerInit) -> Self {
        let masker = UsernameMasker::new(init.config.username_to_mask.clone());
        let shared = Arc::new(SharedState {
            config: init.config,
            overflow_policy: init.overflow_policy,
            session_id: init.session_id,
            welcome_timeout: init.welcome_timeout.max(Duration::from_millis(1)),
            masker,
            scrubber: init.scrubber,
            security_guard: init.security_guard,
            tls_config: init.tls_config,
            metrics: ObserverMetrics::default(),
            outbox: Mutex::new(OutboxState {
                next_seq: 1,
                outbox: VecDeque::new(),
                known_item_ids: BoundedKnownIds::new(init.max_known_item_ids),
                closed: false,
            }),
            wake_tx: Notify::new(),
            drained_notify: Notify::new(),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let worker_shared = Arc::clone(&shared);
        let worker_handle = tokio::spawn(async move {
            run_ws_worker(worker_shared, shutdown_rx).await;
        });

        Self {
            inner: Arc::new(ObserverInner {
                shared,
                shutdown_tx,
                worker_handle: tokio::sync::Mutex::new(Some(worker_handle)),
            }),
        }
    }

    /// Current number of deduplicated `known_item_ids` retained in the bounded cache.
    pub fn known_item_ids_len(&self) -> usize {
        self.inner
            .shared
            .outbox
            .lock()
            .map_or(0, |state| state.known_item_ids.len())
    }

    /// Borrow the atomic [`ObserverMetrics`] counters.
    pub fn metrics(&self) -> &ObserverMetrics {
        &self.inner.shared.metrics
    }

    /// Return a point-in-time [`ObserverMetricsSnapshot`].
    pub fn metrics_snapshot(&self) -> ObserverMetricsSnapshot {
        self.inner.shared.metrics.snapshot()
    }

    /// Borrow the active [`UsernameMasker`].
    pub fn masker(&self) -> &UsernameMasker {
        &self.inner.shared.masker
    }

    /// Borrow the active [`SecretScrubber`].
    pub fn scrubber(&self) -> &SecretScrubber {
        &self.inner.shared.scrubber
    }

    /// Borrow the active [`WsSecurityPolicy`].
    pub fn security_policy(&self) -> &WsSecurityPolicy {
        self.inner.shared.security_guard.policy()
    }

    /// Current number of unacknowledged frames held in the bounded outbox.
    pub fn outbox_len(&self) -> usize {
        self.inner
            .shared
            .outbox
            .lock()
            .map_or(0, |state| state.outbox.len())
    }

    /// Returns `true` if the background WebSocket worker task has already exited.
    pub fn is_worker_finished(&self) -> bool {
        match self.inner.worker_handle.try_lock() {
            Ok(guard) => match guard.as_ref() {
                Some(handle) => handle.is_finished(),
                None => true,
            },
            Err(_) => false,
        }
    }

    /// Synchronously observe a [`TrajectoryEvent`] without EVER blocking the agent loop.
    ///
    /// Scrubs secrets via `oms-redaction-kernel`, masks the OS username, computes the
    /// deterministic RFC 9562 `UUIDv8` [`ItemSpec`], skips it if already known from
    /// `welcome.knownItemIds`, enforces the bounded outbox policy with explicit
    /// `dropped_overflow` loss accounting, and wakes the background WS worker.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "public signature that takes ownership of the event"
    )]
    pub fn observe_non_blocking(&self, event: TrajectoryEvent) -> ObserveOutcome {
        let item = ItemSpec::from_trajectory_event_with_scrubber(
            &event,
            &self.inner.shared.masker,
            &self.inner.shared.scrubber,
        );
        self.enqueue_item(item)
    }

    /// Enqueue a pre-normalized [`ItemSpec`] without blocking, guaranteeing mandatory
    /// `oms-redaction-kernel` secret scrubbing before queueing or egress.
    pub fn enqueue_item(&self, mut item: ItemSpec) -> ObserveOutcome {
        let Ok(scrubbed) = self.inner.shared.scrubber.scrub_item(&item) else {
            // Fail closed: drop unscrubbable frame and never transmit raw secrets.
            self.inner
                .shared
                .metrics
                .dropped_unencodable
                .fetch_add(1, Ordering::Relaxed);
            return ObserveOutcome::DroppedOverflow { item_id: item.id };
        };
        if scrubbed.payload != item.payload {
            item.id = content_addressed_item_id(scrubbed.kind, &scrubbed.payload);
        }
        item.payload = scrubbed.payload;
        item.text_path = scrubbed.text_path;
        item.text_override = scrubbed.text_override;
        item.provider_item_id = scrubbed.provider_item_id;
        item.created_at = scrubbed.created_at;

        let item_id = item.id;
        let max_frames = self.inner.shared.config.max_outbox_frames;

        let outcome = {
            let Some(mut state) = self
                .inner
                .shared
                .outbox
                .lock()
                .ok()
                .filter(|state| !state.closed)
            else {
                self.inner
                    .shared
                    .metrics
                    .dropped_closed
                    .fetch_add(1, Ordering::Relaxed);
                return ObserveOutcome::Closed;
            };
            if state.known_item_ids.contains(&item_id) {
                self.inner
                    .shared
                    .metrics
                    .deduped_by_welcome
                    .fetch_add(1, Ordering::Relaxed);
                return ObserveOutcome::DedupedByWelcome { item_id };
            }
            if max_frames == 0 {
                self.inner
                    .shared
                    .metrics
                    .dropped_overflow
                    .fetch_add(1, Ordering::Relaxed);
                return ObserveOutcome::DroppedOverflow { item_id };
            }
            if state.outbox.len() >= max_frames {
                match self.inner.shared.overflow_policy {
                    OverflowPolicy::DropOldest => {
                        while state.outbox.len() >= max_frames {
                            let _ = state.outbox.pop_front();
                            self.inner
                                .shared
                                .metrics
                                .dropped_overflow
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    OverflowPolicy::DropNewest => {
                        self.inner
                            .shared
                            .metrics
                            .dropped_overflow
                            .fetch_add(1, Ordering::Relaxed);
                        return ObserveOutcome::DroppedOverflow { item_id };
                    }
                }
            }
            let seq = state.next_seq;
            state.next_seq = state.next_seq.saturating_add(1);
            state.outbox.push_back(QueuedFrame { seq, item });
            self.inner
                .shared
                .metrics
                .enqueued
                .fetch_add(1, Ordering::Relaxed);
            ObserveOutcome::Enqueued { seq, item_id }
        };

        self.inner.shared.wake_tx.notify_one();
        outcome
    }

    /// Wait up to `timeout` for all currently queued frames to be acknowledged and drained.
    /// Returns `true` if the outbox became empty before `timeout`.
    pub async fn wait_drained(&self, timeout: Duration) -> bool {
        self.wait_drained_with_hook(timeout, || {}).await
    }

    async fn wait_drained_with_hook(
        &self,
        timeout: Duration,
        mut after_outbox_check: impl FnMut(),
    ) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.inner.shared.drained_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.outbox_len() == 0 {
                return true;
            }
            after_outbox_check();
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return self.outbox_len() == 0;
            }
        }
    }

    /// Synchronously stop accepting new frames and signal the background WebSocket
    /// worker to terminate without blocking.
    ///
    /// Frames that are not acknowledged yet are dropped and counted in `dropped_shutdown`. Use
    /// [`Self::shutdown`] to give them time.
    pub fn close(&self) {
        if let Ok(mut state) = self.inner.shared.outbox.lock() {
            state.closed = true;
            let undelivered = u64::try_from(state.outbox.len()).unwrap_or(u64::MAX);
            state.outbox.clear();
            self.inner
                .shared
                .metrics
                .dropped_shutdown
                .fetch_add(undelivered, Ordering::Relaxed);
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "send only fails when the worker has already exited and dropped its receiver"
        )]
        let _ = self.inner.shutdown_tx.send(true);
        self.inner.shared.wake_tx.notify_waiters();
    }

    /// Stop accepting new frames, wait for the queued ones to be acknowledged, and end the
    /// background WebSocket worker. All of this takes at most `timeout`.
    ///
    /// The wait ends early if the server cannot be reached or the connection breaks. Frames that
    /// are not acknowledged by then are counted in `dropped_shutdown`. Returns the final counts.
    pub async fn shutdown(&self, timeout: Duration) -> ObserverMetricsSnapshot {
        let deadline = tokio::time::Instant::now() + timeout;
        if let Ok(mut state) = self.inner.shared.outbox.lock() {
            state.closed = true;
        }
        // A worker that waits to reconnect tries once more right away.
        self.inner.shared.wake_tx.notify_one();

        let Ok(mut worker) =
            tokio::time::timeout_at(deadline, self.inner.worker_handle.lock()).await
        else {
            // Another call is still shutting down. It counts the frames that are left.
            return self.metrics_snapshot();
        };
        if let Some(handle) = worker.as_mut() {
            let mut finished = false;
            if !*self.inner.shutdown_tx.borrow() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                tokio::select! {
                    biased;
                    _ = &mut *handle => finished = true,
                    _ = self.wait_drained(remaining) => {}
                }
            }
            self.close();
            if !finished
                && tokio::time::timeout_at(deadline, &mut *handle)
                    .await
                    .is_err()
            {
                handle.abort();
            }
        }
        *worker = None;
        self.metrics_snapshot()
    }
}

#[async_trait]
impl TrajectoryObserver for ObservationalObserver {
    fn observer_id(&self) -> &'static str {
        "oms/observer-observational"
    }

    async fn observe(&self, event: TrajectoryEvent) -> Result<(), SdkError> {
        let _ = self.observe_non_blocking(event);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::items::{ItemKind, ItemRole};

    fn offline_observer() -> ObservationalObserver {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let security_guard = WsSsrfGuard::default();
        let tls_config = security_guard
            .policy()
            .tls_config()
            .build_rustls_config()
            .ok();
        let shared = Arc::new(SharedState {
            config: ObserverConfig {
                ws_url: "ws://127.0.0.1:0".to_owned(),
                max_outbox_frames: 16,
                username_to_mask: "alice".to_owned(),
                initial_backoff_ms: 50,
                max_backoff_ms: 1_000,
            },
            overflow_policy: OverflowPolicy::DropOldest,
            session_id: "session-wait-drained".to_owned(),
            welcome_timeout: DEFAULT_WELCOME_TIMEOUT,
            masker: UsernameMasker::new("alice"),
            scrubber: SecretScrubber::new(),
            security_guard,
            tls_config,
            metrics: ObserverMetrics::default(),
            outbox: Mutex::new(OutboxState {
                next_seq: 1,
                outbox: VecDeque::new(),
                known_item_ids: BoundedKnownIds::new(DEFAULT_MAX_KNOWN_ITEM_IDS),
                closed: false,
            }),
            wake_tx: Notify::new(),
            drained_notify: Notify::new(),
        });
        ObservationalObserver {
            inner: Arc::new(ObserverInner {
                shared,
                shutdown_tx,
                worker_handle: tokio::sync::Mutex::new(None),
            }),
        }
    }

    fn enqueue_dummy_frame(observer: &ObservationalObserver, seq: u64) {
        let item = ItemSpec {
            id: Uuid::from_u128(u128::from(seq)),
            kind: ItemKind::Message,
            role: Some(ItemRole::User),
            payload: serde_json::json!({ "text": format!("frame-{seq}") }),
            text_path: None,
            text_override: None,
            provider_item_id: None,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
        };
        if let Ok(mut state) = observer.inner.shared.outbox.lock() {
            state.outbox.push_back(QueuedFrame { seq, item });
        }
    }

    #[tokio::test]
    async fn wait_drained_does_not_lose_notify_waiters_between_outbox_check_and_await() {
        let observer = offline_observer();
        enqueue_dummy_frame(&observer, 1);

        let shared = Arc::clone(&observer.inner.shared);
        let started = tokio::time::Instant::now();
        let became_empty = observer
            .wait_drained_with_hook(Duration::from_secs(5), || {
                // Simulate the WebSocket worker draining the final Ack and calling
                // `notify_waiters()` after `outbox_len() == 0` returned false and before
                // `timeout(remaining, notified).await` begins polling.
                if let Ok(mut state) = shared.outbox.lock() {
                    state.outbox.clear();
                }
                shared.drained_notify.notify_waiters();
            })
            .await;

        assert!(became_empty);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "wait_drained stalled for {:?} after losing drained_notify wakeup",
            started.elapsed()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wait_drained_wakes_promptly_under_concurrent_notify_waiters() {
        let observer = offline_observer();
        let started = tokio::time::Instant::now();
        for seq in 1_u64..=40 {
            enqueue_dummy_frame(&observer, seq);
            let shared = Arc::clone(&observer.inner.shared);
            let worker = tokio::spawn(async move {
                if let Ok(mut state) = shared.outbox.lock() {
                    state.outbox.clear();
                }
                shared.drained_notify.notify_waiters();
            });
            let became_empty = observer.wait_drained(Duration::from_secs(5)).await;
            assert!(worker.await.is_ok());
            assert!(became_empty, "iteration {seq} timed out");
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "concurrent wait_drained took too long: {:?}",
            started.elapsed()
        );
    }
}
