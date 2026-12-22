//! Bounded non-blocking outbox, explicit loss accounting, and resilient `tokio-tungstenite`
//! WebSocket client with `welcome.knownItemIds` deduplication, cumulative `ack` draining,
//! and jittered exponential backoff reconnect + unacked frame replay
//! (parity with `/home/oms/observational/plugin/channel.ts`).

use std::{
    collections::{HashSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt, stream::SplitSink};
use oms_contracts::TrajectoryEvent;
use oms_sdk::{SdkError, TrajectoryObserver};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    net::TcpStream,
    sync::{Notify, watch},
};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message};
use uuid::Uuid;

use crate::{items::ItemSpec, mask::UsernameMasker};

/// Wire protocol version matching `observational/src/shared/protocol.ts`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default maximum number of `known_item_ids` retained in memory before evicting oldest entries.
pub const DEFAULT_MAX_KNOWN_ITEM_IDS: usize = 65_536;

/// Default timeout waiting for the server `Welcome` handshake frame before triggering reconnect/backoff.
pub const DEFAULT_WELCOME_TIMEOUT: Duration = Duration::from_secs(15);

/// Bounded time spent attempting to flush a polite WebSocket `Close` frame during shutdown.
const CLOSE_FRAME_TIMEOUT: Duration = Duration::from_millis(100);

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
    /// Could not be encoded as JSON.
    pub dropped_unencodable: AtomicU64,
    pub reconnects: AtomicU64,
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
    metrics: ObserverMetrics,
    outbox: Mutex<OutboxState>,
    wake_tx: Notify,
    drained_notify: Notify,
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
/// deterministic OS-username masking, RFC 9562 `UUIDv8` deduplication, and background
/// WebSocket reconnect/replay worker.
#[derive(Clone)]
pub struct ObservationalObserver {
    inner: Arc<ObserverInner>,
}

impl std::fmt::Debug for ObservationalObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservationalObserver")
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
    /// Start an [`ObservationalObserver`] with default [`OverflowPolicy::DropOldest`].
    ///
    /// Spawns a background Tokio WebSocket task that connects, exchanges `hello`/`welcome`,
    /// streams sequenced `ItemSpec` frames, processes cumulative `ack`s, and reconnects with
    /// jittered exponential backoff.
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
    pub fn start_with_limits(
        config: ObserverConfig,
        overflow_policy: OverflowPolicy,
        session_id: impl Into<String>,
        welcome_timeout: Duration,
        max_known_item_ids: usize,
    ) -> Self {
        let masker = UsernameMasker::new(config.username_to_mask.clone());
        let shared = Arc::new(SharedState {
            config,
            overflow_policy,
            session_id: session_id.into(),
            welcome_timeout: welcome_timeout.max(Duration::from_millis(1)),
            masker,
            metrics: ObserverMetrics::default(),
            outbox: Mutex::new(OutboxState {
                next_seq: 1,
                outbox: VecDeque::new(),
                known_item_ids: BoundedKnownIds::new(max_known_item_ids),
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
    /// Masks the event, computes its deterministic RFC 9562 `UUIDv8` [`ItemSpec`], skips it if
    /// already known from `welcome.knownItemIds`, enforces the bounded outbox policy with
    /// explicit `dropped_overflow` loss accounting, and wakes the background WS worker.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "public signature that takes ownership of the event"
    )]
    pub fn observe_non_blocking(&self, event: TrajectoryEvent) -> ObserveOutcome {
        let item = ItemSpec::from_trajectory_event(&event, &self.inner.shared.masker);
        self.enqueue_item(item)
    }

    /// Enqueue a pre-normalized (and already masked) [`ItemSpec`] without blocking.
    pub fn enqueue_item(&self, item: ItemSpec) -> ObserveOutcome {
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
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.inner.shared.drained_notify.notified();
            if self.outbox_len() == 0 {
                return true;
            }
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
                tokio::select! {
                    biased;
                    _ = &mut *handle => finished = true,
                    _ = self.wait_drained(timeout) => {}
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

/// Compute jittered exponential backoff duration in milliseconds (`[0.75x, 1.25x]` capped at `max_ms`).
pub fn compute_jittered_backoff_ms(
    initial_ms: u64,
    max_ms: u64,
    attempt: u32,
    entropy_seed: u64,
) -> u64 {
    let base_init = initial_ms.max(1);
    let cap = max_ms.max(base_init);
    let shift = attempt.min(20);
    let exp = base_init.saturating_mul(1_u64 << shift).min(cap);

    let mut hasher = Sha256::new();
    hasher.update(attempt.to_le_bytes());
    hasher.update(entropy_seed.to_le_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let [low, high, ..] = digest;
    let sample = f64::from(u16::from_le_bytes([low, high])) / f64::from(u16::MAX);
    // Jitter factor in [0.75, 1.25]
    let factor = 0.75 + 0.5 * sample;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "deliberate float jitter of a non-negative value, clamped to `cap` below"
    )]
    let jittered = ((exp as f64) * factor).round() as u64;
    jittered.clamp(1, cap)
}

fn current_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::from(elapsed.subsec_nanos()) ^ elapsed.as_secs()
        })
}

fn is_shutdown(shutdown_rx: &watch::Receiver<bool>) -> bool {
    *shutdown_rx.borrow() || shutdown_rx.has_changed().is_err()
}

/// Resolves once shutdown is requested (`*shutdown_rx.borrow() == true`) OR the last
/// `watch::Sender<bool>` is dropped (`changed().is_err()`), preventing any hot spin on
/// an already-closed watch channel.
async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        let changed = shutdown_rx.changed().await;
        if changed.is_err() || *shutdown_rx.borrow() {
            return;
        }
    }
}

/// Whether no new frames are accepted, so the worker only has to deliver the queued ones.
fn is_draining(shared: &SharedState) -> bool {
    shared.outbox.lock().map_or(true, |state| state.closed)
}

/// Wait before the next connection attempt. Returns `true` if there must not be one.
///
/// A failed attempt while draining is the last one. A drain that starts during the wait ends it,
/// so the queued frames get one more attempt.
async fn wait_to_reconnect(
    shared: &SharedState,
    duration: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    if is_shutdown(shutdown_rx) || is_draining(shared) {
        return true;
    }
    let sleep = tokio::time::sleep(duration);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown_rx) => return true,
            () = &mut sleep => return is_shutdown(shutdown_rx),
            () = shared.wake_tx.notified() => {
                if is_draining(shared) {
                    return false;
                }
            }
        }
    }
}

type WsSink = SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, Message>;

#[expect(
    clippy::let_underscore_must_use,
    reason = "the close frame is best effort on a connection that is being abandoned"
)]
async fn send_close_frame(ws_sink: &mut WsSink) {
    let _ = tokio::time::timeout(CLOSE_FRAME_TIMEOUT, ws_sink.send(Message::Close(None))).await;
}

async fn run_ws_worker(shared: Arc<SharedState>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut backoff_attempt: u32 = 0;
    let mut has_attempted_once = false;

    loop {
        if is_shutdown(&shutdown_rx) {
            break;
        }
        if has_attempted_once {
            shared.metrics.reconnects.fetch_add(1, Ordering::Relaxed);
        }
        has_attempted_once = true;

        let connect_res = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => None,
            res = tokio_tungstenite::connect_async(&shared.config.ws_url) => Some(res),
        };
        let Some(connect_res) = connect_res else {
            break;
        };

        let Ok((ws_stream, _response)) = connect_res else {
            let delay_ms = compute_jittered_backoff_ms(
                shared.config.initial_backoff_ms,
                shared.config.max_backoff_ms,
                backoff_attempt,
                current_nanos(),
            );
            backoff_attempt = backoff_attempt.saturating_add(1);
            if wait_to_reconnect(&shared, Duration::from_millis(delay_ms), &mut shutdown_rx).await {
                break;
            }
            continue;
        };

        let (mut ws_sink, mut ws_rx) = ws_stream.split();

        // Send Hello handshake frame.
        let hello = ClientFrame::Hello {
            protocol: PROTOCOL_VERSION,
            session_id: shared.session_id.clone(),
        };
        let Ok(hello_text) = serde_json::to_string(&hello) else {
            break;
        };
        let hello_res = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => {
                send_close_frame(&mut ws_sink).await;
                return;
            }
            res = ws_sink.send(Message::Text(hello_text.into())) => res,
        };
        if hello_res.is_err() {
            let delay_ms = compute_jittered_backoff_ms(
                shared.config.initial_backoff_ms,
                shared.config.max_backoff_ms,
                backoff_attempt,
                current_nanos(),
            );
            backoff_attempt = backoff_attempt.saturating_add(1);
            if wait_to_reconnect(&shared, Duration::from_millis(delay_ms), &mut shutdown_rx).await {
                break;
            }
            continue;
        }

        // Wait for Welcome frame within `welcome_timeout` (pruning already-known items from outbox).
        // A silent or non-responsive server triggers reconnect/backoff instead of stalling forever.
        let mut welcomed = false;
        let welcome_wait = tokio::time::timeout(shared.welcome_timeout, async {
            while !welcomed {
                let next_msg = tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown_rx) => {
                        send_close_frame(&mut ws_sink).await;
                        return true;
                    }
                    msg = ws_rx.next() => msg,
                };
                match next_msg {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(ServerFrame::Welcome { known_item_ids, .. }) =
                            serde_json::from_str::<ServerFrame>(&text)
                        {
                            apply_welcome(&shared, known_item_ids);
                            welcomed = true;
                            backoff_attempt = 0;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let pong_res = tokio::select! {
                            biased;
                            () = wait_for_shutdown(&mut shutdown_rx) => {
                                send_close_frame(&mut ws_sink).await;
                                return true;
                            }
                            res = ws_sink.send(Message::Pong(payload)) => res,
                        };
                        if pong_res.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    _ => break,
                }
            }
            false
        })
        .await;

        match welcome_wait {
            Ok(true) => return,
            Ok(false) => {}
            Err(_) => {
                send_close_frame(&mut ws_sink).await;
            }
        }

        if !welcomed {
            let delay_ms = compute_jittered_backoff_ms(
                shared.config.initial_backoff_ms,
                shared.config.max_backoff_ms,
                backoff_attempt,
                current_nanos(),
            );
            backoff_attempt = backoff_attempt.saturating_add(1);
            if wait_to_reconnect(&shared, Duration::from_millis(delay_ms), &mut shutdown_rx).await {
                break;
            }
            continue;
        }

        // Stream all unacked frames (replaying everything still in outbox from seq > 0)
        // and handle live incoming frames + cumulative acks.
        let mut last_sent_seq: u64 = 0;
        let mut connection_alive = true;

        while connection_alive {
            if is_shutdown(&shutdown_rx) {
                send_close_frame(&mut ws_sink).await;
                return;
            }

            // Register wake interest BEFORE checking the outbox so no enqueue wakeup is lost.
            let wake_fut = shared.wake_tx.notified();
            tokio::pin!(wake_fut);
            wake_fut.as_mut().enable();

            // Collect all unacked frames with seq > last_sent_seq to send over wire.
            let to_send: Vec<QueuedFrame> = {
                match shared.outbox.lock() {
                    Ok(state) => state
                        .outbox
                        .iter()
                        .filter(|frame| frame.seq > last_sent_seq)
                        .cloned()
                        .collect(),
                    Err(_) => break,
                }
            };

            for frame in to_send {
                let wire = ClientFrame::Item {
                    seq: frame.seq,
                    item: frame.item,
                };
                let Ok(json_str) = serde_json::to_string(&wire) else {
                    drop_frame(&shared, frame.seq, &shared.metrics.dropped_unencodable);
                    continue;
                };
                let send_res = tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown_rx) => {
                        send_close_frame(&mut ws_sink).await;
                        return;
                    }
                    res = ws_sink.send(Message::Text(json_str.into())) => res,
                };
                if send_res.is_err() {
                    connection_alive = false;
                    break;
                }
                shared.metrics.sent.fetch_add(1, Ordering::Relaxed);
                last_sent_seq = frame.seq;
            }

            if !connection_alive {
                break;
            }

            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    send_close_frame(&mut ws_sink).await;
                    return;
                }
                incoming = ws_rx.next() => {
                    match incoming {
                        Some(Ok(Message::Text(text))) => {
                            if let Ok(server_frame) = serde_json::from_str::<ServerFrame>(&text) {
                                handle_server_frame(&shared, server_frame);
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            let pong_res = tokio::select! {
                                biased;
                                () = wait_for_shutdown(&mut shutdown_rx) => {
                                    send_close_frame(&mut ws_sink).await;
                                    return;
                                }
                                res = ws_sink.send(Message::Pong(payload)) => res,
                            };
                            if pong_res.is_err() {
                                connection_alive = false;
                            }
                        }
                        Some(Ok(Message::Close(_)) | Err(_)) | None => {
                            connection_alive = false;
                        }
                        _ => {}
                    }
                }
                () = &mut wake_fut => {
                    // Loop immediately to flush newly enqueued frames.
                }
            }
        }

        // Connection dropped -> wait jittered exponential backoff before reconnecting & replaying unacked frames.
        let delay_ms = compute_jittered_backoff_ms(
            shared.config.initial_backoff_ms,
            shared.config.max_backoff_ms,
            backoff_attempt,
            current_nanos(),
        );
        backoff_attempt = backoff_attempt.saturating_add(1);
        if wait_to_reconnect(&shared, Duration::from_millis(delay_ms), &mut shutdown_rx).await {
            break;
        }
    }
}

/// Remove a frame that will never be delivered from the outbox, and count it in `counter`.
fn drop_frame(shared: &SharedState, seq: u64, counter: &AtomicU64) {
    let mut became_empty = false;
    if let Ok(mut state) = shared.outbox.lock() {
        let before = state.outbox.len();
        state.outbox.retain(|frame| frame.seq != seq);
        if state.outbox.len() < before {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        became_empty = state.outbox.is_empty();
    }
    if became_empty {
        shared.drained_notify.notify_waiters();
    }
}

fn apply_welcome(shared: &SharedState, known_item_ids: Vec<Uuid>) {
    let mut became_empty = false;
    let mut pruned_count: u64 = 0;

    if let Ok(mut state) = shared.outbox.lock() {
        let OutboxState {
            outbox,
            known_item_ids: known,
            ..
        } = &mut *state;
        for id in known_item_ids {
            known.insert(id);
        }
        let before = outbox.len();
        let mut kept = VecDeque::with_capacity(before);
        for frame in outbox.drain(..) {
            if known.contains(&frame.item.id) {
                pruned_count += 1;
            } else {
                kept.push_back(frame);
            }
        }
        *outbox = kept;
        became_empty = outbox.is_empty();
    }

    if pruned_count > 0 {
        shared
            .metrics
            .deduped_by_welcome
            .fetch_add(pruned_count, Ordering::Relaxed);
    }
    if became_empty {
        shared.drained_notify.notify_waiters();
    }
}

fn handle_server_frame(shared: &SharedState, frame: ServerFrame) {
    match frame {
        ServerFrame::Welcome { known_item_ids, .. } => {
            apply_welcome(shared, known_item_ids);
        }
        ServerFrame::Ack { seq } => {
            let mut acked_now: u64 = 0;
            let mut became_empty = false;
            if let Ok(mut state) = shared.outbox.lock() {
                while let Some(front) = state.outbox.front() {
                    if front.seq <= seq {
                        let _ = state.outbox.pop_front();
                        acked_now += 1;
                    } else {
                        break;
                    }
                }
                became_empty = state.outbox.is_empty();
            }
            if acked_now > 0 {
                shared.metrics.acked.fetch_add(acked_now, Ordering::Relaxed);
            }
            if became_empty {
                shared.drained_notify.notify_waiters();
            }
        }
        ServerFrame::Reject { seq: Some(seq), .. } => {
            drop_frame(shared, seq, &shared.metrics.dropped_rejected);
        }
        ServerFrame::Reject { seq: None, .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    fn make_shared(
        ws_url: String,
        welcome_timeout: Duration,
        initial_backoff_ms: u64,
    ) -> Arc<SharedState> {
        Arc::new(SharedState {
            config: ObserverConfig {
                ws_url,
                max_outbox_frames: 16,
                username_to_mask: "tester".to_owned(),
                initial_backoff_ms,
                max_backoff_ms: initial_backoff_ms.max(100),
            },
            overflow_policy: OverflowPolicy::DropOldest,
            session_id: "closed-watch-unit".to_owned(),
            welcome_timeout,
            masker: UsernameMasker::new("tester"),
            metrics: ObserverMetrics::default(),
            outbox: Mutex::new(OutboxState {
                next_seq: 1,
                outbox: VecDeque::new(),
                known_item_ids: BoundedKnownIds::new(DEFAULT_MAX_KNOWN_ITEM_IDS),
                closed: false,
            }),
            wake_tx: Notify::new(),
            drained_notify: Notify::new(),
        })
    }

    /// Regression test H26: dropping `watch::Sender<bool>` WITHOUT sending `true` must immediately
    /// terminate `run_ws_worker` in the active frame I/O loop, welcome handshake, AND backoff sleep
    /// without spinning on `RecvError`.
    #[tokio::test]
    async fn h26_closed_watch_channel_without_true_exits_worker_without_spinning() {
        // 1. Active connected frame I/O loop (post-Welcome): drop `shutdown_tx` with value still `false`.
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let welcomed_notify = Arc::new(Notify::new());
            let welcomed_srv = Arc::clone(&welcomed_notify);

            let srv = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let _ = ws.next().await; // Hello
                let welcome = ServerFrame::Welcome {
                    session_id: Some("io-closed-watch".to_owned()),
                    known_item_ids: vec![],
                };
                ws.send(Message::Text(
                    serde_json::to_string(&welcome).unwrap().into(),
                ))
                .await
                .unwrap();
                welcomed_srv.notify_one();
                // Wait for client close frame / EOF.
                while let Some(Ok(msg)) = ws.next().await {
                    if matches!(msg, Message::Close(_)) {
                        break;
                    }
                }
            });

            let shared = make_shared(format!("ws://{addr}"), Duration::from_secs(10), 10_000);
            let (tx, rx) = watch::channel(false);
            let worker = tokio::spawn(run_ws_worker(shared, rx));

            tokio::time::timeout(Duration::from_secs(2), welcomed_notify.notified())
                .await
                .expect("server sent Welcome");
            // Yield briefly so worker enters active I/O select loop.
            tokio::time::sleep(Duration::from_millis(20)).await;

            // Drop sender WITHOUT calling tx.send(true)!
            drop(tx);

            tokio::time::timeout(Duration::from_millis(500), worker)
                .await
                .expect("worker must exit immediately on closed watch channel in I/O loop")
                .expect("worker task ok");
            tokio::time::timeout(Duration::from_millis(500), srv)
                .await
                .expect("server saw close/EOF")
                .expect("server task ok");
        }

        // 2. Pending Welcome handshake (silent server): drop `shutdown_tx` with value still `false`.
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hello_seen = Arc::new(Notify::new());
            let hello_srv = Arc::clone(&hello_seen);

            let srv = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let _ = ws.next().await; // consume Hello, never send Welcome
                hello_srv.notify_one();
                while let Some(Ok(msg)) = ws.next().await {
                    if matches!(msg, Message::Close(_)) {
                        break;
                    }
                }
            });

            let shared = make_shared(format!("ws://{addr}"), Duration::from_secs(30), 10_000);
            let (tx, rx) = watch::channel(false);
            let worker = tokio::spawn(run_ws_worker(shared, rx));

            tokio::time::timeout(Duration::from_secs(2), hello_seen.notified())
                .await
                .expect("server read Hello");
            tokio::time::sleep(Duration::from_millis(20)).await;

            drop(tx);

            tokio::time::timeout(Duration::from_millis(500), worker)
                .await
                .expect("worker must exit immediately on closed watch channel during Welcome wait")
                .expect("worker task ok");
            tokio::time::timeout(Duration::from_millis(500), srv)
                .await
                .expect("server saw close/EOF")
                .expect("server task ok");
        }

        // 3. Backoff sleep (dead port, 30s backoff): drop `shutdown_tx` with value still `false`.
        {
            let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dead_addr = dead.local_addr().unwrap();
            drop(dead);

            let shared = make_shared(format!("ws://{dead_addr}"), Duration::from_secs(10), 30_000);
            let (tx, rx) = watch::channel(false);
            let worker = tokio::spawn(run_ws_worker(shared, rx));

            // Allow first connect attempt to fail and enter 30s backoff sleep.
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(tx);

            tokio::time::timeout(Duration::from_millis(500), worker)
                .await
                .expect("worker must exit immediately on closed watch channel during backoff sleep")
                .expect("worker task ok");
        }
    }
}
