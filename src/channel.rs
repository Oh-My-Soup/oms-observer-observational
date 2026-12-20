//! Bounded non-blocking outbox, explicit loss accounting, and resilient `tokio-tungstenite`
//! WebSocket client with `welcome.knownItemIds` deduplication, cumulative `ack` draining,
//! and jittered exponential backoff reconnect + unacked frame replay
//! (parity with `/home/oms/observational/plugin/channel.ts`).

use crate::items::ItemSpec;
use crate::mask::UsernameMasker;
use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oms_contracts::TrajectoryEvent;
use oms_sdk::{SdkError, TrajectoryObserver};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Notify};
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

/// Wire protocol version matching `observational/src/shared/protocol.ts`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default maximum number of `known_item_ids` retained in memory before evicting oldest entries.
pub const DEFAULT_MAX_KNOWN_ITEM_IDS: usize = 65_536;

/// Default timeout waiting for the server `Welcome` handshake frame before triggering reconnect/backoff.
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
#[derive(Debug, Default)]
pub struct ObserverMetrics {
    pub enqueued: AtomicU64,
    pub sent: AtomicU64,
    pub acked: AtomicU64,
    pub deduped_by_welcome: AtomicU64,
    pub dropped_overflow: AtomicU64,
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
    pub reconnects: u64,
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
            reconnects: self.reconnects.load(Ordering::Relaxed),
        }
    }
}

/// Result returned synchronously by [`ObservationalObserver::observe_non_blocking`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserveOutcome {
    /// Enqueued into bounded outbox with the assigned monotonic sequence number.
    Enqueued { seq: u64, item_id: Uuid },
    /// Skipped because the server already reported this UUIDv8 in `welcome.knownItemIds`.
    DedupedByWelcome { item_id: Uuid },
    /// Dropped immediately due to bounded outbox overflow (`DropNewest` or `max_outbox_frames == 0`).
    DroppedOverflow { item_id: Uuid },
    /// Observer was already shut down; frame ignored.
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

/// Non-blocking Observational trajectory observer with bounded ring-buffer outbox,
/// deterministic OS-username masking, RFC 9562 UUIDv8 deduplication, and background
/// WebSocket reconnect/replay worker.
#[derive(Clone)]
pub struct ObservationalObserver {
    shared: Arc<SharedState>,
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for ObservationalObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservationalObserver")
            .field("ws_url", &self.shared.config.ws_url)
            .field("max_outbox_frames", &self.shared.config.max_outbox_frames)
            .field("metrics", &self.shared.metrics.snapshot())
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
        tokio::spawn(async move {
            run_ws_worker(worker_shared, shutdown_rx).await;
        });

        Self {
            shared,
            shutdown_tx,
        }
    }

    /// Current number of deduplicated `known_item_ids` retained in the bounded cache.
    pub fn known_item_ids_len(&self) -> usize {
        self.shared
            .outbox
            .lock()
            .map(|g| g.known_item_ids.len())
            .unwrap_or(0)
    }

    /// Borrow the atomic [`ObserverMetrics`] counters.
    pub fn metrics(&self) -> &ObserverMetrics {
        &self.shared.metrics
    }

    /// Return a point-in-time [`ObserverMetricsSnapshot`].
    pub fn metrics_snapshot(&self) -> ObserverMetricsSnapshot {
        self.shared.metrics.snapshot()
    }

    /// Borrow the active [`UsernameMasker`].
    pub fn masker(&self) -> &UsernameMasker {
        &self.shared.masker
    }

    /// Current number of unacknowledged frames held in the bounded outbox.
    pub fn outbox_len(&self) -> usize {
        self.shared
            .outbox
            .lock()
            .map(|g| g.outbox.len())
            .unwrap_or(0)
    }

    /// Synchronously observe a [`TrajectoryEvent`] without EVER blocking the agent loop.
    ///
    /// Masks the event, computes its deterministic RFC 9562 UUIDv8 [`ItemSpec`], skips it if
    /// already known from `welcome.knownItemIds`, enforces the bounded outbox policy with
    /// explicit `dropped_overflow` loss accounting, and wakes the background WS worker.
    pub fn observe_non_blocking(&self, event: TrajectoryEvent) -> ObserveOutcome {
        let item = ItemSpec::from_trajectory_event(&event, &self.shared.masker);
        self.enqueue_item(item)
    }

    /// Enqueue a pre-normalized (and already masked) [`ItemSpec`] without blocking.
    pub fn enqueue_item(&self, item: ItemSpec) -> ObserveOutcome {
        let item_id = item.id;
        let max_frames = self.shared.config.max_outbox_frames;

        let outcome = {
            let mut state = match self.shared.outbox.lock() {
                Ok(guard) => guard,
                Err(_) => return ObserveOutcome::Closed,
            };
            if state.closed {
                return ObserveOutcome::Closed;
            }
            if state.known_item_ids.contains(&item_id) {
                self.shared
                    .metrics
                    .deduped_by_welcome
                    .fetch_add(1, Ordering::Relaxed);
                return ObserveOutcome::DedupedByWelcome { item_id };
            }
            if max_frames == 0 {
                self.shared
                    .metrics
                    .dropped_overflow
                    .fetch_add(1, Ordering::Relaxed);
                return ObserveOutcome::DroppedOverflow { item_id };
            }
            if state.outbox.len() >= max_frames {
                match self.shared.overflow_policy {
                    OverflowPolicy::DropOldest => {
                        while state.outbox.len() >= max_frames {
                            let _ = state.outbox.pop_front();
                            self.shared
                                .metrics
                                .dropped_overflow
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    OverflowPolicy::DropNewest => {
                        self.shared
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
            self.shared.metrics.enqueued.fetch_add(1, Ordering::Relaxed);
            ObserveOutcome::Enqueued { seq, item_id }
        };

        self.shared.wake_tx.notify_one();
        outcome
    }

    /// Wait up to `timeout` for all currently queued frames to be acknowledged and drained.
    /// Returns `true` if the outbox became empty before `timeout`.
    pub async fn wait_drained(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.shared.drained_notify.notified();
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

    /// Stop accepting new frames, optionally wait up to `drain_timeout` for pending frames
    /// to be acknowledged, and terminate the background WebSocket worker cleanly.
    pub async fn close(&self, drain_timeout: Duration) {
        if let Ok(mut state) = self.shared.outbox.lock() {
            state.closed = true;
        }
        if !drain_timeout.is_zero() {
            let _ = self.wait_drained(drain_timeout).await;
        }
        let _ = self.shutdown_tx.send(true);
        self.shared.wake_tx.notify_waiters();
    }

    /// Immediately signal the background WebSocket worker to terminate without waiting to drain.
    pub fn shutdown(&self) {
        if let Ok(mut state) = self.shared.outbox.lock() {
            state.closed = true;
        }
        let _ = self.shutdown_tx.send(true);
        self.shared.wake_tx.notify_waiters();
    }
}

#[async_trait]
impl TrajectoryObserver for ObservationalObserver {
    fn observer_id(&self) -> &str {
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
    let digest = hasher.finalize();
    let sample = u16::from_le_bytes([digest[0], digest[1]]) as f64 / f64::from(u16::MAX);
    // Jitter factor in [0.75, 1.25]
    let factor = 0.75 + 0.5 * sample;
    let jittered = ((exp as f64) * factor).round() as u64;
    jittered.clamp(1, cap)
}

fn current_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64 ^ d.as_secs())
        .unwrap_or(0)
}

async fn sleep_or_shutdown(duration: Duration, shutdown_rx: &mut watch::Receiver<bool>) -> bool {
    if *shutdown_rx.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(duration) => *shutdown_rx.borrow(),
        changed = shutdown_rx.changed() => changed.is_err() || *shutdown_rx.borrow(),
    }
}

async fn run_ws_worker(shared: Arc<SharedState>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut backoff_attempt: u32 = 0;
    let mut has_attempted_once = false;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if has_attempted_once {
            shared.metrics.reconnects.fetch_add(1, Ordering::Relaxed);
        }
        has_attempted_once = true;

        let connect_res = tokio::select! {
            res = tokio_tungstenite::connect_async(&shared.config.ws_url) => Some(res),
            _ = shutdown_rx.changed() => None,
        };
        let Some(connect_res) = connect_res else {
            break;
        };

        let (ws_stream, _response) = match connect_res {
            Ok(pair) => pair,
            Err(_) => {
                let delay_ms = compute_jittered_backoff_ms(
                    shared.config.initial_backoff_ms,
                    shared.config.max_backoff_ms,
                    backoff_attempt,
                    current_nanos(),
                );
                backoff_attempt = backoff_attempt.saturating_add(1);
                if sleep_or_shutdown(Duration::from_millis(delay_ms), &mut shutdown_rx).await {
                    break;
                }
                continue;
            }
        };

        let (mut ws_sink, mut ws_rx) = ws_stream.split();

        // Send Hello handshake frame.
        let hello = ClientFrame::Hello {
            protocol: PROTOCOL_VERSION,
            session_id: shared.session_id.clone(),
        };
        let hello_text = match serde_json::to_string(&hello) {
            Ok(s) => s,
            Err(_) => break,
        };
        if ws_sink.send(Message::Text(hello_text.into())).await.is_err() {
            let delay_ms = compute_jittered_backoff_ms(
                shared.config.initial_backoff_ms,
                shared.config.max_backoff_ms,
                backoff_attempt,
                current_nanos(),
            );
            backoff_attempt = backoff_attempt.saturating_add(1);
            if sleep_or_shutdown(Duration::from_millis(delay_ms), &mut shutdown_rx).await {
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
                    msg = ws_rx.next() => msg,
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            let _ = ws_sink.send(Message::Close(None)).await;
                            return true;
                        }
                        continue;
                    }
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
                        if ws_sink.send(Message::Pong(payload)).await.is_err() {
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
                let _ = ws_sink.send(Message::Close(None)).await;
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
            if sleep_or_shutdown(Duration::from_millis(delay_ms), &mut shutdown_rx).await {
                break;
            }
            continue;
        }

        // Stream all unacked frames (replaying everything still in outbox from seq > 0)
        // and handle live incoming frames + cumulative acks.
        let mut last_sent_seq: u64 = 0;
        let mut connection_alive = true;

        while connection_alive {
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
                        .filter(|f| f.seq > last_sent_seq)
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
                    continue;
                };
                if ws_sink.send(Message::Text(json_str.into())).await.is_err() {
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
                _ = &mut wake_fut => {
                    // Loop immediately to flush newly enqueued frames.
                }
                incoming = ws_rx.next() => {
                    match incoming {
                        Some(Ok(Message::Text(text))) => {
                            if let Ok(server_frame) = serde_json::from_str::<ServerFrame>(&text) {
                                handle_server_frame(&shared, server_frame);
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            if ws_sink.send(Message::Pong(payload)).await.is_err() {
                                connection_alive = false;
                            }
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                            connection_alive = false;
                        }
                        _ => {}
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let _ = ws_sink.send(Message::Close(None)).await;
                        return;
                    }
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
        if sleep_or_shutdown(Duration::from_millis(delay_ms), &mut shutdown_rx).await {
            break;
        }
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
                shared
                    .metrics
                    .acked
                    .fetch_add(acked_now, Ordering::Relaxed);
            }
            if became_empty {
                shared.drained_notify.notify_waiters();
            }
        }
        ServerFrame::Reject { seq: Some(seq), .. } => {
            let mut became_empty = false;
            if let Ok(mut state) = shared.outbox.lock() {
                state.outbox.retain(|f| f.seq != seq);
                became_empty = state.outbox.is_empty();
            }
            if became_empty {
                shared.drained_notify.notify_waiters();
            }
        }
        ServerFrame::Reject { seq: None, .. } => {}
    }
}
