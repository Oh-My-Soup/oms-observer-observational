//! The background task that connects to the server, sends the queued frames and handles the answers.

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{SinkExt, StreamExt, stream::SplitSink};
use sha2::{Digest, Sha256};
use tokio::{net::TcpStream, sync::watch};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message};
use uuid::Uuid;

use super::{ClientFrame, OutboxState, PROTOCOL_VERSION, QueuedFrame, ServerFrame, SharedState};

/// Bounded time spent attempting to flush a polite WebSocket `Close` frame during shutdown.
const CLOSE_FRAME_TIMEOUT: Duration = Duration::from_millis(100);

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

pub(super) async fn run_ws_worker(
    shared: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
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
            res = tokio::time::timeout(
                shared.welcome_timeout,
                tokio_tungstenite::connect_async(&shared.config.ws_url),
            ) => Some(res),
        };
        let Some(connect_res) = connect_res else {
            break;
        };

        // A server that accepts the connection but never answers it counts as unreachable.
        let Ok(Ok((ws_stream, _response))) = connect_res else {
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
    use std::sync::Mutex;

    use tokio::{net::TcpListener, sync::Notify};

    use super::*;
    use crate::{
        channel::{
            BoundedKnownIds, DEFAULT_MAX_KNOWN_ITEM_IDS, ObserverConfig, ObserverMetrics,
            OutboxState, OverflowPolicy,
        },
        mask::UsernameMasker,
    };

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
