//! The background task that validates endpoints via [`WsSsrfGuard`], establishes DNS-pinned
//! `wss://` (verified `rustls` + `webpki-roots`) or permitted loopback `ws://` connections with
//! `RedirectPolicy::DenyAll`, scrubs frames pre-egress via `oms-redaction-kernel`, sends queued
//! frames, and handles server answers.

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{SinkExt, StreamExt, stream::SplitSink};
use rustls::ClientConfig;
use sha2::{Digest, Sha256};
use tokio::{net::TcpStream, sync::watch};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream,
    tungstenite::{
        Error as WsError, Message, client::IntoClientRequest as _, handshake::client::Response,
    },
};
use uuid::Uuid;

use super::{
    ClientFrame, OutboxState, PROTOCOL_VERSION, QueuedFrame, ServerFrame, SharedState,
    ssrf::{ValidatedWsEndpoint, WsSecurityPolicy, validate_upgrade_response_status},
};
use crate::error::ObserverError;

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

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
type WsSink = SplitSink<WsStream, Message>;

#[expect(
    clippy::let_underscore_must_use,
    reason = "the close frame is best effort on a connection that is being abandoned"
)]
async fn send_close_frame(ws_sink: &mut WsSink) {
    let _ = tokio::time::timeout(CLOSE_FRAME_TIMEOUT, ws_sink.send(Message::Close(None))).await;
}

/// Outcome of a single validated, DNS-pinned WebSocket dial + handshake attempt.
enum ConnectFailure {
    /// Endpoint, TLS certificate, or HTTP `3xx` redirect violated security policy.
    SecurityBlocked,
    /// Transient transport, TCP, or handshake failure eligible for reconnect backoff.
    Transient,
}

/// Dial an SSRF-validated, DNS-pinned endpoint over verified `rustls` TLS (`wss://`) or permitted
/// plaintext TCP (`ws://`), enforcing `RedirectPolicy::DenyAll` on the HTTP upgrade response.
pub(crate) async fn connect_validated_ws(
    endpoint: &ValidatedWsEndpoint,
    policy: &WsSecurityPolicy,
    tls_config: Option<&Arc<ClientConfig>>,
) -> Result<(WsStream, Response), ObserverError> {
    let mut tcp_stream: Option<TcpStream> = None;
    let mut last_io_error = None;

    for &addr in &endpoint.pinned_addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                tcp_stream = Some(stream);
                break;
            }
            Err(err) => {
                last_io_error = Some(err);
            }
        }
    }

    let Some(tcp_stream) = tcp_stream else {
        let reason = last_io_error.map_or_else(
            || "no validated socket addresses available".to_owned(),
            |err| err.to_string(),
        );
        return Err(ObserverError::InvalidConfig(format!(
            "failed to connect to pinned WebSocket address: {reason}"
        )));
    };

    let request =
        endpoint.url.as_str().into_client_request().map_err(|err| {
            ObserverError::InvalidConfig(format!("invalid WebSocket request: {err}"))
        })?;

    let connector = if endpoint.use_tls {
        let cfg = tls_config.ok_or_else(|| {
            ObserverError::TlsConfig("missing rustls client configuration for wss://".to_owned())
        })?;
        Connector::Rustls(Arc::clone(cfg))
    } else {
        Connector::Plain
    };

    match tokio_tungstenite::client_async_tls_with_config(
        request,
        tcp_stream,
        None,
        Some(connector),
    )
    .await
    {
        Ok((ws_stream, response)) => {
            validate_upgrade_response_status(response.status().as_u16(), policy.redirect_policy())?;
            Ok((ws_stream, response))
        }
        Err(WsError::Http(response)) => {
            let status = response.status().as_u16();
            if (300..=399).contains(&status) {
                return Err(ObserverError::RedirectDenied { status });
            }
            Err(ObserverError::InvalidConfig(format!(
                "WebSocket upgrade rejected with HTTP {status}"
            )))
        }
        Err(WsError::Tls(tls_err)) => Err(ObserverError::TlsConfig(format!(
            "TLS handshake failed: {tls_err}"
        ))),
        Err(WsError::Io(io_err)) => {
            if let Some(tls_err) = io_err
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            {
                return Err(ObserverError::TlsConfig(format!(
                    "TLS verification or handshake failed: {tls_err}"
                )));
            }
            Err(ObserverError::InvalidConfig(format!(
                "WebSocket I/O handshake failed: {io_err}"
            )))
        }
        Err(err) => Err(ObserverError::InvalidConfig(format!(
            "WebSocket handshake failed: {err}"
        ))),
    }
}

async fn attempt_pinned_connect(
    shared: &SharedState,
    parsed_url: &url::Url,
) -> Result<(WsStream, Response), ConnectFailure> {
    let endpoint = match shared.security_guard.validate_and_resolve(parsed_url).await {
        Ok(endpoint) => endpoint,
        Err(ObserverError::SsrfBlocked { .. } | ObserverError::RedirectDenied { .. }) => {
            return Err(ConnectFailure::SecurityBlocked);
        }
        Err(_) => return Err(ConnectFailure::Transient),
    };

    match connect_validated_ws(
        &endpoint,
        shared.security_guard.policy(),
        shared.tls_config.as_ref(),
    )
    .await
    {
        Ok(connected) => Ok(connected),
        Err(
            ObserverError::RedirectDenied { .. }
            | ObserverError::SsrfBlocked { .. }
            | ObserverError::TlsConfig(_),
        ) => Err(ConnectFailure::SecurityBlocked),
        Err(_) => Err(ConnectFailure::Transient),
    }
}

pub(super) async fn run_ws_worker(
    shared: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Fail closed immediately without dialing any socket if static URL syntax, scheme,
    // credentials, SSRF host/IP, or redirect policy validation fails.
    let Ok(parsed_url) = shared
        .security_guard
        .validate_url_syntax(&shared.config.ws_url)
    else {
        shared
            .metrics
            .blocked_security
            .fetch_add(1, Ordering::Relaxed);
        return;
    };

    if parsed_url.scheme() == "wss" && shared.tls_config.is_none() {
        shared
            .metrics
            .blocked_security
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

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
                attempt_pinned_connect(&shared, &parsed_url),
            ) => Some(res),
        };
        let Some(connect_res) = connect_res else {
            break;
        };

        // A server that accepts the connection but never answers it counts as unreachable.
        let ws_stream = match connect_res {
            Ok(Ok((ws_stream, _response))) => ws_stream,
            Ok(Err(ConnectFailure::SecurityBlocked)) => {
                shared
                    .metrics
                    .blocked_security
                    .fetch_add(1, Ordering::Relaxed);
                let delay_ms = compute_jittered_backoff_ms(
                    shared.config.initial_backoff_ms,
                    shared.config.max_backoff_ms,
                    backoff_attempt,
                    current_nanos(),
                );
                backoff_attempt = backoff_attempt.saturating_add(1);
                if wait_to_reconnect(&shared, Duration::from_millis(delay_ms), &mut shutdown_rx)
                    .await
                {
                    break;
                }
                continue;
            }
            Ok(Err(ConnectFailure::Transient)) | Err(_) => {
                let delay_ms = compute_jittered_backoff_ms(
                    shared.config.initial_backoff_ms,
                    shared.config.max_backoff_ms,
                    backoff_attempt,
                    current_nanos(),
                );
                backoff_attempt = backoff_attempt.saturating_add(1);
                if wait_to_reconnect(&shared, Duration::from_millis(delay_ms), &mut shutdown_rx)
                    .await
                {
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
                // Final mandatory pre-egress `oms-redaction-kernel` guard BEFORE JSON serialization.
                let Ok(scrubbed_item) = shared.scrubber.scrub_item(&frame.item) else {
                    drop_frame(&shared, frame.seq, &shared.metrics.dropped_unencodable);
                    continue;
                };
                let wire = ClientFrame::Item {
                    seq: frame.seq,
                    item: scrubbed_item,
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
                pruned_count = pruned_count.saturating_add(1);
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
                        acked_now = acked_now.saturating_add(1);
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
            OutboxState, OverflowPolicy, ssrf::WsSsrfGuard,
        },
        mask::{SecretScrubber, UsernameMasker},
    };

    fn make_shared(
        ws_url: String,
        welcome_timeout: Duration,
        initial_backoff_ms: u64,
    ) -> Arc<SharedState> {
        let security_guard = WsSsrfGuard::default();
        let tls_config = security_guard
            .policy()
            .tls_config()
            .build_rustls_config()
            .ok();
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
        })
    }

    /// Dropping `watch::Sender<bool>` WITHOUT sending `true` must immediately
    /// terminate `run_ws_worker` in the active frame I/O loop, welcome handshake, AND backoff sleep
    /// without spinning on `RecvError`.
    #[tokio::test]
    async fn closed_watch_channel_without_true_exits_worker_without_spinning() {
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
