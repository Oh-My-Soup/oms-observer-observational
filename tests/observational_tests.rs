//! Comprehensive verification suite for `oms-observer-observational`
//! (RFC-0001 v5 §4.4 Slot 2, §7 Phase 2).

#![allow(clippy::let_underscore_must_use, reason = "test code")]

use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::{SinkExt, StreamExt};
use oms_contracts::{
    CapabilitySpec, ModuleManifest, NetworkProtocol, SessionId, TrajectoryEvent, TurnId,
};
use oms_observer_observational::{
    ClientFrame, DEFAULT_MAX_KNOWN_ITEM_IDS, DEFAULT_WELCOME_TIMEOUT, ItemKind, ItemRole, ItemSpec,
    ObservationalObserver, ObserveOutcome, ObserverConfig, OverflowPolicy, ServerFrame,
    UsernameMasker, canonical_json, content_addressed_item_id, derive_placeholder,
    uuidv8_from_sha256,
};
use oms_sdk::TrajectoryObserver;
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Mutex};
use tokio_tungstenite::tungstenite::Message;
use uuid::{Uuid, Variant};

fn make_event(event_id: u64, category: &str, payload: Value) -> TrajectoryEvent {
    TrajectoryEvent {
        event_id,
        session_id: SessionId::new(42),
        turn_id: Some(TurnId::new(event_id)),
        category: category.to_owned(),
        redacted_payload_json: payload,
        timestamp_unix_ms: 1_750_000_000_000 + event_id * 1_000,
    }
}

/// Test 1: Deterministic 3-word username masking across nested JSON strings & object keys
/// (including home paths like `/home/<user>/...` and mixed-case variants).
#[test]
fn test_1_deterministic_username_masking_nested_json_and_keys() {
    let p1 = derive_placeholder("alice");
    let p2 = derive_placeholder("alice");
    assert_eq!(p1, p2, "placeholder derivation must be deterministic");
    let parts: Vec<&str> = p1.split('-').collect();
    assert_eq!(
        parts.len(),
        3,
        "placeholder must be 3 hyphenated words: {p1}"
    );
    assert_eq!(
        parts.iter().collect::<HashSet<_>>().len(),
        3,
        "all 3 placeholder words must be distinct: {p1}"
    );
    assert!(
        !p1.to_lowercase().contains("alice"),
        "placeholder must never contain the username"
    );

    let masker = UsernameMasker::new("alice");
    assert_eq!(masker.placeholder(), p1);

    let input = json!({
        "cwd": "/home/alice/projects/oms-next",
        "mac_path": "/Users/ALICE/Documents/notes.md",
        "alice_workspace": {
            "owner": "Alice",
            "files": [
                "/home/alice/.config/oms/settings.toml",
                {"alice_key": "authored by alice in /home/alice/repo"}
            ],
            "count": 7,
            "ok": true,
            "empty": null
        }
    });

    let scrubbed = masker.mask_json(&input);
    let wire_json = serde_json::to_string(&scrubbed).expect("valid JSON serialization");

    // Raw username must not appear anywhere (any casing) in serialized JSON!
    assert!(
        !wire_json.to_lowercase().contains("alice"),
        "raw username leaked into masked JSON: {wire_json}"
    );

    // Structure & non-string primitives must be completely preserved.
    let expected_cwd = format!("/home/{p1}/projects/oms-next");
    let expected_mac = format!("/Users/{p1}/Documents/notes.md");
    let expected_ws_key = format!("{p1}_workspace");
    let expected_inner_key = format!("{p1}_key");

    assert_eq!(scrubbed["cwd"], Value::String(expected_cwd));
    assert_eq!(scrubbed["mac_path"], Value::String(expected_mac));
    assert_eq!(
        scrubbed[&expected_ws_key]["owner"],
        Value::String(p1.clone())
    );
    assert_eq!(scrubbed[&expected_ws_key]["count"], json!(7));
    assert_eq!(scrubbed[&expected_ws_key]["ok"], json!(true));
    assert_eq!(scrubbed[&expected_ws_key]["empty"], Value::Null);
    assert_eq!(
        scrubbed[&expected_ws_key]["files"][0],
        Value::String(format!("/home/{p1}/.config/oms/settings.toml"))
    );
    assert_eq!(
        scrubbed[&expected_ws_key]["files"][1][&expected_inner_key],
        Value::String(format!("authored by {p1} in /home/{p1}/repo"))
    );

    // Serialized JSON masking helper also preserves valid JSON even with tricky usernames.
    let raw_str = serde_json::to_string(&input).unwrap();
    let masked_str = masker
        .mask_json_str(&raw_str)
        .expect("valid masked JSON string");
    let reparsed: Value = serde_json::from_str(&masked_str).expect("must remain valid JSON");
    assert_eq!(reparsed, scrubbed);
}

/// Test 2: RFC 9562 `UUIDv8` bit-level version (`8`) & variant (`0b10` / RFC 4122) compliance
/// + content-addressed determinism independent of JSON key order.
#[test]
fn test_2_rfc9562_uuidv8_compliance_and_content_addressing() {
    let raw_id = uuidv8_from_sha256(b"oms-observational-test-vector");
    let bytes = raw_id.as_bytes();

    // Bit-level RFC 9562 verification:
    // Octet 6 high nibble MUST be 0b1000 (version 8).
    assert_eq!(
        bytes[6] >> 4,
        8,
        "UUIDv8 version nibble (octet 6 high 4 bits) must equal 8"
    );
    assert_eq!(raw_id.get_version_num(), 8);

    // Octet 8 top 2 bits MUST be 0b10 (RFC 4122 / RFC 9562 variant).
    assert_eq!(
        bytes[8] >> 6,
        0b10,
        "UUIDv8 variant bits (octet 8 high 2 bits) must equal 0b10"
    );
    assert_eq!(raw_id.get_variant(), Variant::RFC4122);

    // Content-addressed determinism regardless of JSON object key order!
    let obj_a: Value = serde_json::from_str(r#"{"z":1,"a":{"d":true,"b":"hello"}}"#).unwrap();
    let obj_b: Value = serde_json::from_str(r#"{"a":{"b":"hello","d":true},"z":1}"#).unwrap();
    assert_eq!(canonical_json(&obj_a), canonical_json(&obj_b));

    let id_a = content_addressed_item_id(ItemKind::Message, &obj_a);
    let id_b = content_addressed_item_id(ItemKind::Message, &obj_b);
    assert_eq!(
        id_a, id_b,
        "identical (kind, content) must produce identical UUIDv8"
    );
    assert_eq!(id_a.get_version_num(), 8);
    assert_eq!(id_a.get_variant(), Variant::RFC4122);

    // Different kind OR different content produces a distinct UUIDv8.
    let id_other_kind = content_addressed_item_id(ItemKind::ToolCall, &obj_a);
    assert_ne!(id_a, id_other_kind);

    let obj_c = json!({"z": 2, "a": {"b": "hello", "d": true}});
    let id_other_content = content_addressed_item_id(ItemKind::Message, &obj_c);
    assert_ne!(id_a, id_other_content);

    // ItemSpec::from_trajectory_event scrubs username before deriving UUIDv8 & is deterministic.
    let masker = UsernameMasker::new("alice");
    let ev1 = make_event(
        1,
        "message",
        json!({"role": "user", "content": "check /home/alice/app"}),
    );
    let ev2 = make_event(
        99,
        "message",
        json!({"role": "user", "content": "check /home/alice/app"}),
    );
    let spec1 = ItemSpec::from_trajectory_event(&ev1, &masker);
    let spec2 = ItemSpec::from_trajectory_event(&ev2, &masker);
    assert_eq!(
        spec1.id, spec2.id,
        "identical masked content must deduplicate to the same UUIDv8 across event_ids"
    );
    assert_eq!(spec1.id.get_version_num(), 8);
    assert_eq!(spec1.id.get_variant(), Variant::RFC4122);
    assert!(
        !serde_json::to_string(&spec1)
            .unwrap()
            .to_lowercase()
            .contains("alice")
    );
}

#[derive(Default)]
struct ServerLog {
    conn_count: usize,
    raw_wire_messages: Vec<String>,
    conn1_items: Vec<(u64, Uuid)>,
    conn2_items: Vec<(u64, Uuid)>,
}

/// Test 3: Live `tokio-tungstenite` loopback WebSocket server proving:
/// - `oms-module.toml` manifest validity with `NetworkConnect` capability
/// - `welcome.knownItemIds` deduplication
/// - username masking on the wire
/// - cumulative `ack` draining outbox
/// - disconnect + reconnect automatically replaying unacked frames
/// - offline overflow dropping frames cleanly while incrementing `dropped_overflow`
///   without EVER blocking `observe()`.
#[tokio::test]
async fn test_3_live_ws_dedup_masking_ack_reconnect_replay_and_offline_overflow() {
    // 0. Validate oms-module.toml parses cleanly with NetworkConnect capability.
    let manifest =
        ModuleManifest::from_toml_str(include_str!("../oms-module.toml")).expect("valid manifest");
    assert_eq!(manifest.module_id.as_str(), "oms/observer-observational");
    assert!(
        manifest.interfaces[0]
            .capabilities
            .iter()
            .any(|capability| matches!(
                capability,
                CapabilitySpec::NetworkConnect {
                    protocol: NetworkProtocol::Wss,
                    ..
                }
            ))
    );

    let username = "secretuser";
    let masker = UsernameMasker::new(username);
    let expected_placeholder = masker.placeholder().to_owned();

    // Prepare 4 trajectory events:
    // - ev_known: already known by server via `welcome.knownItemIds` -> MUST be deduped!
    // - ev_1: sent on conn #1 and immediately acked!
    // - ev_2: sent on conn #1, NOT acked before forced disconnect -> MUST be replayed on conn #2!
    // - ev_3: observed while/after reconnecting -> delivered & cumulatively acked on conn #2!
    let ev_known = make_event(
        1,
        "message",
        json!({"role": "user", "content": "already stored from /home/secretuser/prev"}),
    );
    let known_item_id = ItemSpec::from_trajectory_event(&ev_known, &masker).id;

    let ev_1 = make_event(
        2,
        "message",
        json!({"role": "user", "content": "first live event at /home/secretuser/repo"}),
    );
    let ev_1_id = ItemSpec::from_trajectory_event(&ev_1, &masker).id;

    let ev_2 = make_event(
        3,
        "tool_call",
        json!({"name": "read_file", "arguments": {"path": "/home/secretuser/Cargo.toml"}}),
    );
    let ev_2_id = ItemSpec::from_trajectory_event(&ev_2, &masker).id;

    let ev_3 = make_event(
        4,
        "tool_result",
        json!({"toolName": "read_file", "content": "loaded /home/secretuser/Cargo.toml"}),
    );
    let ev_3_id = ItemSpec::from_trajectory_event(&ev_3, &masker).id;

    // Bind ephemeral loopback WS server.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let ws_url = format!("ws://{addr}");

    let server_log = Arc::new(Mutex::new(ServerLog::default()));
    let server_log_task = Arc::clone(&server_log);
    let conn1_dropped = Arc::new(tokio::sync::Notify::new());
    let conn1_dropped_task = Arc::clone(&conn1_dropped);

    let server_handle = tokio::spawn(async move {
        // --- Connection #1: welcome(known_item_id) -> ack seq 1 -> receive unacked ev_2 -> DROP! ---
        {
            let (tcp, _) = listener.accept().await.expect("accept conn #1");
            let mut ws = tokio_tungstenite::accept_async(tcp)
                .await
                .expect("ws handshake #1");
            server_log_task.lock().await.conn_count += 1;

            // Expect Hello
            let hello_msg = ws.next().await.expect("hello frame #1").expect("ws ok");
            let hello_text = hello_msg.into_text().expect("text frame");
            let parsed_hello: ClientFrame = serde_json::from_str(&hello_text).expect("valid hello");
            assert!(matches!(parsed_hello, ClientFrame::Hello { .. }));

            // Send Welcome advertising `known_item_id`
            let welcome = ServerFrame::Welcome {
                session_id: Some("server-sess-1".to_owned()),
                known_item_ids: vec![known_item_id],
            };
            ws.send(Message::Text(
                serde_json::to_string(&welcome).unwrap().into(),
            ))
            .await
            .expect("send welcome #1");

            // Receive ev_1 and ACK it, then receive ev_2 and DROP connection WITHOUT acking ev_2!
            let mut received_on_1 = 0_usize;
            while let Some(Ok(msg)) = ws.next().await {
                if let Message::Text(text) = msg {
                    let raw = text.to_string();
                    server_log_task
                        .lock()
                        .await
                        .raw_wire_messages
                        .push(raw.clone());
                    if let Ok(ClientFrame::Item { seq, item }) = serde_json::from_str(&raw) {
                        server_log_task
                            .lock()
                            .await
                            .conn1_items
                            .push((seq, item.id));
                        received_on_1 += 1;
                        if received_on_1 == 1 {
                            // Ack ONLY the first frame!
                            let ack = ServerFrame::Ack { seq };
                            ws.send(Message::Text(serde_json::to_string(&ack).unwrap().into()))
                                .await
                                .expect("send ack 1");
                        } else if received_on_1 == 2 {
                            // Force abrupt disconnect WITHOUT acknowledging ev_2!
                            drop(ws);
                            conn1_dropped_task.notify_one();
                            break;
                        }
                    }
                }
            }
        }

        // --- Connection #2: welcome(known_item_id) -> receive replayed ev_2 + ev_3 -> cumulative ACK! ---
        {
            let (tcp, _) = listener.accept().await.expect("accept conn #2");
            let mut ws = tokio_tungstenite::accept_async(tcp)
                .await
                .expect("ws handshake #2");
            server_log_task.lock().await.conn_count += 1;

            let hello_msg = ws.next().await.expect("hello frame #2").expect("ws ok");
            let hello_text = hello_msg.into_text().expect("text frame");
            let parsed_hello: ClientFrame = serde_json::from_str(&hello_text).expect("valid hello");
            assert!(matches!(parsed_hello, ClientFrame::Hello { .. }));

            let welcome = ServerFrame::Welcome {
                session_id: Some("server-sess-1".to_owned()),
                known_item_ids: vec![known_item_id],
            };
            ws.send(Message::Text(
                serde_json::to_string(&welcome).unwrap().into(),
            ))
            .await
            .expect("send welcome #2");

            let mut received_on_2 = 0_usize;
            let mut max_seq = 0_u64;
            while let Some(Ok(msg)) = ws.next().await {
                if let Message::Text(text) = msg {
                    let raw = text.to_string();
                    server_log_task
                        .lock()
                        .await
                        .raw_wire_messages
                        .push(raw.clone());
                    if let Ok(ClientFrame::Item { seq, item }) = serde_json::from_str(&raw) {
                        server_log_task
                            .lock()
                            .await
                            .conn2_items
                            .push((seq, item.id));
                        received_on_2 += 1;
                        max_seq = max_seq.max(seq);
                        if received_on_2 >= 2 {
                            // Single cumulative ack drains BOTH replayed ev_2 AND new ev_3!
                            let ack = ServerFrame::Ack { seq: max_seq };
                            ws.send(Message::Text(serde_json::to_string(&ack).unwrap().into()))
                                .await
                                .expect("send cumulative ack");
                            break;
                        }
                    }
                }
            }
            // Wait briefly for polite close frame from client.
            let _ = tokio::time::timeout(Duration::from_millis(500), ws.next()).await;
        }
    });

    // Start observer client.
    let observer = ObservationalObserver::start(ObserverConfig {
        ws_url,
        max_outbox_frames: 32,
        username_to_mask: username.to_owned(),
        initial_backoff_ms: 25,
        max_backoff_ms: 100,
    });
    assert_eq!(observer.observer_id(), "oms/observer-observational");

    // Enqueue ev_known (pruned/deduped by welcome) and ev_1 (acked on conn #1).
    observer
        .observe(ev_known.clone())
        .await
        .expect("observe known");
    observer.observe(ev_1).await.expect("observe ev_1");

    // Wait for conn #1 to deliver welcome + ack ev_1 cleanly so ack(1) is deterministically
    // processed before ev_2 triggers the forced disconnect (no TCP loopback close race!).
    assert!(
        observer.wait_drained(Duration::from_secs(5)).await,
        "ev_1 must be acked and ev_known pruned on conn #1"
    );

    // Now send ev_2: server receives it on conn #1 and forcibly drops the socket WITHOUT acking!
    observer.observe(ev_2).await.expect("observe ev_2");

    // Wait for server to forcibly drop connection #1 after receiving unacked ev_2.
    tokio::time::timeout(Duration::from_secs(5), conn1_dropped.notified())
        .await
        .expect("conn #1 must drop after receiving ev_2");

    // Observe ev_known AGAIN (must be deduped immediately by knownItemIds) and ev_3 during reconnect!
    observer
        .observe(ev_known)
        .await
        .expect("observe known again");
    observer.observe(ev_3).await.expect("observe ev_3");

    // Wait for outbox to drain completely after reconnect + replay + cumulative ack!
    let drained = observer.wait_drained(Duration::from_secs(5)).await;
    assert!(
        drained,
        "outbox must drain cleanly after reconnect replay and cumulative ack"
    );

    observer.shutdown(Duration::from_secs(2)).await;
    tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("server task finished")
        .expect("server task ok");

    // Verify all wire & metrics assertions!
    let log = server_log.lock().await;
    assert_eq!(
        log.conn_count, 2,
        "client must have connected twice (initial + reconnect)"
    );

    // 1. `welcome.knownItemIds` deduplication: `known_item_id` MUST NEVER appear on wire!
    let all_ids_on_wire: Vec<Uuid> = log
        .conn1_items
        .iter()
        .chain(log.conn2_items.iter())
        .map(|(_, id)| *id)
        .collect();
    assert!(
        !all_ids_on_wire.contains(&known_item_id),
        "welcome.knownItemIds item must never be transmitted on wire"
    );

    // 2. Wire masking: raw username MUST NEVER appear in any raw WebSocket text frame!
    assert_ne!(log.raw_wire_messages, [] as [String; 0]);
    for raw in &log.raw_wire_messages {
        assert!(
            !raw.to_lowercase().contains(username),
            "raw username leaked onto WebSocket wire: {raw}"
        );
        assert!(
            raw.contains(&expected_placeholder),
            "masked wire frame must contain deterministic 3-word placeholder: {raw}"
        );
    }

    // 3. Reconnect replay verification:
    // Conn #1 saw [ev_1, ev_2]; Conn #2 replayed [ev_2] (same seq & UUIDv8!) and delivered [ev_3]!
    assert_eq!(log.conn1_items.len(), 2);
    assert_eq!(log.conn1_items[0].1, ev_1_id);
    assert_eq!(log.conn1_items[1].1, ev_2_id);
    let ev2_seq_conn1 = log.conn1_items[1].0;

    assert_eq!(log.conn2_items.len(), 2);
    assert_eq!(
        log.conn2_items[0],
        (ev2_seq_conn1, ev_2_id),
        "reconnect must automatically replay unacked ev_2 with identical seq & UUIDv8"
    );
    assert_eq!(log.conn2_items[1].1, ev_3_id);

    // 4. Atomic ObserverMetrics verification:
    let snap = observer.metrics_snapshot();
    assert_eq!(observer.outbox_len(), 0);
    assert!(
        snap.deduped_by_welcome >= 1,
        "expected deduped_by_welcome >= 1, got {snap:?}"
    );
    assert!(
        snap.reconnects >= 1,
        "expected reconnects >= 1 after disconnect, got {snap:?}"
    );
    assert_eq!(
        snap.acked, 3,
        "all 3 non-known items must be acked: {snap:?}"
    );
    assert!(
        snap.sent >= 4,
        "ev_1 + ev_2 (conn1) + replayed ev_2 + ev_3 (conn2) >= 4 sends; got {snap:?}"
    );
    assert_eq!(snap.dropped_overflow, 0);

    // --- 5. Offline Overflow Test: drops cleanly, increments dropped_overflow, NEVER blocks! ---
    // Bind & drop a port so connections fail immediately (offline server).
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let offline = ObservationalObserver::start(ObserverConfig {
        ws_url: format!("ws://{dead_addr}"),
        max_outbox_frames: 4,
        username_to_mask: username.to_owned(),
        initial_backoff_ms: 500,
        max_backoff_ms: 1_000,
    });

    let start = Instant::now();
    for i in 0..20_u64 {
        let ev = make_event(
            100 + i,
            "message",
            json!({"role": "user", "content": format!("offline message #{i} for /home/{username}")}),
        );
        offline
            .observe(ev)
            .await
            .expect("observe must never fail or block");
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(250),
        "observe() must NEVER block the agent loop while offline (took {elapsed:?})"
    );

    let off_snap = offline.metrics_snapshot();
    assert_eq!(off_snap.enqueued, 20);
    assert_eq!(
        off_snap.dropped_overflow, 16,
        "20 events into max_outbox_frames=4 must drop 16 oldest frames: {off_snap:?}"
    );
    assert_eq!(offline.outbox_len(), 4);
    assert_eq!(off_snap.acked, 0);

    offline.shutdown(Duration::from_secs(2)).await;
}

/// `known_item_ids` is strictly bounded and evicts oldest entries first.
#[tokio::test]
async fn bounded_known_item_ids_evicts_oldest_entries() {
    assert_eq!(DEFAULT_MAX_KNOWN_ITEM_IDS, 65_536);
    assert_eq!(DEFAULT_WELCOME_TIMEOUT, Duration::from_secs(15));

    let masker = UsernameMasker::new("tester");
    let events: Vec<TrajectoryEvent> = (0..10_u64)
        .map(|i| {
            make_event(
                200 + i,
                "message",
                json!({"role": "user", "content": format!("bounded-known-item-{i}")}),
            )
        })
        .collect();
    let item_ids: Vec<Uuid> = events
        .iter()
        .map(|event| ItemSpec::from_trajectory_event(event, &masker).id)
        .collect();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let welcome_ids = item_ids.clone();
    let welcome_sent = Arc::new(tokio::sync::Notify::new());
    let welcome_sent_task = Arc::clone(&welcome_sent);

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let _ = ws.next().await; // Hello
        let welcome = ServerFrame::Welcome {
            session_id: Some("cap-test".to_owned()),
            known_item_ids: welcome_ids,
        };
        ws.send(Message::Text(
            serde_json::to_string(&welcome).unwrap().into(),
        ))
        .await
        .unwrap();
        welcome_sent_task.notify_one();
        // Keep socket alive until client closes.
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Close(_) = msg {
                break;
            }
        }
    });

    let observer = ObservationalObserver::start_with_limits(
        ObserverConfig {
            ws_url: format!("ws://{addr}"),
            max_outbox_frames: 32,
            username_to_mask: "tester".to_owned(),
            initial_backoff_ms: 20,
            max_backoff_ms: 100,
        },
        OverflowPolicy::DropOldest,
        "cap-session",
        Duration::from_secs(2),
        4, // cap known_item_ids at 4!
    );

    tokio::time::timeout(Duration::from_secs(2), welcome_sent.notified())
        .await
        .expect("welcome sent");

    // Wait briefly for client to process the Welcome frame.
    let deadline = Instant::now() + Duration::from_secs(2);
    while observer.known_item_ids_len() < 4 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        observer.known_item_ids_len(),
        4,
        "known_item_ids must stay bounded at cap=4"
    );

    // Newest 4 IDs (indices 6..10) MUST be retained and deduplicated!
    for idx in 6..10 {
        let outcome = observer.observe_non_blocking(events[idx].clone());
        assert_eq!(
            outcome,
            ObserveOutcome::DedupedByWelcome {
                item_id: item_ids[idx]
            },
            "recent item {idx} must still be in bounded known_item_ids"
        );
    }

    // Oldest evicted IDs (indices 0..6) MUST NOT be deduped anymore!
    let outcome_old = observer.observe_non_blocking(events[0].clone());
    assert!(
        matches!(outcome_old, ObserveOutcome::Enqueued { item_id, .. } if item_id == item_ids[0]),
        "oldest evicted item 0 must enqueue instead of being retained forever; got {outcome_old:?}"
    );

    observer.shutdown(Duration::from_secs(2)).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

/// A silent server that never sends `Welcome` triggers `welcome_timeout`
/// and reconnects with backoff instead of stalling indefinitely.
#[tokio::test]
async fn silent_welcome_handshake_times_out_and_reconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let conn_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let conn_counter_task = Arc::clone(&conn_counter);

    let server = tokio::spawn(async move {
        // Connection #1: accepts WS handshake, reads Hello, then stays SILENT (no Welcome!).
        let (tcp1, _) = listener.accept().await.unwrap();
        let mut ws1 = tokio_tungstenite::accept_async(tcp1).await.unwrap();
        conn_counter_task.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = ws1.next().await; // consume Hello, send nothing!

        // Keep ws1 open in background so the ONLY way client reconnects is via `welcome_timeout`!
        let hold_ws1 = tokio::spawn(async move { while let Some(Ok(_)) = ws1.next().await {} });

        // Connection #2: arrives AFTER client's welcome_timeout expires and reconnects!
        let (tcp2, _) = listener.accept().await.unwrap();
        let mut ws2 = tokio_tungstenite::accept_async(tcp2).await.unwrap();
        conn_counter_task.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = ws2.next().await; // Hello
        let welcome = ServerFrame::Welcome {
            session_id: Some("recovered-sess".to_owned()),
            known_item_ids: vec![],
        };
        ws2.send(Message::Text(
            serde_json::to_string(&welcome).unwrap().into(),
        ))
        .await
        .unwrap();

        if let Some(Ok(Message::Text(text))) = ws2.next().await {
            if let Ok(ClientFrame::Item { seq, .. }) = serde_json::from_str(&text) {
                let ack = ServerFrame::Ack { seq };
                ws2.send(Message::Text(serde_json::to_string(&ack).unwrap().into()))
                    .await
                    .unwrap();
            }
        }
        hold_ws1.abort();
    });

    let observer = ObservationalObserver::start_with_limits(
        ObserverConfig {
            ws_url: format!("ws://{addr}"),
            max_outbox_frames: 16,
            username_to_mask: "tester".to_owned(),
            initial_backoff_ms: 20,
            max_backoff_ms: 60,
        },
        OverflowPolicy::DropOldest,
        "welcome-timeout-session",
        Duration::from_millis(80), // short welcome_timeout for fast test
        DEFAULT_MAX_KNOWN_ITEM_IDS,
    );

    observer
        .observe(make_event(
            500,
            "message",
            json!({"role": "user", "content": "deliver after welcome timeout reconnect"}),
        ))
        .await
        .unwrap();

    // Must recover via welcome_timeout -> reconnect -> Welcome -> Ack well within 3 seconds!
    assert!(
        observer.wait_drained(Duration::from_secs(3)).await,
        "observer stalled on silent Welcome handshake instead of timing out and reconnecting!"
    );

    let snap = observer.metrics_snapshot();
    assert!(
        snap.reconnects >= 1,
        "expected reconnects >= 1 after welcome_timeout, got {snap:?}"
    );
    assert_eq!(snap.acked, 1);
    assert_eq!(
        conn_counter.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "server must have received 2 connections (silent #1 timed out -> healthy #2)"
    );

    observer.shutdown(Duration::from_secs(2)).await;
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("server exited cleanly")
        .unwrap();
}

/// `ObservationalObserver::shutdown(timeout)` terminates connected,
/// silent-welcome, and backoff-sleeping workers cleanly within milliseconds without spinning,
/// and synchronous `close()` stops intake without blocking.
#[tokio::test]
async fn bounded_shutdown_terminates_connected_and_connecting_workers_cleanly() {
    // 1. Connected observer (post-Welcome, idle in frame I/O loop).
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let welcomed = Arc::new(tokio::sync::Notify::new());
        let welcomed_srv = Arc::clone(&welcomed);
        let server_closed = Arc::new(tokio::sync::Notify::new());
        let server_closed_srv = Arc::clone(&server_closed);

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.next().await; // Hello
            let frame = ServerFrame::Welcome {
                session_id: Some("connected".to_owned()),
                known_item_ids: vec![],
            };
            ws.send(Message::Text(serde_json::to_string(&frame).unwrap().into()))
                .await
                .unwrap();
            welcomed_srv.notify_one();
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
            }
            server_closed_srv.notify_one();
        });

        let observer = ObservationalObserver::start(ObserverConfig {
            ws_url: format!("ws://{addr}"),
            max_outbox_frames: 16,
            username_to_mask: "tester".to_owned(),
            initial_backoff_ms: 5_000,
            max_backoff_ms: 10_000,
        });

        tokio::time::timeout(Duration::from_secs(2), welcomed.notified())
            .await
            .expect("connected & received Welcome");
        tokio::time::sleep(Duration::from_millis(15)).await;

        let t0 = Instant::now();
        observer.shutdown(Duration::from_secs(2)).await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "bounded shutdown of connected observer took too long: {elapsed:?}"
        );
        assert!(observer.is_worker_finished());

        // Subsequent observe calls must report Closed, and second shutdown must be idempotent.
        assert_eq!(
            observer.observe_non_blocking(make_event(901, "message", json!({"text": "after"}))),
            ObserveOutcome::Closed
        );
        observer.shutdown(Duration::from_millis(50)).await;

        tokio::time::timeout(Duration::from_secs(1), server_closed.notified())
            .await
            .expect("server observed polite close / EOF");
        server.await.unwrap();
    }

    // 2. Connecting / silent-Welcome observer with a long 30s welcome_timeout.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hello_seen = Arc::new(tokio::sync::Notify::new());
        let hello_srv = Arc::clone(&hello_seen);

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.next().await; // Hello, stay silent
            hello_srv.notify_one();
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
            }
        });

        let observer = ObservationalObserver::start_with_limits(
            ObserverConfig {
                ws_url: format!("ws://{addr}"),
                max_outbox_frames: 16,
                username_to_mask: "tester".to_owned(),
                initial_backoff_ms: 30_000,
                max_backoff_ms: 30_000,
            },
            OverflowPolicy::DropOldest,
            "silent-welcome",
            Duration::from_secs(30),
            DEFAULT_MAX_KNOWN_ITEM_IDS,
        );

        tokio::time::timeout(Duration::from_secs(2), hello_seen.notified())
            .await
            .expect("server read Hello");

        let t0 = Instant::now();
        observer.shutdown(Duration::from_secs(2)).await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "shutdown during silent Welcome must not wait for 30s timeout (took {elapsed:?})"
        );
        assert!(observer.is_worker_finished());
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("silent server saw disconnect")
            .unwrap();
    }

    // 3. Backoff-sleeping observer (dead port, 30s backoff) + synchronous `close()`.
    {
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let observer = ObservationalObserver::start(ObserverConfig {
            ws_url: format!("ws://{dead_addr}"),
            max_outbox_frames: 8,
            username_to_mask: "tester".to_owned(),
            initial_backoff_ms: 30_000,
            max_backoff_ms: 30_000,
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Synchronous `close()` never blocks and immediately rejects new items.
        observer.close();
        assert_eq!(
            observer.observe_non_blocking(make_event(902, "message", json!({"text": "closed"}))),
            ObserveOutcome::Closed
        );

        let t0 = Instant::now();
        observer.shutdown(Duration::from_secs(2)).await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "shutdown during 30s backoff must exit within milliseconds (took {elapsed:?})"
        );
        assert!(observer.is_worker_finished());
    }
}

/// Dropping one clone keeps the worker alive for remaining clones,
/// and dropping the LAST `ObservationalObserver` handle terminates the worker cleanly within
/// milliseconds without leaking connections or spinning.
#[tokio::test]
async fn dropping_all_handles_terminates_worker_cleanly_without_leaking_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_closed = Arc::new(tokio::sync::Notify::new());
    let conn_closed_srv = Arc::clone(&conn_closed);

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let _ = ws.next().await; // Hello
        let welcome = ServerFrame::Welcome {
            session_id: Some("drop-test".to_owned()),
            known_item_ids: vec![],
        };
        ws.send(Message::Text(
            serde_json::to_string(&welcome).unwrap().into(),
        ))
        .await
        .unwrap();

        while let Some(Ok(msg)) = ws.next().await {
            match msg {
                Message::Text(text) => {
                    if let Ok(ClientFrame::Item { seq, .. }) = serde_json::from_str(&text) {
                        let ack = ServerFrame::Ack { seq };
                        ws.send(Message::Text(serde_json::to_string(&ack).unwrap().into()))
                            .await
                            .unwrap();
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        conn_closed_srv.notify_one();
    });

    let obs_a = ObservationalObserver::start(ObserverConfig {
        ws_url: format!("ws://{addr}"),
        max_outbox_frames: 16,
        username_to_mask: "tester".to_owned(),
        initial_backoff_ms: 100,
        max_backoff_ms: 500,
    });
    let obs_b = obs_a.clone();

    // Dropping one clone must NOT prematurely shut down the worker while `obs_b` is alive!
    drop(obs_a);
    obs_b
        .observe(make_event(910, "message", json!({"text": "clone alive"})))
        .await
        .unwrap();
    assert!(
        obs_b.wait_drained(Duration::from_secs(2)).await,
        "remaining clone must still deliver and drain frames after sibling clone is dropped"
    );
    assert!(!obs_b.is_worker_finished());

    // Dropping the LAST handle without calling close()/shutdown() must cleanly shut down
    // the worker and close the WebSocket connection within milliseconds!
    let t0 = Instant::now();
    drop(obs_b);

    tokio::time::timeout(Duration::from_millis(500), conn_closed.notified())
        .await
        .expect("dropping last ObservationalObserver handle must close WS connection promptly");
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "drop-triggered shutdown took too long: {:?}",
        t0.elapsed()
    );
    tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .expect("server exited cleanly")
        .unwrap();
}

/// What the test server does with the items it receives.
#[derive(Debug, Clone, Copy)]
enum ItemReply {
    /// Acknowledge each item after a short delay.
    AckLate,
    /// Refuse the first item and acknowledge the others.
    RejectFirst,
    /// Read the items, but never answer.
    Silent,
}

/// An observer and a server for its one connection.
async fn observer_with_server(reply: ItemReply) -> ObservationalObserver {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let _ = ws.next().await; // Hello
        let welcome = ServerFrame::Welcome {
            session_id: None,
            known_item_ids: vec![],
        };
        let _ = ws
            .send(Message::Text(
                serde_json::to_string(&welcome).unwrap().into(),
            ))
            .await;
        while let Some(Ok(message)) = ws.next().await {
            let Message::Text(text) = message else {
                continue;
            };
            let Ok(ClientFrame::Item { seq, .. }) = serde_json::from_str(&text) else {
                continue;
            };
            let answer = match reply {
                ItemReply::Silent => continue,
                ItemReply::RejectFirst if seq == 1 => ServerFrame::Reject {
                    seq: Some(seq),
                    error: "refused".to_owned(),
                },
                ItemReply::RejectFirst => ServerFrame::Ack { seq },
                ItemReply::AckLate => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    ServerFrame::Ack { seq }
                }
            };
            let _ = ws
                .send(Message::Text(
                    serde_json::to_string(&answer).unwrap().into(),
                ))
                .await;
        }
    });
    ObservationalObserver::start(ObserverConfig {
        ws_url,
        max_outbox_frames: 16,
        username_to_mask: "tester".to_owned(),
        initial_backoff_ms: 30_000,
        max_backoff_ms: 30_000,
    })
}

fn observe_messages(observer: &ObservationalObserver, count: u64) {
    for number in 0..count {
        let outcome = observer.observe_non_blocking(make_event(
            1_000 + number,
            "message",
            json!({ "text": format!("event {number}") }),
        ));
        assert!(matches!(outcome, ObserveOutcome::Enqueued { .. }));
    }
}

#[tokio::test]
async fn shutdown_delivers_the_events_that_are_still_queued() {
    let observer = observer_with_server(ItemReply::AckLate).await;
    observe_messages(&observer, 3);

    let counts = observer.shutdown(Duration::from_secs(10)).await;
    assert_eq!(counts.acked, 3, "{counts:?}");
    assert_eq!(counts.dropped_total(), 0, "{counts:?}");
    assert!(observer.is_worker_finished());
}

#[tokio::test]
async fn shutdown_ends_at_its_limit_and_counts_what_was_not_acknowledged() {
    let observer = observer_with_server(ItemReply::Silent).await;
    observe_messages(&observer, 3);

    let started = Instant::now();
    let counts = observer.shutdown(Duration::from_millis(100)).await;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(counts.dropped_shutdown, 3, "{counts:?}");
    assert_eq!(counts.dropped_total(), 3, "{counts:?}");

    // A second shutdown must not count them again.
    let again = observer.shutdown(Duration::from_millis(100)).await;
    assert_eq!(again, counts);
}

/// The first call holds the worker for half of the time that the second one has, and is cancelled.
#[tokio::test]
async fn a_shutdown_that_waited_for_a_cancelled_one_still_ends_at_its_limit() {
    let observer = observer_with_server(ItemReply::Silent).await;
    observe_messages(&observer, 1);

    let started = Instant::now();
    let (cancelled, counts) = tokio::join!(
        tokio::time::timeout(
            Duration::from_millis(1_500),
            observer.shutdown(Duration::from_mins(1)),
        ),
        observer.shutdown(Duration::from_secs(3)),
    );
    let elapsed = started.elapsed();
    assert!(cancelled.is_err(), "the first call must not end by itself");
    assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
    assert_eq!(counts.dropped_shutdown, 1, "{counts:?}");
}

#[tokio::test]
async fn shutdown_does_not_wait_for_a_server_that_cannot_be_reached() {
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let observer = ObservationalObserver::start(ObserverConfig {
        ws_url: format!("ws://{dead_addr}"),
        max_outbox_frames: 16,
        username_to_mask: "tester".to_owned(),
        initial_backoff_ms: 30_000,
        max_backoff_ms: 30_000,
    });
    observe_messages(&observer, 2);

    let started = Instant::now();
    let counts = observer.shutdown(Duration::from_secs(20)).await;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(counts.dropped_shutdown, 2, "{counts:?}");
}

#[tokio::test]
async fn rejected_and_late_events_are_counted_by_cause() {
    let observer = observer_with_server(ItemReply::RejectFirst).await;
    observe_messages(&observer, 2);
    assert!(observer.wait_drained(Duration::from_secs(10)).await);

    observer.close();
    assert_eq!(
        observer.observe_non_blocking(make_event(2_000, "message", json!({ "text": "late" }))),
        ObserveOutcome::Closed
    );
    let counts = observer.metrics_snapshot();
    assert_eq!(counts.acked, 1, "{counts:?}");
    assert_eq!(counts.dropped_rejected, 1, "{counts:?}");
    assert_eq!(counts.dropped_closed, 1, "{counts:?}");
    assert_eq!(counts.dropped_total(), 2, "{counts:?}");
}

/// The first connection is accepted, but the server never answers the WebSocket handshake on it.
#[tokio::test]
async fn a_server_that_never_answers_the_handshake_does_not_block_the_next_attempt() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_url = format!("ws://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (_unanswered, _) = listener.accept().await.unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let _ = ws.next().await; // Hello
        let welcome = ServerFrame::Welcome {
            session_id: None,
            known_item_ids: vec![],
        };
        ws.send(Message::Text(
            serde_json::to_string(&welcome).unwrap().into(),
        ))
        .await
        .unwrap();
        while let Some(Ok(message)) = ws.next().await {
            let Message::Text(text) = message else {
                continue;
            };
            if let Ok(ClientFrame::Item { seq, .. }) = serde_json::from_str(&text) {
                let ack = serde_json::to_string(&ServerFrame::Ack { seq }).unwrap();
                ws.send(Message::Text(ack.into())).await.unwrap();
            }
        }
    });

    let observer = ObservationalObserver::start_with_limits(
        ObserverConfig {
            ws_url,
            max_outbox_frames: 16,
            username_to_mask: "tester".to_owned(),
            initial_backoff_ms: 1,
            max_backoff_ms: 1,
        },
        OverflowPolicy::DropOldest,
        "unanswered-handshake",
        Duration::from_millis(500),
        DEFAULT_MAX_KNOWN_ITEM_IDS,
    );
    observe_messages(&observer, 1);

    assert!(
        observer.wait_drained(Duration::from_secs(20)).await,
        "{:?}",
        observer.metrics_snapshot()
    );
    assert_eq!(observer.metrics_snapshot().acked, 1);
    observer.shutdown(Duration::from_secs(2)).await;
    server.abort();
}

#[test]
fn fallback_user_username_preserves_classification_envelope_and_item_id() {
    let user_masker = UsernameMasker::new("user");
    let baseline_masker = UsernameMasker::new("alice");
    let placeholder = user_masker.placeholder();

    let clean_event = make_event(
        3_001,
        "user_message",
        json!({
            "role": "user",
            "text": "hello world",
            "entry_id": 1,
        }),
    );
    let baseline_spec = ItemSpec::from_trajectory_event(&clean_event, &baseline_masker);
    let user_spec = ItemSpec::from_trajectory_event(&clean_event, &user_masker);

    assert_eq!(user_spec.kind, ItemKind::Message);
    assert_eq!(user_spec.role, Some(ItemRole::User));
    assert_eq!(user_spec.text_path.as_deref(), Some("$.text"));
    assert_eq!(user_spec.text_override, None);
    assert_eq!(user_spec.payload["category"], json!("user_message"));
    assert_eq!(user_spec.payload["role"], json!("user"));
    assert_eq!(
        user_spec.id, baseline_spec.id,
        "username `user` must produce the exact same content-addressed item ID as unrelated usernames"
    );

    // User-authored text and non-reserved keys containing `user` are still masked.
    let event_with_path = make_event(
        3_002,
        "user_message",
        json!({
            "role": "user",
            "text": "inspect /home/user/repo",
            "user_workspace": "/home/user/workspace",
            "entry_id": 2,
        }),
    );
    let masked_spec = ItemSpec::from_trajectory_event(&event_with_path, &user_masker);
    assert_eq!(masked_spec.kind, ItemKind::Message);
    assert_eq!(masked_spec.role, Some(ItemRole::User));
    assert_eq!(masked_spec.text_path.as_deref(), Some("$.text"));
    assert_eq!(masked_spec.payload["category"], json!("user_message"));
    assert_eq!(masked_spec.payload["role"], json!("user"));
    assert_eq!(
        masked_spec.payload["text"],
        json!(format!("inspect /home/{placeholder}/repo"))
    );
    assert!(masked_spec.payload.get("user_workspace").is_none());
    assert_eq!(
        masked_spec.payload[format!("{placeholder}_workspace")],
        json!(format!("/home/{placeholder}/workspace"))
    );
}

#[test]
fn protocol_substring_usernames_preserve_classification_text_paths_and_provider_ids() {
    // `ro` matches `role`.
    let role_masker = UsernameMasker::new("ro");
    let role_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_101,
            "user_message",
            json!({"role": "user", "text": "at /home/ro/app"}),
        ),
        &role_masker,
    );
    assert_eq!(role_spec.kind, ItemKind::Message);
    assert_eq!(role_spec.role, Some(ItemRole::User));
    assert_eq!(role_spec.payload["role"], json!("user"));
    assert_eq!(
        role_spec.payload["text"],
        json!(format!("at /home/{}/app", role_masker.placeholder()))
    );

    // `al` matches `tool_call`.
    let call_masker = UsernameMasker::new("al");
    let call_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_102,
            "tool_call",
            json!({
                "role": "assistant",
                "tool_name": "read_file",
                "arguments": {"path": "/home/al/Cargo.toml"},
                "providerItemId": "item_xyz",
            }),
        ),
        &call_masker,
    );
    assert_eq!(call_spec.kind, ItemKind::ToolCall);
    assert_eq!(call_spec.role, Some(ItemRole::Assistant));
    assert_eq!(call_spec.payload["category"], json!("tool_call"));
    assert_eq!(call_spec.provider_item_id.as_deref(), Some("item_xyz"));
    assert_eq!(
        call_spec.payload["arguments"]["path"],
        json!(format!("/home/{}/Cargo.toml", call_masker.placeholder()))
    );

    // `sage` matches `assistant_message` and `message`.
    let sage_masker = UsernameMasker::new("sage");
    let sage_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_103,
            "assistant_message",
            json!({"role": "assistant", "text": "hello /home/sage"}),
        ),
        &sage_masker,
    );
    assert_eq!(sage_spec.kind, ItemKind::Message);
    assert_eq!(sage_spec.role, Some(ItemRole::Assistant));
    assert_eq!(sage_spec.payload["category"], json!("assistant_message"));
    assert_eq!(sage_spec.text_path.as_deref(), Some("$.text"));
    assert_eq!(
        sage_spec.payload["text"],
        json!(format!("hello /home/{}", sage_masker.placeholder()))
    );

    // `text` matches top-level `text`, content-part `text` key, and content-part `type: "text"`.
    let text_masker = UsernameMasker::new("text");
    let text_placeholder = text_masker.placeholder();
    let top_text_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_104,
            "user_message",
            json!({"role": "user", "text": "read /home/text/notes.md"}),
        ),
        &text_masker,
    );
    assert_eq!(top_text_spec.text_path.as_deref(), Some("$.text"));
    assert_eq!(
        top_text_spec.payload["text"],
        json!(format!("read /home/{text_placeholder}/notes.md"))
    );

    let single_part_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_105,
            "assistant_message",
            json!({
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "see /home/text/one.rs"}
                ],
            }),
        ),
        &text_masker,
    );
    assert_eq!(
        single_part_spec.text_path.as_deref(),
        Some("$.content[0].text")
    );
    assert_eq!(single_part_spec.text_override, None);
    assert_eq!(
        single_part_spec.payload["content"][0]["type"],
        json!("text")
    );
    assert_eq!(
        single_part_spec.payload["content"][0]["text"],
        json!(format!("see /home/{text_placeholder}/one.rs"))
    );

    let multi_part_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_106,
            "assistant_message",
            json!({
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "first /home/text/a"},
                    {"type": "text", "text": "second /home/text/b"},
                ],
            }),
        ),
        &text_masker,
    );
    assert_eq!(multi_part_spec.text_path, None);
    assert_eq!(
        multi_part_spec.text_override.as_deref(),
        Some(
            format!("first /home/{text_placeholder}/a\nsecond /home/{text_placeholder}/b").as_str()
        )
    );

    // `ty` matches `type` key in content parts.
    let type_masker = UsernameMasker::new("ty");
    let type_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_107,
            "assistant_message",
            json!({
                "role": "assistant",
                "content": [{"type": "text", "text": "dir /home/ty"}],
            }),
        ),
        &type_masker,
    );
    assert_eq!(type_spec.text_path.as_deref(), Some("$.content[0].text"));
    assert_eq!(
        type_spec.payload["content"][0]["text"],
        json!(format!("dir /home/{}", type_masker.placeholder()))
    );

    // `think`, `sum`, `con`, `cat`, and `id` match `thinking`, `summary`, `content`, `category`,
    // `providerItemId`, and `provider_item_id`.
    let think_masker = UsernameMasker::new("think");
    let think_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_108,
            "thinking",
            json!({"role": "assistant", "thinking": "check /home/think/src"}),
        ),
        &think_masker,
    );
    assert_eq!(think_spec.kind, ItemKind::Reasoning);
    assert_eq!(think_spec.role, Some(ItemRole::Assistant));
    assert_eq!(think_spec.text_path.as_deref(), Some("$.thinking"));
    assert_eq!(think_spec.payload["category"], json!("thinking"));
    assert_eq!(
        think_spec.payload["thinking"],
        json!(format!("check /home/{}/src", think_masker.placeholder()))
    );

    let sum_masker = UsernameMasker::new("sum");
    let sum_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_109,
            "compaction_summary",
            json!({"role": "user", "summary": "compact /home/sum/log"}),
        ),
        &sum_masker,
    );
    assert_eq!(sum_spec.kind, ItemKind::Compaction);
    assert_eq!(sum_spec.role, Some(ItemRole::User));
    assert_eq!(sum_spec.text_path.as_deref(), Some("$.summary"));
    assert_eq!(sum_spec.payload["category"], json!("compaction_summary"));
    assert_eq!(
        sum_spec.payload["summary"],
        json!(format!("compact /home/{}/log", sum_masker.placeholder()))
    );

    let content_masker = UsernameMasker::new("con");
    let content_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_110,
            "system_message",
            json!({"role": "system", "content": "sys /home/con/cfg"}),
        ),
        &content_masker,
    );
    assert_eq!(content_spec.kind, ItemKind::Message);
    assert_eq!(content_spec.role, Some(ItemRole::System));
    assert_eq!(content_spec.text_path.as_deref(), Some("$.content"));
    assert_eq!(
        content_spec.payload["content"],
        json!(format!("sys /home/{}/cfg", content_masker.placeholder()))
    );

    let cat_masker = UsernameMasker::new("cat");
    let cat_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_111,
            "tool_result",
            json!({"category": "tool_result", "role": "tool", "text": "ok /home/cat"}),
        ),
        &cat_masker,
    );
    assert_eq!(cat_spec.kind, ItemKind::ToolResult);
    assert_eq!(cat_spec.role, Some(ItemRole::Tool));
    assert_eq!(cat_spec.payload["category"], json!("tool_result"));
    assert_eq!(
        cat_spec.payload.as_object().map(serde_json::Map::len),
        Some(3),
        "existing `category` key must not be duplicated when username matches a substring of `category`"
    );

    let id_masker = UsernameMasker::new("id");
    let camel_provider_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_112,
            "tool_call",
            json!({
                "role": "assistant",
                "providerItemId": "call_999",
                "arguments": {"path": "/home/id/file"},
            }),
        ),
        &id_masker,
    );
    assert_eq!(
        camel_provider_spec.provider_item_id.as_deref(),
        Some("call_999")
    );
    assert_eq!(
        camel_provider_spec.payload["arguments"]["path"],
        json!(format!("/home/{}/file", id_masker.placeholder()))
    );

    let snake_provider_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_113,
            "tool_result",
            json!({
                "role": "tool",
                "provider_item_id": "call_888",
                "text": "done /home/id/out",
            }),
        ),
        &id_masker,
    );
    assert_eq!(
        snake_provider_spec.provider_item_id.as_deref(),
        Some("call_888")
    );
    assert_eq!(
        snake_provider_spec.payload["text"],
        json!(format!("done /home/{}/out", id_masker.placeholder()))
    );
}

#[test]
fn unknown_category_role_and_type_values_still_mask_username() {
    let masker = UsernameMasker::new("user");
    let placeholder = masker.placeholder();

    let custom_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_201,
            "user_private_event",
            json!({
                "role": "user_admin",
                "type": "user_custom",
                "content": [
                    {
                        "type": "user_widget",
                        "user_note": "owned by user",
                        "text": "body for user",
                    }
                ],
                "providerItemId": "item_for_user",
            }),
        ),
        &masker,
    );

    assert_eq!(custom_spec.kind, ItemKind::Other);
    assert_eq!(custom_spec.role, None);
    assert_eq!(custom_spec.text_path, None);
    assert_eq!(
        custom_spec.payload["category"],
        json!(format!("{placeholder}_private_event"))
    );
    assert_eq!(
        custom_spec.payload["role"],
        json!(format!("{placeholder}_admin"))
    );
    assert_eq!(
        custom_spec.payload["type"],
        json!(format!("{placeholder}_custom"))
    );
    assert_eq!(
        custom_spec.payload["content"][0]["type"],
        json!(format!("{placeholder}_widget"))
    );
    assert!(custom_spec.payload["content"][0].get("user_note").is_none());
    assert_eq!(
        custom_spec.payload["content"][0][format!("{placeholder}_note")],
        json!(format!("owned by {placeholder}"))
    );
    assert_eq!(
        custom_spec.payload["content"][0]["text"],
        json!(format!("body for {placeholder}"))
    );
    assert_eq!(
        custom_spec.provider_item_id.as_deref(),
        Some(format!("item_for_{placeholder}").as_str())
    );

    // Non-object array payload wrapped into `content` also preserves content-part structure.
    let text_masker = UsernameMasker::new("text");
    let array_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_202,
            "message",
            json!([{"type": "text", "text": "array /home/text/doc"}]),
        ),
        &text_masker,
    );
    assert_eq!(array_spec.kind, ItemKind::Message);
    assert_eq!(array_spec.role, Some(ItemRole::User));
    assert_eq!(array_spec.text_path.as_deref(), Some("$.content[0].text"));
    assert_eq!(
        array_spec.payload["content"][0]["text"],
        json!(format!("array /home/{}/doc", text_masker.placeholder()))
    );

    // A synthetic placeholder colliding with a reserved key must not overwrite that envelope key.
    let colliding_masker = UsernameMasker::with_placeholder("secret", "role");
    let colliding_spec = ItemSpec::from_trajectory_event(
        &make_event(
            3_203,
            "user_message",
            json!({"role": "user", "secret": "value", "text": "hi"}),
        ),
        &colliding_masker,
    );
    assert_eq!(colliding_spec.kind, ItemKind::Message);
    assert_eq!(colliding_spec.role, Some(ItemRole::User));
    assert_eq!(colliding_spec.payload["role"], json!("user"));
}
