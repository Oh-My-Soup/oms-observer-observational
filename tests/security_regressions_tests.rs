//! Regression tests for pre-egress `CS-55` redaction edge cases (JSON-escaped key/value
//! assignments, non-string sensitive JSON values, `ItemSpec::text_path`/`created_at` scrubbing)
//! and fail-closed `WsTlsConfig` PEM/DER validation bounds.

#![allow(clippy::let_underscore_must_use, reason = "test code")]

use std::{sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use oms_observer_observational::{
    ClientFrame, ItemKind, ItemRole, ItemSpec, MAX_TLS_PEM_BYTES, ObservationalObserver,
    ObserverConfig, ObserverError, REDACTED_MARKER, ServerFrame, WsTlsConfig, scrub_item_secrets,
    scrub_json_secrets, scrub_text_secrets,
};
use serde_json::json;
use tokio::{net::TcpListener, sync::Mutex};
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

#[test]
fn json_escaped_sensitive_assignments_inside_embedded_logs_are_scrubbed() {
    let embedded_log = concat!(
        r#"tool stderr: {\"password\": \"hunter2_escaped\", "#,
        r#"\"api_key\": \"raw_api_key_escaped_99\", "#,
        r#"\"client_secret\":\"cs_compact_escaped_42\", "#,
        r#"\"authorization\": \"Bearer   tok~escaped_77\", "#,
        r#"\"dbPassword\": 987654, "#,
        r#"\"ok\": true}"#,
    );

    let scrubbed = scrub_text_secrets(embedded_log).expect("scrub escaped JSON log");

    for leaked in [
        "hunter2_escaped",
        "raw_api_key_escaped_99",
        "cs_compact_escaped_42",
        "tok~escaped_77",
        "987654",
    ] {
        assert!(
            !scrubbed.contains(leaked),
            "escaped JSON secret `{leaked}` leaked: {scrubbed}"
        );
    }

    assert!(
        scrubbed.contains(r#"\"password\": \"[REDACTED]\""#),
        "{scrubbed}"
    );
    assert!(
        scrubbed.contains(r#"\"api_key\": \"[REDACTED]\""#),
        "{scrubbed}"
    );
    assert!(
        scrubbed.contains(r#"\"client_secret\":\"[REDACTED]\""#),
        "{scrubbed}"
    );
    assert!(
        scrubbed.contains(r#"\"dbPassword\": [REDACTED]"#),
        "{scrubbed}"
    );
    assert!(scrubbed.contains(r#"\"ok\": true"#), "{scrubbed}");
}

#[test]
fn non_string_values_under_sensitive_json_keys_are_redacted() {
    let payload = json!({
        "headers": {
            "x-api-key": ["raw-header-secret-1", "raw-header-secret-2"],
            "Cookie": ["sid=session_cookie_secret", "csrf=csrf_secret_val"],
        },
        "password": 123_456,
        "auth_bundle": {
            "token": [987_654, "opaque-nested-token"],
            "secret": {"pin": 4321, "note": "raw-nested-secret"},
        },
        "token_count": 42,
        "ok": true,
    });

    let scrubbed = scrub_json_secrets(&payload).expect("scrub json");
    let serialized = serde_json::to_string(&scrubbed).expect("serialize");

    for leaked in [
        "raw-header-secret-1",
        "raw-header-secret-2",
        "session_cookie_secret",
        "csrf_secret_val",
        "123456",
        "987654",
        "opaque-nested-token",
        "4321",
        "raw-nested-secret",
    ] {
        assert!(
            !serialized.contains(leaked),
            "non-string sensitive value `{leaked}` leaked: {serialized}"
        );
    }

    assert_eq!(
        scrubbed["headers"]["x-api-key"],
        json!([REDACTED_MARKER, REDACTED_MARKER])
    );
    assert_eq!(
        scrubbed["headers"]["Cookie"],
        json!([REDACTED_MARKER, REDACTED_MARKER])
    );
    assert_eq!(scrubbed["password"], json!(REDACTED_MARKER));
    assert_eq!(
        scrubbed["auth_bundle"]["token"],
        json!([REDACTED_MARKER, REDACTED_MARKER])
    );
    assert_eq!(
        scrubbed["auth_bundle"]["secret"]["pin"],
        json!(REDACTED_MARKER)
    );
    assert_eq!(
        scrubbed["auth_bundle"]["secret"]["note"],
        json!(REDACTED_MARKER)
    );
    assert_eq!(scrubbed["token_count"], json!(42));
    assert_eq!(scrubbed["ok"], json!(true));
}

#[tokio::test]
async fn manual_item_spec_scrubs_text_path_and_created_at_before_wire_egress() {
    let raw_item = ItemSpec {
        id: Uuid::from_u128(999),
        kind: ItemKind::Other,
        role: Some(ItemRole::Tool),
        payload: json!({
            "x-api-key": ["array-secret-on-wire"],
            "password": 654_321,
        }),
        text_path: Some("$.sk-proj-smuggledPathSecret123456".to_owned()),
        text_override: Some("Bearer   override~secret_99".to_owned()),
        provider_item_id: Some("ghp_providerItemSecret12345678".to_owned()),
        created_at: "2026-01-01T00:00:00Z https://u:pw_created@host.example.com".to_owned(),
    };

    // Direct `scrub_item_secrets` scrubs every ItemSpec field.
    let directly_scrubbed = scrub_item_secrets(&raw_item).expect("scrub item");
    assert_eq!(directly_scrubbed.text_path.as_deref(), Some("$.[REDACTED]"));
    assert_eq!(
        directly_scrubbed.text_override.as_deref(),
        Some("Bearer   [REDACTED]")
    );
    assert_eq!(
        directly_scrubbed.provider_item_id.as_deref(),
        Some(REDACTED_MARKER)
    );
    assert_eq!(
        directly_scrubbed.created_at,
        "2026-01-01T00:00:00Z https://[REDACTED]@host.example.com"
    );

    // Passing the raw ItemSpec straight into `enqueue_item` also scrubs before WebSocket egress.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let captured_wire = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured_task = Arc::clone(&captured_wire);

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(tcp).await.expect("ws");
        let _ = ws.next().await; // Hello
        let welcome = ServerFrame::Welcome {
            session_id: Some("manual-item-scrub".to_owned()),
            known_item_ids: vec![],
        };
        ws.send(Message::Text(
            serde_json::to_string(&welcome).expect("json").into(),
        ))
        .await
        .expect("welcome");
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Text(text) = msg {
                let raw = text.to_string();
                captured_task.lock().await.push(raw.clone());
                if let Ok(ClientFrame::Item { seq, .. }) = serde_json::from_str(&raw) {
                    let ack = ServerFrame::Ack { seq };
                    ws.send(Message::Text(
                        serde_json::to_string(&ack).expect("json").into(),
                    ))
                    .await
                    .expect("ack");
                }
            } else if matches!(msg, Message::Close(_)) {
                break;
            }
        }
    });

    let observer = ObservationalObserver::start(ObserverConfig {
        ws_url: format!("ws://{addr}"),
        max_outbox_frames: 8,
        username_to_mask: "tester".to_owned(),
        initial_backoff_ms: 20,
        max_backoff_ms: 100,
    });

    let _ = observer.enqueue_item(raw_item);
    assert!(observer.wait_drained(Duration::from_secs(5)).await);
    observer.shutdown(Duration::from_secs(2)).await;
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("server exited")
        .expect("server ok");

    let wire = captured_wire.lock().await.join("\n");
    assert_ne!(wire, "");
    for leaked in [
        "array-secret-on-wire",
        "654321",
        "sk-proj-smuggledPathSecret123456",
        "override~secret_99",
        "ghp_providerItemSecret12345678",
        "pw_created",
    ] {
        assert!(
            !wire.contains(leaked),
            "manual ItemSpec field secret `{leaked}` leaked on wire: {wire}"
        );
    }
}

#[test]
fn tls_config_rejects_empty_or_malformed_extra_pem_and_oversized_or_empty_der() {
    // Empty or malformed `extra_root_ca_pem` must fail closed even when `use_webpki_roots` is true.
    for invalid_pem in ["", "   \n  ", "not valid pem at all"] {
        let cfg = WsTlsConfig::webpki().with_extra_root_ca_pem(invalid_pem);
        let err = cfg
            .build_rustls_config()
            .expect_err("empty or invalid extra_root_ca_pem must fail closed");
        assert!(
            matches!(err, ObserverError::TlsConfig(_)),
            "expected TlsConfig error for `{invalid_pem}`, got {err:?}"
        );
    }

    // Empty DER entry fails closed with TlsConfig.
    let empty_der_err = WsTlsConfig::webpki()
        .with_extra_root_ca_der(Vec::new())
        .build_rustls_config()
        .expect_err("empty DER entry must fail closed");
    assert!(matches!(empty_der_err, ObserverError::TlsConfig(_)));

    // Oversized cumulative DER bundle fails closed with CapacityExceeded.
    let half_plus = (MAX_TLS_PEM_BYTES / 2) + 64;
    let oversized_der_err = WsTlsConfig::webpki()
        .with_extra_root_ca_der(vec![0x30; half_plus])
        .with_extra_root_ca_der(vec![0x30; half_plus])
        .build_rustls_config()
        .expect_err("oversized cumulative DER bundle must fail closed");
    assert!(matches!(
        oversized_der_err,
        ObserverError::CapacityExceeded(_)
    ));

    // Zero roots (webpki disabled and no extra roots) fails closed.
    let zero_roots_err = WsTlsConfig::webpki()
        .with_webpki_roots(false)
        .build_rustls_config()
        .expect_err("empty root store must fail closed");
    assert!(matches!(zero_roots_err, ObserverError::TlsConfig(_)));
}
