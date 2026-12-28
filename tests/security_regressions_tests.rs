//! Regression tests for pre-egress `CS-55` redaction edge cases (JSON-escaped key/value
//! assignments, non-string sensitive JSON values, `ItemSpec::text_path`/`created_at` scrubbing,
//! RFC 3986 userinfo sub-delimiter URL credentials, zeroizing explicit-secret lifecycle) and
//! fail-closed `WsTlsConfig` PEM/DER validation bounds.

#![allow(clippy::let_underscore_must_use, reason = "test code")]

use std::{sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use oms_observer_observational::{
    ClientFrame, DEFAULT_MAX_KNOWN_ITEM_IDS, DEFAULT_WELCOME_TIMEOUT, ItemKind, ItemRole, ItemSpec,
    MAX_TLS_PEM_BYTES, ObservationalObserver, ObserverConfig, ObserverError, OverflowPolicy,
    REDACTED_MARKER, SecretScrubber, ServerFrame, WsSecurityPolicy, WsSsrfGuard, WsTlsConfig,
    scrub_bytes_secrets, scrub_item_secrets, scrub_json_secrets, scrub_text_secrets,
};
use serde_json::json;
use tokio::{net::TcpListener, sync::Mutex};
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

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

#[test]
fn url_userinfo_with_rfc3986_sub_delims_and_valid_punctuation_is_scrubbed() {
    // Every RFC 3986 userinfo punctuation class:
    // - sub-delims: ! $ & ' ( ) * + , ; =
    // - unreserved punctuation: - . _ ~
    // - pct-encoded: %2F %40 %3A
    // - colon and embedded '@' (handled by rposition('@'))
    let punctuation_fixtures = [
        ("bang", "https://alice:pa!ss@example.com/", "pa!ss"),
        ("dollar", "https://alice:pa$ss@example.com/", "pa$ss"),
        ("ampersand", "https://alice:pa&ss@example.com/", "pa&ss"),
        ("apostrophe", "https://alice:pa'ss@example.com/", "pa'ss"),
        ("lparen", "https://alice:pa(ss@example.com/", "pa(ss"),
        ("rparen", "https://alice:pa)ss@example.com/", "pa)ss"),
        ("asterisk", "https://alice:pa*ss@example.com/", "pa*ss"),
        ("plus", "https://alice:pa+ss@example.com/", "pa+ss"),
        ("comma", "https://alice:pa,ss@example.com/", "pa,ss"),
        ("semicolon", "https://alice:pa;ss@example.com/", "pa;ss"),
        ("equals", "https://alice:pa=ss@example.com/", "pa=ss"),
        ("hyphen", "https://alice:pa-ss@example.com/", "pa-ss"),
        ("dot", "https://alice:pa.ss@example.com/", "pa.ss"),
        ("underscore", "https://alice:pa_ss@example.com/", "pa_ss"),
        ("tilde", "https://alice:pa~ss@example.com/", "pa~ss"),
        (
            "pct_encoded",
            "https://alice:pa%2Fss%401%3A2@example.com/",
            "pa%2Fss%401%3A2",
        ),
        (
            "extra_colon",
            "https://alice:pa:ss:word@example.com/",
            "pa:ss:word",
        ),
        (
            "embedded_at_and_sub_delims",
            "https://alice:p@ss,w'o)r;d@example.com/",
            "p@ss,w'o)r;d",
        ),
        (
            "all_rfc3986_punctuation_combined",
            "https://alice:!$&'()*+,;=-._~%20:p@ss@example.com/",
            "!$&'()*+,;=-._~%20:p@ss",
        ),
    ];

    for (label, raw_url, secret_fragment) in punctuation_fixtures {
        let scrubbed = scrub_text_secrets(raw_url).expect("scrub punctuation fixture");
        assert_eq!(
            scrubbed, "https://[REDACTED]@example.com/",
            "failed to scrub RFC 3986 userinfo punctuation fixture `{label}`"
        );
        assert!(
            !scrubbed.contains(secret_fragment),
            "credential fragment `{secret_fragment}` leaked for `{label}`: {scrubbed}"
        );
    }

    // Single-token userinfo, IPv6 IP-literal hosts, bare authorities, query/fragment terminators,
    // controls (C0/DEL/C1), adjacent comma-separated URLs, and outer prose delimiters.
    let structured_cases = [
        (
            "postgres://tok,en'1)2;3@db.example.com:5432/prod",
            "postgres://[REDACTED]@db.example.com:5432/prod",
        ),
        (
            "https://alice:pa,ss;1'2)3@[::1]:8443/v1",
            "https://[REDACTED]@[::1]:8443/v1",
        ),
        (
            "https://alice:pa,ss@[2001:db8::1]",
            "https://[REDACTED]@[2001:db8::1]",
        ),
        (
            "https://alice:pa,ss@example.com?email=bob@corp.com",
            "https://[REDACTED]@example.com?email=bob@corp.com",
        ),
        (
            "https://alice:pa;ss@example.com#tag@1",
            "https://[REDACTED]@example.com#tag@1",
        ),
        (
            "https://alice:pa'ss@example.com\x1b[0m",
            "https://[REDACTED]@example.com\x1b[0m",
        ),
        (
            "https://alice:pa)ss@example.com\u{009b}0m",
            "https://[REDACTED]@example.com\u{009b}0m",
        ),
        (
            "https://alice:pa,ss@example.com\u{0085}next",
            "https://[REDACTED]@example.com\u{0085}next",
        ),
        (
            "https://alice:pa,ss@example.com\r\nnext",
            "https://[REDACTED]@example.com\r\nnext",
        ),
        (
            "https://alice:pa,ss@example.com\x7frest",
            "https://[REDACTED]@example.com\x7frest",
        ),
        (
            "https://example.com,https://alice:pa,ss@host.example.com/",
            "https://example.com,https://[REDACTED]@host.example.com/",
        ),
        (
            "https://alice:pw,1@a.example.com,https://bob:pw;2@b.example.com/",
            "https://[REDACTED]@a.example.com,https://[REDACTED]@b.example.com/",
        ),
        (
            "'https://alice:pa'ss@example.com'",
            "'https://[REDACTED]@example.com'",
        ),
        (
            "(https://alice:pa)ss@example.com)",
            "(https://[REDACTED]@example.com)",
        ),
        (
            "\"https://alice:pa,ss@example.com\"",
            "\"https://[REDACTED]@example.com\"",
        ),
    ];

    for (input, expected) in structured_cases {
        let scrubbed = scrub_text_secrets(input).expect("scrub structured URL");
        assert_eq!(scrubbed, expected, "mismatch for input `{input}`");
        let idempotent = scrub_text_secrets(&scrubbed).expect("idempotent re-scrub");
        assert_eq!(idempotent, expected, "not idempotent for `{input}`");
    }

    // Authority terminators ('/', '?', '#') and controls prevent '@' outside authority from
    // triggering false positives on benign URLs without userinfo.
    for benign in [
        "https://example.com/users/bob@corp.com",
        "https://example.com?email=bob@corp.com",
        "https://example.com#section@1",
        "https://example.com bob@corp.com",
        "https://example.com\tbob@corp.com",
        "https://example.com\nbob@corp.com",
        "https://example.com\x1b[0mbob@corp.com",
        "https://example.com\u{009b}0mbob@corp.com",
    ] {
        assert_eq!(
            scrub_text_secrets(benign).expect("scrub benign"),
            benign,
            "benign URL must remain untouched: `{benign}`"
        );
    }

    // Raw byte scrubbing with binary framing + RFC 3986 sub-delims + NUL/DEL control terminators.
    let mut raw_bytes = Vec::new();
    raw_bytes.extend_from_slice(&[0xff, 0x00]);
    raw_bytes.extend_from_slice(b"https://alice:pa,ss;1'2)3@example.com\x00");
    raw_bytes.extend_from_slice(b"redis://:p,a;s's)4@cache.example.com:6379\x7f");
    raw_bytes.extend_from_slice(&[0xfe, 0xed]);

    let scrubbed_bytes = scrub_bytes_secrets(&raw_bytes).expect("scrub raw URL bytes");
    assert!(scrubbed_bytes.starts_with(&[0xff, 0x00]));
    assert!(scrubbed_bytes.ends_with(&[0xfe, 0xed]));
    for leaked in [
        b"pa,ss;1'2)3".as_slice(),
        b"p,a;s's)4".as_slice(),
        b"alice:".as_slice(),
    ] {
        assert!(
            !scrubbed_bytes
                .windows(leaked.len())
                .any(|win| win == leaked),
            "raw byte URL credential leaked"
        );
    }
    assert!(
        scrubbed_bytes
            .windows(b"https://[REDACTED]@example.com\x00".len())
            .any(|win| win == b"https://[REDACTED]@example.com\x00")
    );
    assert!(
        scrubbed_bytes
            .windows(b"redis://[REDACTED]@cache.example.com:6379\x7f".len())
            .any(|win| win == b"redis://[REDACTED]@cache.example.com:6379\x7f")
    );
}

#[tokio::test]
async fn explicit_secret_scrubber_lifecycle_preserves_longest_match_and_egress_redaction() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SecretScrubber>();

    let short_secret = "corp-tenant-secret";
    let long_secret = "corp-tenant-secret-extended-9999";
    let mut scrubber = SecretScrubber::with_secrets([short_secret, long_secret])
        .expect("register overlapping explicit secrets");
    assert_eq!(scrubber.explicit_rule_count(), 2);

    let debug_text = format!("{scrubber:?}");
    assert!(!debug_text.contains(short_secret));
    assert!(!debug_text.contains(long_secret));

    // Overlapping explicit secrets retain full `redact_multi_whole_exec` longest-match semantics
    // alongside built-in RFC 3986 sub-delim URL scrubbing.
    let combined = format!(
        "long={long_secret} short={short_secret} url=https://alice:pa,ss'1)2;3@example.com/v1"
    );
    let redacted = scrubber.scrub_str(&combined).expect("scrub combined");
    assert_eq!(
        redacted,
        "long=[REDACTED] short=[REDACTED] url=https://[REDACTED]@example.com/v1"
    );

    // Clone isolation + explicit `Zeroize::zeroize`: wiping the clone clears only the clone's
    // explicit secrets while keeping built-in detectors active and leaving the original intact.
    let mut cloned = scrubber.clone();
    assert_eq!(
        cloned.scrub_str(long_secret).expect("cloned scrub"),
        REDACTED_MARKER
    );
    cloned.zeroize();
    assert_eq!(cloned.explicit_rule_count(), 0);
    assert_eq!(
        cloned
            .scrub_str(&format!("{long_secret} https://alice:pa,ss@example.com/"))
            .expect("zeroized clone still runs built-in detectors"),
        format!("{long_secret} https://[REDACTED]@example.com/")
    );
    assert_eq!(
        scrubber
            .scrub_str(long_secret)
            .expect("original unaffected by zeroizing clone"),
        REDACTED_MARKER
    );

    // `clone_from` replaces and drops previous explicit rules cleanly.
    let old_secret = "stale-tenant-secret-0000";
    let mut replaced = SecretScrubber::with_secrets([old_secret]).expect("register old secret");
    replaced.clone_from(&scrubber);
    assert_eq!(
        replaced
            .scrub_str(&format!("{old_secret} {long_secret}"))
            .expect("scrub after clone_from"),
        format!("{old_secret} [REDACTED]")
    );

    // End-to-end live WebSocket egress with custom explicit SecretScrubber + RFC 3986 sub-delim URL.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let captured_wire = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured_task = Arc::clone(&captured_wire);

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(tcp).await.expect("ws");
        let _ = ws.next().await; // Hello
        let welcome = ServerFrame::Welcome {
            session_id: Some("explicit-lifecycle-wire".to_owned()),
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

    let observer = ObservationalObserver::try_start_with_guard(
        ObserverConfig {
            ws_url: format!("ws://{addr}"),
            max_outbox_frames: 8,
            username_to_mask: "tester".to_owned(),
            initial_backoff_ms: 20,
            max_backoff_ms: 100,
        },
        WsSsrfGuard::new(WsSecurityPolicy::default()),
        scrubber.clone(),
        OverflowPolicy::DropOldest,
        "explicit-lifecycle-wire",
        DEFAULT_WELCOME_TIMEOUT,
        DEFAULT_MAX_KNOWN_ITEM_IDS,
    )
    .expect("start observer with custom scrubber");

    let item = ItemSpec {
        id: Uuid::from_u128(1001),
        kind: ItemKind::ToolResult,
        role: Some(ItemRole::Tool),
        payload: json!({
            "output": format!("secret={long_secret} short={short_secret} dsn=https://alice:pa,ss;1'2)3@db.example.com/prod")
        }),
        text_path: None,
        text_override: Some(format!("override {long_secret}")),
        provider_item_id: None,
        created_at: "2026-01-01T00:00:00Z".to_owned(),
    };
    let _ = observer.enqueue_item(item);
    assert!(observer.wait_drained(Duration::from_secs(5)).await);
    observer.shutdown(Duration::from_secs(2)).await;
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("server exited")
        .expect("server ok");

    // Explicitly zeroize the caller's scrubber copy at end of lifecycle.
    scrubber.zeroize();
    assert_eq!(scrubber.explicit_rule_count(), 0);

    let wire = captured_wire.lock().await.join("\n");
    assert_ne!(wire, "");
    for leaked in [short_secret, long_secret, "extended-9999", "pa,ss;1'2)3"] {
        assert!(
            !wire.contains(leaked),
            "secret `{leaked}` leaked on wire: {wire}"
        );
    }
    assert!(
        wire.contains("https://[REDACTED]@db.example.com/prod"),
        "{wire}"
    );
}
