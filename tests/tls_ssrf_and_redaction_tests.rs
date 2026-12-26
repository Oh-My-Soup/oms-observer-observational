//! Verification suite for `wss://` TLS transport, fail-closed IPv4/IPv6/hostname SSRF and
//! DNS-rebinding guards, `RedirectPolicy::DenyAll` HTTP 3xx upgrade rejection, and mandatory
//! pre-egress `oms-redaction-kernel` secret scrubbing (`CS-55`).

#![allow(clippy::let_underscore_must_use, reason = "test code")]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use oms_contracts::{RedirectPolicy, SessionId, TrajectoryEvent, TurnId};
use oms_observer_observational::{
    ClientFrame, DEFAULT_MAX_KNOWN_ITEM_IDS, ItemKind, ItemRole, ItemSpec, ObservationalObserver,
    ObserverConfig, ObserverError, OverflowPolicy, REDACTED_MARKER, SecretScrubber, ServerFrame,
    SsrfViolationKind, StaticDnsResolver, UsernameMasker, WsSecurityPolicy, WsSsrfGuard,
    WsTlsConfig, scrub_bytes_secrets, scrub_item_secrets, scrub_json_secrets, scrub_text_secrets,
    validate_upgrade_response_status, validate_ws_url_syntax,
};
use oms_sdk::TrajectoryObserver;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use rustls::{ServerConfig, crypto::aws_lc_rs::default_provider};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Mutex,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;

fn make_event(event_id: u64, category: &str, payload: Value) -> TrajectoryEvent {
    TrajectoryEvent {
        event_id,
        session_id: SessionId::new(77),
        turn_id: Some(TurnId::new(event_id)),
        category: category.to_owned(),
        redacted_payload_json: payload,
        timestamp_unix_ms: 1_760_000_000_000 + event_id * 1_000,
    }
}

struct GeneratedTlsBundle {
    ca_pem: String,
    server_config: Arc<ServerConfig>,
}

fn generate_ca_and_server_tls(sans: Vec<SanType>) -> GeneratedTlsBundle {
    let ca_key = KeyPair::generate().expect("generate CA key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "OMS Observer Test Root CA");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let ca_pem = ca_cert.pem();

    let leaf_key = KeyPair::generate().expect("generate server leaf key");
    let mut leaf_params = CertificateParams::default();
    leaf_params.subject_alt_names = sans;
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "oms-observer-test");
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf cert");

    let cert_chain = vec![CertificateDer::from(leaf_cert.der().to_vec())];
    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let server_config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(cert_chain, priv_key)
        .expect("server TLS config");

    GeneratedTlsBundle {
        ca_pem,
        server_config: Arc::new(server_config),
    }
}

#[test]
fn non_loopback_plaintext_ws_is_rejected_by_default_and_allowed_only_with_explicit_opt_in() {
    let default_policy = WsSecurityPolicy::default();

    for blocked_url in [
        "ws://collector.example.com/ingest",
        "ws://93.184.216.34:8080/ingest",
        "ws://[2606:2800:220:1:248:1893:25c8:1946]:8443/ingest",
    ] {
        let err = validate_ws_url_syntax(blocked_url, &default_policy)
            .expect_err("non-loopback plaintext ws:// must fail by default");
        assert!(
            matches!(
                err,
                ObserverError::SsrfBlocked {
                    kind: SsrfViolationKind::PlaintextNonLoopback,
                    ..
                }
            ),
            "expected PlaintextNonLoopback for {blocked_url}, got {err:?}"
        );
    }

    // Verified wss:// to public endpoints and direct loopback ws:// are accepted by default.
    assert!(validate_ws_url_syntax("wss://collector.example.com/ingest", &default_policy).is_ok());
    assert!(validate_ws_url_syntax("ws://127.0.0.1:8080/ingest", &default_policy).is_ok());
    assert!(validate_ws_url_syntax("ws://[::1]:8080/ingest", &default_policy).is_ok());
    assert!(validate_ws_url_syntax("ws://localhost:8080/ingest", &default_policy).is_ok());

    // Explicit opt-in enables non-loopback plaintext ws:// while still enforcing SSRF blocks.
    let opted_in = WsSecurityPolicy::default().with_insecure_plaintext_ws_non_loopback(true);
    assert!(validate_ws_url_syntax("ws://collector.example.com/ingest", &opted_in).is_ok());
    assert!(validate_ws_url_syntax("ws://93.184.216.34:8080/ingest", &opted_in).is_ok());
    let ssrf_still_blocked = validate_ws_url_syntax("ws://169.254.169.254/latest", &opted_in)
        .expect_err("metadata IP must remain blocked even with plaintext ws opt-in");
    assert!(matches!(
        ssrf_still_blocked,
        ObserverError::SsrfBlocked {
            kind: SsrfViolationKind::LinkLocalOrMetadata,
            ..
        }
    ));

    // Strict TLS-only policy rejects even direct loopback ws:// and wss://.
    let strict = WsSecurityPolicy::strict_tls_only();
    assert!(validate_ws_url_syntax("wss://collector.example.com/ingest", &strict).is_ok());
    assert!(validate_ws_url_syntax("ws://127.0.0.1:8080/ingest", &strict).is_err());
    assert!(validate_ws_url_syntax("wss://127.0.0.1:8443/ingest", &strict).is_err());
    assert!(validate_ws_url_syntax("wss://[::1]:8443/ingest", &strict).is_err());
    assert!(validate_ws_url_syntax("wss://localhost:8443/ingest", &strict).is_err());
}

#[test]
fn ssrf_validation_blocks_private_metadata_reserved_ipv6_bypasses_credentials_and_fragments() {
    let default_policy = WsSecurityPolicy::default();

    let blocked_cases = [
        // Embedded URL credentials (all variants)
        (
            "wss://user:pass@collector.example.com/ingest",
            SsrfViolationKind::EmbeddedUserinfo,
        ),
        (
            "ws://token@127.0.0.1:8080/ingest",
            SsrfViolationKind::EmbeddedUserinfo,
        ),
        (
            "wss://:secret@collector.example.com/ingest",
            SsrfViolationKind::EmbeddedUserinfo,
        ),
        // URL fragments, port 0, disallowed schemes
        (
            "wss://collector.example.com/ingest#frag",
            SsrfViolationKind::UnexpectedFragment,
        ),
        (
            "wss://collector.example.com:0/ingest",
            SsrfViolationKind::InvalidAuthority,
        ),
        (
            "ws://127.0.0.1:0/local-outbox",
            SsrfViolationKind::InvalidAuthority,
        ),
        (
            "https://collector.example.com/ingest",
            SsrfViolationKind::DisallowedScheme,
        ),
        (
            "http://127.0.0.1:8080/ingest",
            SsrfViolationKind::DisallowedScheme,
        ),
        ("file:///etc/passwd", SsrfViolationKind::DisallowedScheme),
        // IPv4 unspecified, RFC 1918 private, link-local/metadata, CGNAT, multicast, reserved
        (
            "wss://0.0.0.0:443/ingest",
            SsrfViolationKind::UnspecifiedAddress,
        ),
        (
            "wss://10.0.0.1:443/ingest",
            SsrfViolationKind::PrivateAddress,
        ),
        (
            "wss://172.16.0.1:443/ingest",
            SsrfViolationKind::PrivateAddress,
        ),
        (
            "wss://192.168.1.1:443/ingest",
            SsrfViolationKind::PrivateAddress,
        ),
        (
            "wss://169.254.169.254:443/latest/meta-data/",
            SsrfViolationKind::LinkLocalOrMetadata,
        ),
        (
            "wss://100.64.0.1:443/ingest",
            SsrfViolationKind::CgnatAddress,
        ),
        (
            "wss://224.0.0.1:443/ingest",
            SsrfViolationKind::MulticastAddress,
        ),
        (
            "wss://192.0.2.1:443/ingest",
            SsrfViolationKind::ReservedAddress,
        ),
        (
            "wss://192.0.0.1:443/ingest",
            SsrfViolationKind::ReservedAddress,
        ),
        (
            "wss://192.88.99.1:443/ingest",
            SsrfViolationKind::ReservedAddress,
        ),
        (
            "wss://198.18.0.1:443/ingest",
            SsrfViolationKind::ReservedAddress,
        ),
        (
            "wss://240.0.0.1:443/ingest",
            SsrfViolationKind::ReservedAddress,
        ),
        (
            "wss://255.255.255.255:443/ingest",
            SsrfViolationKind::ReservedAddress,
        ),
        // IPv6 unspecified, IPv4-mapped/translated/compatible, NAT64, 6to4, Teredo, ULA, link-local, multicast, doc
        (
            "wss://[::]:443/ingest",
            SsrfViolationKind::UnspecifiedAddress,
        ),
        (
            "wss://[::ffff:127.0.0.1]:443/ingest",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "wss://[::ffff:169.254.169.254]:443/ingest",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "wss://[::ffff:0:127.0.0.1]:443/ingest",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "wss://[::127.0.0.1]:443/ingest",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "wss://[64:ff9b::127.0.0.1]:443/ingest",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "wss://[64:ff9b:1::10.0.0.1]:443/ingest",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "wss://[2002:7f00:1::]:443/ingest",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "wss://[2001:0:4136:e378:8000:63bf:3fff:fdd2]:443/ingest",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "wss://[fc00::1]:443/ingest",
            SsrfViolationKind::PrivateAddress,
        ),
        (
            "wss://[fd00:ec2::254]:443/ingest",
            SsrfViolationKind::PrivateAddress,
        ),
        (
            "wss://[fe80::1]:443/ingest",
            SsrfViolationKind::LinkLocalOrMetadata,
        ),
        (
            "wss://[fec0::1]:443/ingest",
            SsrfViolationKind::PrivateAddress,
        ),
        (
            "wss://[ff02::1]:443/ingest",
            SsrfViolationKind::MulticastAddress,
        ),
        (
            "wss://[2001:db8::1]:443/ingest",
            SsrfViolationKind::ReservedAddress,
        ),
        (
            "wss://[3fff::1]:443/ingest",
            SsrfViolationKind::ReservedAddress,
        ),
        // Metadata, internal, single-label, and subdomain-of-localhost hostnames
        (
            "wss://metadata.google.internal/ingest",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "wss://metadata.example.com/ingest",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "wss://service.internal/ingest",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "wss://collector.local/ingest",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "wss://localhost.localdomain/ingest",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "wss://evil.localhost/ingest",
            SsrfViolationKind::BlockedHostname,
        ),
        ("wss://intranet/ingest", SsrfViolationKind::BlockedHostname),
        (
            "wss://1.168.192.in-addr.arpa/ingest",
            SsrfViolationKind::BlockedHostname,
        ),
    ];

    for (raw_url, expected_kind) in blocked_cases {
        let Err(err) = validate_ws_url_syntax(raw_url, &default_policy) else {
            panic!("URL must be blocked: {raw_url}");
        };
        assert!(
            matches!(err, ObserverError::SsrfBlocked { kind, .. } if kind == expected_kind),
            "expected {expected_kind:?} for `{raw_url}`, got {err:?}"
        );
    }

    // Redirect policy must remain DenyAll; looser redirect policies fail closed.
    let looser_policy =
        WsSecurityPolicy::default().with_redirect_policy(RedirectPolicy::SameOriginOnly);
    let err = validate_ws_url_syntax("wss://collector.example.com/ingest", &looser_policy)
        .expect_err("non-DenyAll redirect policy must fail closed");
    assert!(matches!(
        err,
        ObserverError::SsrfBlocked {
            kind: SsrfViolationKind::RedirectDenied,
            ..
        }
    ));

    for status in [301_u16, 302, 303, 307, 308] {
        assert_eq!(
            validate_upgrade_response_status(status, &RedirectPolicy::DenyAll),
            Err(ObserverError::RedirectDenied { status })
        );
    }
    assert!(validate_upgrade_response_status(101, &RedirectPolicy::DenyAll).is_ok());
}

#[tokio::test]
async fn non_loopback_dns_rebinding_to_loopback_or_private_is_unconditionally_blocked() {
    // Even under default policy where direct loopback (127.0.0.1 / ::1 / localhost) is permitted,
    // ANY non-loopback hostname resolving to loopback or private/metadata MUST fail closed!
    let resolver = Arc::new(
        StaticDnsResolver::new()
            .with_record(
                "rebind-v4.example.com",
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            )
            .with_record(
                "rebind-v6.example.com",
                vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            )
            .with_record(
                "mixed-rebind.example.com",
                vec![
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                ],
            )
            .with_record(
                "meta-rebind.example.com",
                vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            )
            .with_record(
                "good.example.com",
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            ),
    );
    let guard = WsSsrfGuard::with_resolver(WsSecurityPolicy::default(), resolver);

    for (host, expected_kind) in [
        ("rebind-v4.example.com", SsrfViolationKind::LoopbackAddress),
        ("rebind-v6.example.com", SsrfViolationKind::LoopbackAddress),
        (
            "mixed-rebind.example.com",
            SsrfViolationKind::LoopbackAddress,
        ),
        (
            "meta-rebind.example.com",
            SsrfViolationKind::LinkLocalOrMetadata,
        ),
    ] {
        let parsed = guard
            .validate_url_syntax(&format!("wss://{host}/ingest"))
            .expect("syntax valid");
        let Err(err) = guard.validate_and_resolve(&parsed).await else {
            panic!("DNS rebinding for {host} must be blocked");
        };
        assert!(
            matches!(err, ObserverError::SsrfBlocked { kind, .. } if kind == expected_kind),
            "expected {expected_kind:?} for {host}, got {err:?}"
        );
    }

    // Valid global public record resolves cleanly and pins the verified SocketAddr.
    let good_url = guard
        .validate_url_syntax("wss://good.example.com:8443/ingest")
        .expect("syntax valid");
    let validated = guard
        .validate_and_resolve(&good_url)
        .await
        .expect("public global DNS record must validate");
    assert!(validated.use_tls);
    assert_eq!(validated.host, "good.example.com");
    assert_eq!(validated.port, 8443);
    assert_eq!(validated.pinned_addrs.len(), 1);
    assert_eq!(
        validated.pinned_addrs[0].ip(),
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
    );
}

#[tokio::test]
async fn live_wss_tls_endpoint_verifies_cert_and_scrubs_all_secrets_before_egress() {
    let bundle = generate_ca_and_server_tls(vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::DnsName("localhost".try_into().expect("valid DNS name")),
    ]);
    let acceptor = TlsAcceptor::from(Arc::clone(&bundle.server_config));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback TLS listener");
    let addr = listener.local_addr().expect("local addr");

    let received_wire = Arc::new(Mutex::new(Vec::<String>::new()));
    let received_wire_task = Arc::clone(&received_wire);

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept TLS TCP");
        let tls_stream = acceptor.accept(tcp).await.expect("TLS server handshake");
        let mut ws = tokio_tungstenite::accept_async(tls_stream)
            .await
            .expect("WSS upgrade");

        let hello_raw = ws
            .next()
            .await
            .expect("hello frame")
            .expect("ws ok")
            .into_text()
            .expect("text");
        assert!(matches!(
            serde_json::from_str::<ClientFrame>(&hello_raw).expect("valid hello"),
            ClientFrame::Hello { .. }
        ));

        let welcome = ServerFrame::Welcome {
            session_id: Some("tls-session".to_owned()),
            known_item_ids: vec![],
        };
        ws.send(Message::Text(
            serde_json::to_string(&welcome).expect("json").into(),
        ))
        .await
        .expect("send welcome");

        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Text(text) = msg {
                let raw = text.to_string();
                received_wire_task.lock().await.push(raw.clone());
                if let Ok(ClientFrame::Item { seq, .. }) = serde_json::from_str(&raw) {
                    let ack = ServerFrame::Ack { seq };
                    ws.send(Message::Text(
                        serde_json::to_string(&ack).expect("json").into(),
                    ))
                    .await
                    .expect("send ack");
                }
            } else if matches!(msg, Message::Close(_)) {
                break;
            }
        }
    });

    let policy = WsSecurityPolicy::default()
        .with_tls_config(WsTlsConfig::webpki().with_extra_root_ca_pem(bundle.ca_pem));
    let observer = ObservationalObserver::try_start(
        ObserverConfig {
            ws_url: format!("wss://127.0.0.1:{}/ingest", addr.port()),
            max_outbox_frames: 16,
            username_to_mask: "devuser".to_owned(),
            initial_backoff_ms: 20,
            max_backoff_ms: 100,
        },
        policy,
    )
    .expect("wss:// with trusted CA must start");

    let pem_secret = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890ABCDEF\n-----END RSA PRIVATE KEY-----";
    let truncated_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACm5vbmU";
    let openai_key = "sk-proj-secretOpenAIKey9876543210";
    let github_pat = "ghp_secretGitHubToken1234567890";
    let aws_key = "AKIAIOSFODNN7EXAMPLE";
    let jwt_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let url_pass = "super_p@ssword_99";
    let bearer_tok = "my~bearer_tok_123456";
    let token_hdr = "my~token_auth_789012";

    observer
        .observe(make_event(
            1,
            "tool_call",
            json!({
                "role": "assistant",
                "tool_name": "run_cmd",
                "arguments": {
                    "cmd": format!("curl -H 'Authorization: Bearer   {bearer_tok}' -H 'Token\t{token_hdr}' postgres://devuser:{url_pass}@db.example.com:5432/prod"),
                    "api_key": openai_key,
                    "path": "/home/devuser/.ssh/id_rsa",
                }
            }),
        ))
        .await
        .expect("observe tool_call");

    observer
        .observe(make_event(
            2,
            "tool_result",
            json!({
                "role": "tool",
                "content": format!(
                    "file=/home/devuser/secrets.env\n{pem_secret}\n{truncated_pem}\nGH={github_pat}\nAWS={aws_key}\nJWT={jwt_tok}\n\x1b[31mglpat-abc1234567890123\x1b[0m"
                ),
            }),
        ))
        .await
        .expect("observe tool_result");

    assert!(
        observer.wait_drained(Duration::from_secs(5)).await,
        "wss:// observer must deliver and drain all frames: {:?}",
        observer.metrics_snapshot()
    );

    let counts = observer.shutdown(Duration::from_secs(2)).await;
    assert_eq!(counts.acked, 2, "{counts:?}");
    assert_eq!(counts.blocked_security, 0, "{counts:?}");
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("WSS server exited")
        .expect("server ok");

    let wire_frames = received_wire.lock().await;
    assert_eq!(wire_frames.len(), 2);
    let combined_wire = wire_frames.join("\n");

    // Verify ZERO raw secrets or usernames leaked onto the TLS WebSocket wire!
    for leaked in [
        "MIIEpAIBAAKCAQEA",
        "b3BlbnNzaC1rZXktdjE",
        openai_key,
        github_pat,
        aws_key,
        jwt_tok,
        url_pass,
        bearer_tok,
        token_hdr,
        "glpat-abc1234567890123",
        "devuser",
    ] {
        assert!(
            !combined_wire.contains(leaked),
            "secret or username `{leaked}` leaked onto WSS wire: {combined_wire}"
        );
    }
    assert!(combined_wire.contains(REDACTED_MARKER));
}

#[tokio::test]
async fn live_wss_rejects_untrusted_certificate_and_hostname_mismatch() {
    // 1. Untrusted self-signed cert rejected under default webpki-roots verification.
    {
        let bundle =
            generate_ca_and_server_tls(vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))]);
        let acceptor = TlsAcceptor::from(Arc::clone(&bundle.server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });

        let observer = ObservationalObserver::try_start_with_options(
            ObserverConfig {
                ws_url: format!("wss://127.0.0.1:{}/ingest", addr.port()),
                max_outbox_frames: 8,
                username_to_mask: "tester".to_owned(),
                initial_backoff_ms: 500,
                max_backoff_ms: 1_000,
            },
            WsSecurityPolicy::default(), // webpki-roots only, does NOT trust test CA
            OverflowPolicy::DropOldest,
            "untrusted-cert-test",
            Duration::from_secs(2),
            DEFAULT_MAX_KNOWN_ITEM_IDS,
        )
        .expect("start observer");

        observer
            .observe(make_event(10, "message", json!({"text": "must not send"})))
            .await
            .expect("observe");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while observer.metrics_snapshot().blocked_security == 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let snap = observer.metrics_snapshot();
        assert!(
            snap.blocked_security >= 1,
            "untrusted TLS cert must increment blocked_security: {snap:?}"
        );
        assert_eq!(snap.sent, 0, "no frames may be sent over untrusted TLS");
        assert_eq!(snap.acked, 0);

        observer.shutdown(Duration::from_secs(1)).await;
        server.abort();
    }

    // 2. Hostname / SAN mismatch rejected even when CA is trusted!
    {
        let bundle = generate_ca_and_server_tls(vec![SanType::DnsName(
            "wrong-host.example.com".try_into().expect("valid DNS"),
        )]);
        let acceptor = TlsAcceptor::from(Arc::clone(&bundle.server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });

        let policy = WsSecurityPolicy::default()
            .with_tls_config(WsTlsConfig::webpki().with_extra_root_ca_pem(bundle.ca_pem));
        let observer = ObservationalObserver::try_start_with_options(
            ObserverConfig {
                ws_url: format!("wss://127.0.0.1:{}/ingest", addr.port()),
                max_outbox_frames: 8,
                username_to_mask: "tester".to_owned(),
                initial_backoff_ms: 500,
                max_backoff_ms: 1_000,
            },
            policy,
            OverflowPolicy::DropOldest,
            "san-mismatch-test",
            Duration::from_secs(2),
            DEFAULT_MAX_KNOWN_ITEM_IDS,
        )
        .expect("start observer");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while observer.metrics_snapshot().blocked_security == 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let snap = observer.metrics_snapshot();
        assert!(
            snap.blocked_security >= 1,
            "TLS SAN mismatch must increment blocked_security: {snap:?}"
        );
        assert_eq!(snap.sent, 0);

        observer.shutdown(Duration::from_secs(1)).await;
        server.abort();
    }
}

#[tokio::test]
async fn live_http_3xx_upgrade_redirect_is_denied_and_never_followed() {
    // Trap server that must NEVER be contacted via HTTP 3xx redirect.
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind trap");
    let trap_addr = trap_listener.local_addr().expect("trap addr");
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_task = Arc::clone(&trap_hits);
    let trap_server = tokio::spawn(async move {
        while let Ok((_tcp, _)) = trap_listener.accept().await {
            trap_hits_task.fetch_add(1, Ordering::SeqCst);
        }
    });

    // Redirecting server responding with HTTP 307 Location: ws://<trap_addr>/steal.
    let redirect_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect server");
    let redirect_addr = redirect_listener.local_addr().expect("redirect addr");
    let redirect_server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = redirect_listener.accept().await {
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: ws://{trap_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let observer = ObservationalObserver::try_start_with_options(
        ObserverConfig {
            ws_url: format!("ws://{redirect_addr}/ingest"),
            max_outbox_frames: 8,
            username_to_mask: "tester".to_owned(),
            initial_backoff_ms: 500,
            max_backoff_ms: 1_000,
        },
        WsSecurityPolicy::default(),
        OverflowPolicy::DropOldest,
        "redirect-deny-test",
        Duration::from_secs(2),
        DEFAULT_MAX_KNOWN_ITEM_IDS,
    )
    .expect("start observer");

    observer
        .observe(make_event(20, "message", json!({"text": "no redirect"})))
        .await
        .expect("observe");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while observer.metrics_snapshot().blocked_security == 0
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let snap = observer.metrics_snapshot();
    assert!(
        snap.blocked_security >= 1,
        "HTTP 307 upgrade redirect must be blocked: {snap:?}"
    );
    assert_eq!(snap.sent, 0);
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "redirect target must NEVER be contacted under RedirectPolicy::DenyAll"
    );

    observer.shutdown(Duration::from_secs(1)).await;
    redirect_server.abort();
    trap_server.abort();
}

#[test]
fn scrub_item_secrets_redacts_pem_tokens_jwts_headers_kv_urls_and_ansi_across_item_fields() {
    let complete_pem = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIPayloadSecretBody123456\n-----END EC PRIVATE KEY-----";
    let truncated_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCtruncated";
    let huge_pem = format!(
        "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----",
        "A".repeat(6_000)
    );
    let jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJvbXMiLCJyb2xlIjoiYWRtaW4ifQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    let raw_item = ItemSpec::from_content(
        ItemKind::ToolResult,
        Some(ItemRole::Tool),
        json!({
            "role": "tool",
            "tool_name": "read_file",
            "arguments": {
                "url": "postgresql+asyncpg://admin:p@ssw0rd!@db.prod.example.com:5432/app",
                "custom_uri": "custom.proto+v1://single_tok_9988@broker.example.com/stream",
                "headers": {
                    "Authorization": "Bearer   abc~def_1234567890",
                    "X-Api-Key": "custom-header-secret-value",
                }
            },
            "file_contents": format!(
                "{complete_pem}\n{huge_pem}\nOPENAI=sk-ant-api03-secret1234567890\nHF=hf_AbCdEfGhIjKlMnOp\nGROQ=gsk_1234567890abcdef\nAWS_TEMP=ASIAIOSFODNN7EXAMPLE\nGL=glpat-secretGitlab123456\nGH=github_pat_11ABCDEF12345678901234567890"
            ),
            "error_message": format!(
                "\x1b[31mBasic\t\tdXNlcjpzZWNyZXQ~123\x1b[0m and \u{009b}33mToken   my~tok_secret99\u{009b}0m and \x1b[32m{jwt}\x1b[0m and \x1b[34mhttps://u:pw@api.example.com/v1\x1b[0m"
            ),
            "truncated_dump": truncated_pem,
            "inline_json": r#"{"client_secret": "cs_very_secret_999", "dbPassword": "raw_db_password_42"}"#,
            "benign_prose": "The token budget is 4096 and token count is 12.",
            "token_count": 12,
        }),
        1_760_000_000_000,
    );

    let scrubbed = scrub_item_secrets(&raw_item).expect("scrub_item_secrets must succeed");
    let serialized = serde_json::to_string(&scrubbed).expect("valid JSON");

    for forbidden in [
        "MHcCAQEEIPayloadSecretBody",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCtruncated",
        &"A".repeat(100),
        "p@ssw0rd!",
        "single_tok_9988",
        "abc~def_1234567890",
        "custom-header-secret-value",
        "sk-ant-api03-secret1234567890",
        "hf_AbCdEfGhIjKlMnOp",
        "gsk_1234567890abcdef",
        "ASIAIOSFODNN7EXAMPLE",
        "glpat-secretGitlab123456",
        "github_pat_11ABCDEF12345678901234567890",
        "dXNlcjpzZWNyZXQ~123",
        "my~tok_secret99",
        jwt,
        "u:pw@",
        "cs_very_secret_999",
        "raw_db_password_42",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "secret `{forbidden}` was NOT scrubbed from ItemSpec: {serialized}"
        );
    }

    // Benign prose and non-secret numeric fields remain intact.
    assert_eq!(
        scrubbed.payload["benign_prose"],
        json!("The token budget is 4096 and token count is 12.")
    );
    assert_eq!(scrubbed.payload["token_count"], json!(12));

    // ANSI escape wrappers stay cleanly outside [REDACTED].
    let err_msg = scrubbed.payload["error_message"]
        .as_str()
        .expect("error_message string");
    assert!(
        err_msg.contains("\x1b[31mBasic\t\t[REDACTED]\x1b[0m"),
        "{err_msg}"
    );
    assert!(
        err_msg.contains("\u{009b}33mToken   [REDACTED]\u{009b}0m"),
        "{err_msg}"
    );
    assert!(err_msg.contains("\x1b[32m[REDACTED]\x1b[0m"), "{err_msg}");
    assert!(
        err_msg.contains("\x1b[34mhttps://[REDACTED]@api.example.com/v1\x1b[0m"),
        "{err_msg}"
    );

    // Idempotence: scrubbing an already-scrubbed ItemSpec is a no-op.
    let scrubbed_again = scrub_item_secrets(&scrubbed).expect("idempotent scrub");
    assert_eq!(scrubbed_again, scrubbed);
}

#[test]
fn utf8_chunks_byte_scrubbing_handles_binary_data_adjacent_to_secrets_without_corruption() {
    let mut raw = Vec::new();
    raw.extend_from_slice(&[0xff, 0xfe, 0x80]);
    raw.extend_from_slice(b"sk-proj-binarySecretToken12345678 ");
    raw.extend_from_slice(&[0xc0, 0xaf]);
    raw.extend_from_slice(b"redis://:bin_pass@cache.example.com:6379 ");
    raw.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\nBINARY");
    raw.extend_from_slice(&[0xff, 0x00]);
    raw.extend_from_slice(b"KEYDATA\n-----END PRIVATE KEY-----");
    raw.extend_from_slice(&[0xfe, 0xed]);
    raw.extend_from_slice(b"Bearer   bin~tok_987654");

    let scrubbed = scrub_bytes_secrets(&raw).expect("byte scrubbing must succeed");
    assert!(scrubbed.starts_with(&[0xff, 0xfe, 0x80]));
    assert!(!scrubbed.windows(12).any(|win| win == b"binarySecret"));
    assert!(!scrubbed.windows(8).any(|win| win == b"bin_pass"));
    assert!(!scrubbed.windows(7).any(|win| win == b"KEYDATA"));
    assert!(!scrubbed.windows(7).any(|win| win == b"bin~tok"));
    assert!(
        scrubbed
            .windows(REDACTED_MARKER.len())
            .any(|win| win == REDACTED_MARKER.as_bytes())
    );

    // Caller-registered explicit literal secrets are also scrubbed and omitted from Debug.
    let redactor = SecretScrubber::with_secrets([b"custom-corp-secret-9999".as_slice()])
        .expect("register secret");
    assert_eq!(redactor.explicit_rule_count(), 1);
    let debug_repr = format!("{redactor:?}");
    assert!(!debug_repr.contains("custom-corp-secret-9999"));

    let out = redactor
        .scrub_str("leak=custom-corp-secret-9999")
        .expect("scrub explicit");
    assert_eq!(out, "leak=[REDACTED]");

    // JSON helper and text helper agree with scrubber.
    assert_eq!(
        scrub_text_secrets("ghp_1234567890abcdefgh").expect("scrub text"),
        REDACTED_MARKER
    );
    let scrubbed_val =
        scrub_json_secrets(&json!({"note": "hf_abcdefghijklmnop"})).expect("scrub json");
    assert_eq!(scrubbed_val, json!({"note": REDACTED_MARKER}));
}

#[test]
fn trajectory_event_combines_secret_scrubbing_and_username_masking_deterministically() {
    let masker = UsernameMasker::new("alice");
    let event = make_event(
        50,
        "tool_result",
        json!({
            "role": "tool",
            "text": "alice ran curl -H 'Authorization: Bearer   tok~alice_secret99' https://alice:hunter2@api.example.com/v1 from /home/alice/repo"
        }),
    );
    let spec1 = ItemSpec::from_trajectory_event(&event, &masker);
    let spec2 = ItemSpec::from_trajectory_event(&event, &masker);
    assert_eq!(spec1.id, spec2.id);
    assert_eq!(spec1.id.get_version_num(), 8);

    let wire = serde_json::to_string(&spec1).expect("json");
    assert!(!wire.to_lowercase().contains("alice"), "{wire}");
    assert!(!wire.contains("hunter2"), "{wire}");
    assert!(!wire.contains("tok~"), "{wire}");
    assert!(wire.contains(masker.placeholder()), "{wire}");
    assert!(wire.contains(REDACTED_MARKER), "{wire}");
}
