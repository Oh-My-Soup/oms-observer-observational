//! `oms-observer-observational` — Pure-Rust Observational trajectory observer for OMS
//! (RFC-0001 v5 §4.4 Slot 2).
//!
//! # Key Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Verified `wss://` TLS transport (`rustls` + `webpki-roots`), fail-closed IPv4/IPv6/hostname
//!   SSRF + anti-DNS-rebinding pinning, non-loopback plaintext `ws://` refusal by default, and
//!   `RedirectPolicy::DenyAll` HTTP `3xx` upgrade rejection (`channel`)
//! - Mandatory pre-egress `oms-redaction-kernel` secret scrubbing (`CS-55`) and deterministic
//!   3-word OS-username masking over all JSON values and object keys (`mask`)
//! - RFC 9562 `UUIDv8` content-addressed `ItemSpec` normalization (`items`)
//! - Bounded non-blocking outbox with explicit atomic loss accounting (`ObserverMetrics`)
//!   and resilient `tokio-tungstenite` WebSocket transport with `welcome.knownItemIds`
//!   deduplication, cumulative `ack` draining, and jittered exponential backoff replay (`channel`)
//! - Full [`oms_sdk::TrajectoryObserver`] implementation strictly separated from retrieval memory.

#![forbid(unsafe_code)]

pub mod channel;
pub mod error;
pub mod items;
pub mod mask;

pub use channel::{
    ClientFrame, DEFAULT_DNS_TIMEOUT, DEFAULT_MAX_KNOWN_ITEM_IDS, DEFAULT_WELCOME_TIMEOUT,
    HARD_MAX_DNS_TIMEOUT, MAX_RESOLVED_ADDRS, MAX_TLS_PEM_BYTES, MAX_TLS_ROOT_CERTS,
    ObservationalObserver, ObserveOutcome, ObserverConfig, ObserverMetrics,
    ObserverMetricsSnapshot, OverflowPolicy, PROTOCOL_VERSION, ServerFrame, StaticDnsResolver,
    TokioDnsResolver, ValidatedWsEndpoint, WsDnsResolver, WsSecurityPolicy, WsSsrfGuard,
    WsTlsConfig, compute_jittered_backoff_ms, validate_hostname, validate_ip,
    validate_parsed_ws_url, validate_upgrade_response_status, validate_ws_url_syntax,
};
pub use error::{ObserverError, SsrfViolationKind};
pub use items::{
    ItemKind, ItemRole, ItemSpec, canonical_json, content_addressed_item_id,
    format_unix_ms_iso8601, uuidv8_from_sha256,
};
pub use mask::{
    MAX_BUILTIN_REDACTION_PASSES, MAX_CHUNKED_SECRET_SPAN_BYTES, MAX_REDACTION_PATTERN_BYTES,
    MAX_REDACTION_RULES, MIN_REDACTED_SECRET_BYTES, MaskError, PLACEHOLDER_WORDS, REDACTED_MARKER,
    SecretScrubber, UsernameMasker, derive_placeholder, derive_placeholder_with_seed,
    is_sensitive_field_key, scrub_bytes_secrets, scrub_item_secrets, scrub_json_secrets,
    scrub_text_secrets,
};
