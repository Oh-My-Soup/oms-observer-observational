//! `oms-observer-observational` — Pure-Rust Observational trajectory observer for OMS v2
//! (RFC-0001 v5 §4.4 Slot 2, §7 Phase 2).
//!
//! # Key Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Deterministic 3-word OS-username masking over all JSON values and object keys (`mask`)
//! - RFC 9562 UUIDv8 content-addressed `ItemSpec` normalization (`items`)
//! - Bounded non-blocking outbox with explicit atomic loss accounting (`ObserverMetrics`)
//!   and resilient `tokio-tungstenite` WebSocket transport with `welcome.knownItemIds`
//!   deduplication, cumulative `ack` draining, and jittered exponential backoff replay (`channel`)
//! - Full [`oms_sdk::TrajectoryObserver`] implementation strictly separated from retrieval memory.

#![forbid(unsafe_code)]

pub mod channel;
pub mod items;
pub mod mask;

pub use channel::{
    compute_jittered_backoff_ms, ClientFrame, ObservationalObserver, ObserveOutcome,
    ObserverConfig, ObserverMetrics, ObserverMetricsSnapshot, OverflowPolicy, ServerFrame,
    DEFAULT_MAX_KNOWN_ITEM_IDS, DEFAULT_WELCOME_TIMEOUT, PROTOCOL_VERSION,
};
pub use items::{
    canonical_json, content_addressed_item_id, format_unix_ms_iso8601, uuidv8_from_sha256,
    ItemKind, ItemRole, ItemSpec,
};
pub use mask::{
    derive_placeholder, derive_placeholder_with_seed, MaskError, UsernameMasker, PLACEHOLDER_WORDS,
};
