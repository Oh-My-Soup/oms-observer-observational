//! Typed error hierarchy and SSRF violation classifications for `oms-observer-observational`.
//!
//! All error messages are safe for diagnostic logging and never expose raw secret material.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Categorized reason an outbound WebSocket endpoint, DNS record, or upgrade response was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SsrfViolationKind {
    /// Scheme is neither `wss://` nor a permitted `ws://` target.
    DisallowedScheme,
    /// Plaintext `ws://` targeting a non-loopback endpoint without explicit opt-in.
    PlaintextNonLoopback,
    /// Embedded URL credentials (`user:pass@host` or `token@host`) are forbidden.
    EmbeddedUserinfo,
    /// Outbound WebSocket URLs must not contain `#fragment` components.
    UnexpectedFragment,
    /// Missing host, forbidden characters, invalid port, or mismatched resolver port.
    InvalidAuthority,
    /// Blocked hostname such as non-allowed `localhost`, `*.localhost`, `*.local`, `*.internal`,
    /// `*.localdomain`, `*.arpa`, single-label internal hostnames, or cloud metadata hostnames.
    BlockedHostname,
    /// Unspecified network address (`0.0.0.0/8` or `::`).
    UnspecifiedAddress,
    /// Loopback address (`127.0.0.0/8` or `::1`) blocked by policy or non-loopback DNS rebinding.
    LoopbackAddress,
    /// Private RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), ULA (`fc00::/7`), or site-local (`fec0::/10`).
    PrivateAddress,
    /// Link-local or cloud metadata range (`169.254.0.0/16` or `fe80::/10`).
    LinkLocalOrMetadata,
    /// Carrier-grade NAT range (`100.64.0.0/10`).
    CgnatAddress,
    /// Multicast range (`224.0.0.0/4` or `ff00::/8`).
    MulticastAddress,
    /// Broadcast, documentation, benchmarking, IETF protocol assignment, or non-global reserved range.
    ReservedAddress,
    /// IPv4-mapped, IPv4-translated, IPv4-compatible, `NAT64`, `6to4`, or `Teredo` IPv6 bypass.
    Ipv4MappedIpv6Bypass,
    /// DNS lookup failed or returned zero addresses.
    DnsResolutionFailed,
    /// Server responded with an HTTP `3xx` redirect during WebSocket upgrade under `RedirectPolicy::DenyAll`.
    RedirectDenied,
}

/// Typed errors returned by `oms-observer-observational`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ObserverError {
    /// Invalid observer configuration, URL syntax, or argument.
    #[error("invalid observer configuration: {0}")]
    InvalidConfig(String),

    /// Endpoint URL, hostname, or resolved DNS address violated fail-closed SSRF / transport policy.
    #[error("observer WebSocket endpoint blocked ({kind:?}): {detail}")]
    SsrfBlocked {
        /// Categorized SSRF or transport security violation kind.
        kind: SsrfViolationKind,
        /// Redacted diagnostic explanation.
        detail: String,
    },

    /// Server answered a WebSocket upgrade with an HTTP `3xx` redirect, rejected by `RedirectPolicy::DenyAll`.
    #[error("observer WebSocket upgrade redirect HTTP {status} denied by RedirectPolicy::DenyAll")]
    RedirectDenied {
        /// HTTP `3xx` status code returned by the server.
        status: u16,
    },

    /// TLS client configuration, certificate parsing, or handshake setup failed.
    #[error("observer TLS configuration failed: {0}")]
    TlsConfig(String),

    /// Mandatory `oms-redaction-kernel` pre-egress secret scrubbing failed closed.
    #[error("observer pre-egress secret scrubbing failed: {0}")]
    RedactionFailed(String),

    /// DNS lookup or WebSocket connection exceeded its configured timeout.
    #[error("observer network operation timed out: {0}")]
    TimedOut(String),

    /// Configured redaction rule table or input budget exceeded its hard upper bound.
    #[error("observer capacity limit exceeded: {0}")]
    CapacityExceeded(String),
}

impl ObserverError {
    /// Construct an [`ObserverError::SsrfBlocked`] error.
    pub fn ssrf(kind: SsrfViolationKind, detail: impl Into<String>) -> Self {
        Self::SsrfBlocked {
            kind,
            detail: detail.into(),
        }
    }
}
