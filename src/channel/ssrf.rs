//! Fail-closed WebSocket URL, IPv4/IPv6 SSRF validation, DNS-pinning guard, and
//! `RedirectPolicy::DenyAll` enforcement for `oms-observer-observational`.
//!
//! Security guarantees enforced before any outbound TCP socket is opened:
//! - Verified `wss://` is required for all non-loopback endpoints unless explicitly opted in.
//! - Direct loopback (`127.0.0.0/8`, `::1`, or exact `localhost`) is allowed over `ws://` or
//!   `wss://` under the default policy and unconditionally blocked under
//!   [`WsSecurityPolicy::strict_tls_only`].
//! - Blocks embedded URL userinfo (`user:pass@host` / `token@host`), URL `#fragment`s, port `0`,
//!   non-WebSocket schemes, internal/metadata hostnames, unspecified, RFC 1918 private,
//!   link-local/metadata (`169.254.0.0/16`, `fe80::/10`), `CGNAT` (`100.64.0.0/10`), `ULA`
//!   (`fc00::/7`), site-local (`fec0::/10`), multicast, reserved/documentation/benchmarking ranges,
//!   and IPv4-mapped, IPv4-translated, IPv4-compatible, `NAT64`, `6to4`, and `Teredo` IPv6 bypasses.
//! - Anti-DNS-rebinding: even when direct loopback is permitted, ANY non-loopback hostname that
//!   resolves via DNS to a loopback IP (`127.0.0.0/8` or `::1`) is unconditionally rejected, and
//!   TCP connects exclusively to the validated pinned `SocketAddr`s (zero second DNS lookup).
//! - Enforces [`RedirectPolicy::DenyAll`], rejecting HTTP `3xx` upgrade responses fail-closed.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::RedirectPolicy;
use url::{Host, Url};

use crate::{
    channel::tls::WsTlsConfig,
    error::{ObserverError, SsrfViolationKind},
};

/// Hard upper bound on resolved socket addresses accepted per DNS lookup.
pub const MAX_RESOLVED_ADDRS: usize = 32;

/// Default DNS resolution timeout.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard upper bound on DNS resolution timeout.
pub const HARD_MAX_DNS_TIMEOUT: Duration = Duration::from_secs(30);

/// Fail-closed transport and SSRF security policy for outbound observer WebSocket connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsSecurityPolicy {
    allow_loopback: bool,
    allow_plaintext_ws_on_loopback: bool,
    allow_insecure_plaintext_ws_non_loopback: bool,
    redirect_policy: RedirectPolicy,
    tls: WsTlsConfig,
}

impl Default for WsSecurityPolicy {
    /// Default policy: verified `wss://` for public global endpoints, direct loopback `ws://`/`wss://`
    /// (`127.0.0.0/8`, `::1`, exact `localhost`), non-loopback plaintext `ws://` rejected,
    /// `RedirectPolicy::DenyAll`, and full SSRF + anti-DNS-rebinding enforcement.
    fn default() -> Self {
        Self {
            allow_loopback: true,
            allow_plaintext_ws_on_loopback: true,
            allow_insecure_plaintext_ws_non_loopback: false,
            redirect_policy: RedirectPolicy::DenyAll,
            tls: WsTlsConfig::default(),
        }
    }
}

impl WsSecurityPolicy {
    /// Strict production policy: requires verified `wss://` over public global IPs only,
    /// blocking loopback, all plaintext `ws://`, private/metadata/reserved networks,
    /// IPv6-transition bypasses, embedded credentials, and HTTP `3xx` redirects.
    pub fn strict_tls_only() -> Self {
        Self {
            allow_loopback: false,
            allow_plaintext_ws_on_loopback: false,
            allow_insecure_plaintext_ws_non_loopback: false,
            redirect_policy: RedirectPolicy::DenyAll,
            tls: WsTlsConfig::default(),
        }
    }

    /// Explicit opt-in controlling direct loopback access (`127.0.0.0/8`, `::1`, exact `localhost`).
    ///
    /// Disabling loopback also disables loopback-only plaintext `ws://`.
    /// Non-loopback hostnames resolving to loopback remain unconditionally blocked regardless of
    /// this setting.
    pub const fn with_loopback_allowed(mut self, allowed: bool) -> Self {
        self.allow_loopback = allowed;
        if !allowed {
            self.allow_plaintext_ws_on_loopback = false;
        }
        self
    }

    /// Explicitly toggle plaintext `ws://` on direct loopback targets when loopback is enabled.
    pub const fn with_plaintext_ws_on_loopback(mut self, allowed: bool) -> Self {
        self.allow_plaintext_ws_on_loopback = allowed && self.allow_loopback;
        self
    }

    /// Explicit opt-in permitting plaintext `ws://` for non-loopback public global endpoints.
    ///
    /// All SSRF protections (private, metadata, `CGNAT`, `ULA`, reserved, IPv6 bypasses, embedded
    /// userinfo, DNS rebinding, and `RedirectPolicy::DenyAll`) remain unconditionally enforced.
    pub const fn with_insecure_plaintext_ws_non_loopback(mut self, allowed: bool) -> Self {
        self.allow_insecure_plaintext_ws_non_loopback = allowed;
        self
    }

    /// Attach a custom [`WsTlsConfig`] (e.g., enterprise root CAs or TLS 1.3-only mode).
    pub fn with_tls_config(mut self, tls: WsTlsConfig) -> Self {
        self.tls = tls;
        self
    }

    /// Configure the [`RedirectPolicy`] enforced on WebSocket HTTP upgrade responses.
    ///
    /// Only [`RedirectPolicy::DenyAll`] is supported; any looser policy fails closed during
    /// endpoint validation.
    pub fn with_redirect_policy(mut self, redirect_policy: RedirectPolicy) -> Self {
        self.redirect_policy = redirect_policy;
        self
    }

    /// Whether direct loopback targets are permitted.
    pub const fn allows_loopback(&self) -> bool {
        self.allow_loopback
    }

    /// Whether plaintext `ws://` is permitted strictly on direct loopback targets.
    pub const fn allows_plaintext_ws_on_loopback(&self) -> bool {
        self.allow_loopback && self.allow_plaintext_ws_on_loopback
    }

    /// Whether plaintext `ws://` is explicitly opted in for non-loopback endpoints.
    pub const fn allows_insecure_plaintext_ws_non_loopback(&self) -> bool {
        self.allow_insecure_plaintext_ws_non_loopback
    }

    /// Active [`RedirectPolicy`] (fail-closed [`RedirectPolicy::DenyAll`] by default).
    pub const fn redirect_policy(&self) -> &RedirectPolicy {
        &self.redirect_policy
    }

    /// Borrow the active [`WsTlsConfig`].
    pub const fn tls_config(&self) -> &WsTlsConfig {
        &self.tls
    }
}

/// Async DNS resolver abstraction enabling deterministic offline SSRF and pinning tests.
#[async_trait]
pub trait WsDnsResolver: Send + Sync + fmt::Debug {
    /// Resolve `host:port` to a non-empty bounded list of socket addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ObserverError>;
}

/// Production DNS resolver backed by [`tokio::net::lookup_host`] with a strict bounded timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokioDnsResolver {
    timeout: Duration,
}

impl Default for TokioDnsResolver {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_DNS_TIMEOUT,
        }
    }
}

impl TokioDnsResolver {
    /// Construct a resolver with a bounded timeout clamped to [`HARD_MAX_DNS_TIMEOUT`].
    pub fn with_timeout(timeout: Duration) -> Self {
        let clamped = if timeout.is_zero() {
            DEFAULT_DNS_TIMEOUT
        } else {
            timeout.min(HARD_MAX_DNS_TIMEOUT)
        };
        Self { timeout: clamped }
    }

    /// Active DNS resolution timeout.
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[async_trait]
impl WsDnsResolver for TokioDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ObserverError> {
        let lookup = tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| {
                ObserverError::TimedOut(format!(
                    "DNS lookup timed out for `{host}` after {}ms",
                    self.timeout.as_millis()
                ))
            })?
            .map_err(|err| {
                ObserverError::ssrf(
                    SsrfViolationKind::DnsResolutionFailed,
                    format!("DNS resolution failed for `{host}`: {err}"),
                )
            })?;
        let addrs: Vec<SocketAddr> = lookup.take(MAX_RESOLVED_ADDRS).collect();
        if addrs.is_empty() {
            return Err(ObserverError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("DNS resolution returned no addresses for `{host}`"),
            ));
        }
        Ok(addrs)
    }
}

/// Deterministic in-memory DNS table for offline SSRF, DNS-rebinding, and TLS pinning tests.
#[derive(Debug, Default, Clone)]
pub struct StaticDnsResolver {
    records: HashMap<String, Vec<IpAddr>>,
}

impl StaticDnsResolver {
    /// Construct an empty static DNS table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Map a hostname (lowercased without trailing dot) to one or more IP addresses.
    pub fn with_record(mut self, host: impl AsRef<str>, addrs: Vec<IpAddr>) -> Self {
        self.records
            .insert(normalize_hostname(host.as_ref()), addrs);
        self
    }
}

#[async_trait]
impl WsDnsResolver for StaticDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ObserverError> {
        let key = normalize_hostname(host);
        let Some(ips) = self.records.get(&key) else {
            return Err(ObserverError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("static DNS resolver has no record for `{host}`"),
            ));
        };
        let addrs: Vec<SocketAddr> = ips
            .iter()
            .take(MAX_RESOLVED_ADDRS)
            .map(|ip_addr| SocketAddr::new(*ip_addr, port))
            .collect();
        if addrs.is_empty() {
            return Err(ObserverError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("static DNS record for `{host}` is empty"),
            ));
        }
        Ok(addrs)
    }
}

/// Validated WebSocket endpoint paired with its SSRF-verified pinned socket addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWsEndpoint {
    /// Validated destination URL without userinfo or `#fragment`.
    pub url: Url,
    /// Normalized hostname or IP literal (without IPv6 brackets).
    pub host: String,
    /// Effective TCP port (`1..=65535`).
    pub port: u16,
    /// Whether this endpoint requires verified TLS (`wss://`).
    pub use_tls: bool,
    /// Non-empty bounded list of validated socket addresses pinned for TCP dial.
    pub pinned_addrs: Vec<SocketAddr>,
}

/// Fail-closed URL, SSRF, and DNS-pinning guard for outbound WebSocket connections.
#[derive(Debug, Clone)]
pub struct WsSsrfGuard {
    policy: WsSecurityPolicy,
    resolver: Arc<dyn WsDnsResolver>,
}

impl Default for WsSsrfGuard {
    fn default() -> Self {
        Self::new(WsSecurityPolicy::default())
    }
}

impl WsSsrfGuard {
    /// Construct a [`WsSsrfGuard`] backed by [`TokioDnsResolver`].
    pub fn new(policy: WsSecurityPolicy) -> Self {
        Self {
            policy,
            resolver: Arc::new(TokioDnsResolver::default()),
        }
    }

    /// Construct a [`WsSsrfGuard`] backed by an explicit [`WsDnsResolver`].
    pub fn with_resolver(policy: WsSecurityPolicy, resolver: Arc<dyn WsDnsResolver>) -> Self {
        Self { policy, resolver }
    }

    /// Borrow the active [`WsSecurityPolicy`].
    pub const fn policy(&self) -> &WsSecurityPolicy {
        &self.policy
    }

    /// Parse and statically validate a raw WebSocket URL without performing DNS lookup.
    pub fn validate_url_syntax(&self, raw: &str) -> Result<Url, ObserverError> {
        validate_ws_url_syntax(raw, &self.policy)
    }

    /// Validate a parsed [`Url`] against scheme, credentials, `#fragment`, authority, and IP rules.
    pub fn validate_parsed_url(&self, url: &Url) -> Result<(), ObserverError> {
        validate_parsed_ws_url(url, &self.policy)
    }

    /// Validate `url`, resolve DNS once if needed, and verify EVERY returned IP fail-closed.
    ///
    /// Even when direct loopback is enabled, any non-loopback hostname resolving via DNS to a
    /// loopback IP (`127.0.0.0/8` or `::1`) is unconditionally rejected.
    pub async fn validate_and_resolve(
        &self,
        url: &Url,
    ) -> Result<ValidatedWsEndpoint, ObserverError> {
        self.validate_parsed_url(url)?;

        let port = url.port_or_known_default().ok_or_else(|| {
            ObserverError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "WebSocket endpoint URL is missing a valid port",
            )
        })?;
        let Some(host) = url.host() else {
            return Err(ObserverError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "WebSocket endpoint URL is missing a host",
            ));
        };
        let use_tls = url.scheme() == "wss";

        match host {
            Host::Ipv4(addr) => {
                let ip_addr = IpAddr::V4(addr);
                validate_ip(ip_addr, &self.policy)?;
                Ok(ValidatedWsEndpoint {
                    url: url.clone(),
                    host: addr.to_string(),
                    port,
                    use_tls,
                    pinned_addrs: vec![SocketAddr::new(ip_addr, port)],
                })
            }
            Host::Ipv6(addr) => {
                let ip_addr = IpAddr::V6(addr);
                validate_ip(ip_addr, &self.policy)?;
                Ok(ValidatedWsEndpoint {
                    url: url.clone(),
                    host: addr.to_string(),
                    port,
                    use_tls,
                    pinned_addrs: vec![SocketAddr::new(ip_addr, port)],
                })
            }
            Host::Domain(domain) => {
                let resolved = self.resolve_and_validate_host(domain, port).await?;
                Ok(ValidatedWsEndpoint {
                    url: url.clone(),
                    host: normalize_hostname(domain),
                    port,
                    use_tls,
                    pinned_addrs: resolved,
                })
            }
        }
    }

    /// Resolve a DNS hostname once and verify EVERY returned socket address and port fail-closed.
    ///
    /// Non-loopback domains are ALWAYS validated with loopback disallowed (`allow_loopback = false`),
    /// preventing DNS-rebinding attacks against localhost. Conversely, exact `localhost` only
    /// accepts resolved loopback addresses.
    pub async fn resolve_and_validate_host(
        &self,
        domain: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, ObserverError> {
        validate_hostname(domain, &self.policy)?;
        let resolved = self.resolver.resolve(domain, port).await?;
        if resolved.is_empty() {
            return Err(ObserverError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("DNS resolution returned zero addresses for `{domain}`"),
            ));
        }

        let normalized = normalize_hostname(domain);
        let is_exact_localhost = normalized == "localhost";
        let resolved_ip_policy = if is_exact_localhost {
            self.policy.clone()
        } else {
            self.policy.clone().with_loopback_allowed(false)
        };

        let bounded: Vec<SocketAddr> = resolved.into_iter().take(MAX_RESOLVED_ADDRS).collect();
        for addr in &bounded {
            if addr.port() != port {
                return Err(ObserverError::ssrf(
                    SsrfViolationKind::InvalidAuthority,
                    format!(
                        "DNS resolver returned mismatched port {} for `{domain}` (expected {port})",
                        addr.port()
                    ),
                ));
            }
            if is_exact_localhost && !addr.ip().is_loopback() {
                return Err(ObserverError::ssrf(
                    SsrfViolationKind::BlockedHostname,
                    format!(
                        "`localhost` resolved to non-loopback address `{}`",
                        addr.ip()
                    ),
                ));
            }
            validate_ip(addr.ip(), &resolved_ip_policy)?;
        }
        Ok(bounded)
    }
}

/// Parse and statically validate a raw WebSocket endpoint URL against `policy`.
pub fn validate_ws_url_syntax(raw: &str, policy: &WsSecurityPolicy) -> Result<Url, ObserverError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ObserverError::InvalidConfig(
            "observer WebSocket URL must not be empty".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| ObserverError::InvalidConfig(format!("invalid WebSocket URL: {err}")))?;
    validate_parsed_ws_url(&parsed, policy)?;
    Ok(parsed)
}

/// Validate a parsed WebSocket [`Url`] against `policy` (without performing DNS lookup).
pub fn validate_parsed_ws_url(url: &Url, policy: &WsSecurityPolicy) -> Result<(), ObserverError> {
    if !matches!(policy.redirect_policy(), RedirectPolicy::DenyAll) {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::RedirectDenied,
            "observer WebSocket transport requires RedirectPolicy::DenyAll",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::EmbeddedUserinfo,
            "embedded URL credentials (`user:pass@host`) are forbidden",
        ));
    }
    if url.fragment().is_some() {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::UnexpectedFragment,
            "URL `#fragment` is forbidden on outbound observer WebSocket URLs",
        ));
    }

    if !matches!(url.scheme(), "ws" | "wss") {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::DisallowedScheme,
            format!("WebSocket endpoint scheme `{}` is forbidden", url.scheme()),
        ));
    }

    let Some(host) = url.host() else {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            "observer WebSocket URL is missing a host",
        ));
    };
    let Some(port) = url.port_or_known_default() else {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            "observer WebSocket URL is missing a resolvable port",
        ));
    };
    if port == 0 {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            "observer WebSocket URL port 0 is forbidden",
        ));
    }

    let direct_loopback = is_direct_loopback_host(&host);
    match url.scheme() {
        "wss" => {}
        "ws" if direct_loopback && policy.allows_plaintext_ws_on_loopback() => {}
        "ws" if direct_loopback => {
            return Err(ObserverError::ssrf(
                SsrfViolationKind::DisallowedScheme,
                "plaintext `ws://` on loopback is disabled by transport security policy",
            ));
        }
        "ws" if policy.allows_insecure_plaintext_ws_non_loopback() => {}
        "ws" => {
            return Err(ObserverError::ssrf(
                SsrfViolationKind::PlaintextNonLoopback,
                "plaintext `ws://` is forbidden for non-loopback endpoints without explicit opt-in; use `wss://`",
            ));
        }
        other => {
            return Err(ObserverError::ssrf(
                SsrfViolationKind::DisallowedScheme,
                format!("WebSocket endpoint scheme `{other}` is forbidden"),
            ));
        }
    }

    match host {
        Host::Ipv4(addr) => validate_ip(IpAddr::V4(addr), policy),
        Host::Ipv6(addr) => validate_ip(IpAddr::V6(addr), policy),
        Host::Domain(domain) => validate_hostname(domain, policy),
    }
}

/// Validate the HTTP status code returned by a WebSocket upgrade handshake against `redirect_policy`.
///
/// Rejects HTTP `3xx` redirects fail-closed with [`ObserverError::RedirectDenied`] and requires
/// `101 Switching Protocols` for a completed WebSocket upgrade.
pub fn validate_upgrade_response_status(
    status_code: u16,
    redirect_policy: &RedirectPolicy,
) -> Result<(), ObserverError> {
    if !matches!(redirect_policy, RedirectPolicy::DenyAll) {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::RedirectDenied,
            "only RedirectPolicy::DenyAll is permitted for WebSocket upgrades",
        ));
    }
    if (300..=399).contains(&status_code) {
        return Err(ObserverError::RedirectDenied {
            status: status_code,
        });
    }
    if status_code != 101 {
        return Err(ObserverError::InvalidConfig(format!(
            "unexpected HTTP {status_code} response during WebSocket upgrade (expected 101)"
        )));
    }
    Ok(())
}

fn is_direct_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(addr) => addr.is_loopback(),
        Host::Ipv6(addr) => addr.is_loopback(),
        Host::Domain(domain) => normalize_hostname(domain) == "localhost",
    }
}

pub(crate) fn normalize_hostname(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Validate a DNS hostname before resolution against `policy`.
pub fn validate_hostname(domain: &str, policy: &WsSecurityPolicy) -> Result<(), ObserverError> {
    let normalized = normalize_hostname(domain);
    if normalized.is_empty() {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            "hostname must not be empty",
        ));
    }
    if normalized
        .bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7f || matches!(byte, b'/' | b'\\' | b'@' | b':'))
    {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            format!("hostname `{normalized}` contains forbidden characters"),
        ));
    }

    if let Ok(ip_addr) = normalized.parse::<IpAddr>() {
        return validate_ip(ip_addr, policy);
    }

    if normalized == "localhost" || normalized.ends_with(".localhost") {
        if policy.allows_loopback() && normalized == "localhost" {
            return Ok(());
        }
        return Err(ObserverError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("loopback hostname `{normalized}` is blocked"),
        ));
    }

    if !normalized.contains('.') {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("single-label internal hostname `{normalized}` is blocked"),
        ));
    }

    if normalized.starts_with('.') || normalized.contains("..") {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            format!("hostname `{normalized}` contains an empty DNS label"),
        ));
    }

    if matches!(
        normalized.as_str(),
        "localhost.localdomain" | "instance-data.ec2.internal" | "metadata"
    ) || normalized.starts_with("metadata.")
        || normalized.strip_suffix(".internal").is_some()
        || normalized.strip_suffix(".local").is_some()
        || normalized.strip_suffix(".localdomain").is_some()
        || normalized.strip_suffix(".arpa").is_some()
    {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("internal or metadata hostname `{normalized}` is blocked"),
        ));
    }

    Ok(())
}

/// Validate an [`IpAddr`] against [`WsSecurityPolicy`], blocking all non-global, private,
/// link-local/metadata, `CGNAT`, `ULA`, multicast, unspecified, reserved, and IPv6-embedded
/// IPv4 bypass encodings (`::ffff:0:0/96`, `NAT64`, `6to4`, `Teredo`).
pub fn validate_ip(ip_addr: IpAddr, policy: &WsSecurityPolicy) -> Result<(), ObserverError> {
    match ip_addr {
        IpAddr::V4(v4_addr) => validate_ipv4(v4_addr, policy.allows_loopback()),
        IpAddr::V6(v6_addr) => validate_ipv6(v6_addr, policy.allows_loopback()),
    }
}

fn validate_ipv4(addr: Ipv4Addr, allow_loopback: bool) -> Result<(), ObserverError> {
    let [oct0, oct1, oct2, _oct3] = addr.octets();

    if oct0 == 0 {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::UnspecifiedAddress,
            format!("unspecified IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(ObserverError::ssrf(
            SsrfViolationKind::LoopbackAddress,
            format!("loopback IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_private() {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("RFC 1918 private IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_link_local() {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::LinkLocalOrMetadata,
            format!("link-local or metadata IPv4 address `{addr}` is blocked"),
        ));
    }
    if oct0 == 100 && (oct1 & 0b1100_0000) == 64 {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::CgnatAddress,
            format!("CGNAT IPv4 address `{addr}` (100.64.0.0/10) is blocked"),
        ));
    }
    if addr.is_multicast() {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::MulticastAddress,
            format!("multicast IPv4 address `{addr}` is blocked"),
        ));
    }

    let is_ietf_protocol = oct0 == 192 && oct1 == 0 && oct2 == 0;
    let is_6to4_relay = oct0 == 192 && oct1 == 88 && oct2 == 99;
    let is_benchmarking = oct0 == 198 && (oct1 == 18 || oct1 == 19);
    let is_future_reserved = oct0 >= 240;
    if addr.is_broadcast()
        || addr.is_documentation()
        || is_ietf_protocol
        || is_6to4_relay
        || is_benchmarking
        || is_future_reserved
    {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("reserved or non-global IPv4 address `{addr}` is blocked"),
        ));
    }
    Ok(())
}

fn ipv4_from_two_segments(high: u16, low: u16) -> Ipv4Addr {
    let [byte0, byte1] = high.to_be_bytes();
    let [byte2, byte3] = low.to_be_bytes();
    Ipv4Addr::new(byte0, byte1, byte2, byte3)
}

fn validate_ipv6(addr: Ipv6Addr, allow_loopback: bool) -> Result<(), ObserverError> {
    let [seg0, seg1, seg2, seg3, seg4, seg5, seg6, seg7] = addr.segments();

    if addr.is_unspecified() {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::UnspecifiedAddress,
            "unspecified IPv6 address `::` is blocked",
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(ObserverError::ssrf(
            SsrfViolationKind::LoopbackAddress,
            "loopback IPv6 address `::1` is blocked",
        ));
    }

    // IPv4-mapped IPv6 (`::ffff:0:0/96`): never allow loopback or private bypass.
    if let Some(mapped) = addr.to_ipv4_mapped() {
        let reason = match validate_ipv4(mapped, false) {
            Err(inner) => {
                format!("IPv4-mapped IPv6 `{addr}` wraps blocked IPv4 `{mapped}`: {inner}")
            }
            Ok(()) => {
                format!("IPv4-mapped IPv6 `{addr}` (`{mapped}`) is blocked by strict IPv6 policy")
            }
        };
        return Err(ObserverError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            reason,
        ));
    }

    // IPv4-translated (`::ffff:0:0:0/96`) and deprecated IPv4-compatible (`::a.b.c.d`).
    if seg0 == 0
        && seg1 == 0
        && seg2 == 0
        && seg3 == 0
        && seg5 == 0
        && (seg4 == 0 || seg4 == 0xffff)
    {
        let embedded = ipv4_from_two_segments(seg6, seg7);
        return Err(ObserverError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            format!("IPv4-embedded IPv6 address `{addr}` (`{embedded}`) is blocked"),
        ));
    }

    // NAT64 (`64:ff9b::/96` well-known and `64:ff9b:1::/48` local-use).
    if seg0 == 0x0064 && seg1 == 0xff9b {
        let embedded = ipv4_from_two_segments(seg6, seg7);
        return Err(ObserverError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            format!("NAT64 IPv6 address `{addr}` targeting `{embedded}` is blocked"),
        ));
    }

    // 6to4 (`2002::/16`): embeds IPv4 in segments 1..=2.
    if seg0 == 0x2002 {
        let embedded = ipv4_from_two_segments(seg1, seg2);
        if validate_ipv4(embedded, false).is_err() {
            return Err(ObserverError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("6to4 IPv6 address `{addr}` embeds blocked IPv4 `{embedded}`"),
            ));
        }
        return Err(ObserverError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("deprecated 6to4 IPv6 address `{addr}` is blocked"),
        ));
    }

    // Teredo (`2001:0000::/32`): embeds Teredo server IPv4 in seg2..=seg3 and bitwise-inverted
    // client IPv4 in seg6..=seg7.
    if seg0 == 0x2001 && seg1 == 0x0000 {
        let client_ip = ipv4_from_two_segments(!seg6, !seg7);
        let server_ip = ipv4_from_two_segments(seg2, seg3);
        if validate_ipv4(client_ip, false).is_err() || validate_ipv4(server_ip, false).is_err() {
            return Err(ObserverError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!(
                    "Teredo IPv6 address `{addr}` embeds blocked IPv4 (client `{client_ip}`, server `{server_ip}`)"
                ),
            ));
        }
        return Err(ObserverError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("Teredo IPv6 address `{addr}` is blocked"),
        ));
    }

    if addr.is_multicast() {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::MulticastAddress,
            format!("multicast IPv6 address `{addr}` is blocked"),
        ));
    }
    if (seg0 & 0xfe00) == 0xfc00 {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("unique-local IPv6 address `{addr}` (fc00::/7) is blocked"),
        ));
    }
    if (seg0 & 0xffc0) == 0xfe80 {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::LinkLocalOrMetadata,
            format!("link-local IPv6 address `{addr}` (fe80::/10) is blocked"),
        ));
    }
    if (seg0 & 0xffc0) == 0xfec0 {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("site-local IPv6 address `{addr}` (fec0::/10) is blocked"),
        ));
    }

    // Only global unicast (`2000::/3`) excluding IETF protocol assignments (`2001:0000::/23`)
    // and documentation ranges (`2001:db8::/32`, `3fff::/20`) is permitted.
    if (seg0 & 0xe000) != 0x2000 {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("non-global IPv6 address `{addr}` outside 2000::/3 is blocked"),
        ));
    }
    let is_ietf_protocol = seg0 == 0x2001 && (seg1 & 0xfe00) == 0x0000;
    let is_doc_rfc3849 = seg0 == 0x2001 && seg1 == 0x0db8;
    let is_doc_rfc9637 = seg0 == 0x3fff && (seg1 & 0xf000) == 0x0000;
    if is_ietf_protocol || is_doc_rfc3849 || is_doc_rfc9637 {
        return Err(ObserverError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("reserved or documentation IPv6 address `{addr}` is blocked"),
        ));
    }
    Ok(())
}
