//! Fail-closed `wss://` TLS client configuration backed by `rustls` and `webpki-roots`.
//!
//! Uses verified Mozilla `WebPKI` root CA trust anchors (`webpki-roots`) by default with an
//! explicit `aws-lc-rs` cryptographic provider, supports optional custom PEM/DER root CA bundles
//! for enterprise PKI and deterministic TLS tests, and refuses empty root stores fail-closed.

use std::{fmt, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore,
    crypto::aws_lc_rs::default_provider,
    version::{TLS12, TLS13},
};
use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use tokio_tungstenite::Connector;

use crate::error::ObserverError;

/// Maximum PEM root CA bundle size accepted (256 KiB).
pub const MAX_TLS_PEM_BYTES: usize = 256 * 1024;

/// Maximum number of extra root CA certificates accepted in a single TLS configuration.
pub const MAX_TLS_ROOT_CERTS: usize = 64;

/// Outbound `wss://` TLS client configuration for [`crate::ObservationalObserver`].
#[derive(Clone, PartialEq, Eq)]
pub struct WsTlsConfig {
    /// Trust standard Mozilla `WebPKI` root certificates from `webpki-roots` (default `true`).
    pub use_webpki_roots: bool,
    /// Optional additional PEM-encoded root CA certificates (enterprise PKI or local tests).
    pub extra_root_ca_pem: Option<String>,
    /// Optional additional DER-encoded root CA certificates.
    pub extra_root_ca_der: Vec<Vec<u8>>,
    /// Permit TLS 1.2 alongside TLS 1.3 (default `true`; call [`Self::with_tls13_only`] for strict TLS 1.3).
    pub allow_tls12: bool,
}

impl Default for WsTlsConfig {
    fn default() -> Self {
        Self {
            use_webpki_roots: true,
            extra_root_ca_pem: None,
            extra_root_ca_der: Vec::new(),
            allow_tls12: true,
        }
    }
}

impl fmt::Debug for WsTlsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WsTlsConfig")
            .field("use_webpki_roots", &self.use_webpki_roots)
            .field("has_extra_root_ca_pem", &self.extra_root_ca_pem.is_some())
            .field("extra_root_ca_der_count", &self.extra_root_ca_der.len())
            .field("allow_tls12", &self.allow_tls12)
            .finish()
    }
}

impl WsTlsConfig {
    /// Construct a default `WebPKI`-verified TLS configuration (`TLS 1.3` + `TLS 1.2`).
    pub fn webpki() -> Self {
        Self::default()
    }

    /// Toggle inclusion of standard `webpki-roots` trust anchors.
    pub const fn with_webpki_roots(mut self, enabled: bool) -> Self {
        self.use_webpki_roots = enabled;
        self
    }

    /// Attach additional PEM-encoded root CA certificates.
    pub fn with_extra_root_ca_pem(mut self, pem: impl Into<String>) -> Self {
        self.extra_root_ca_pem = Some(pem.into());
        self
    }

    /// Attach an additional DER-encoded root CA certificate.
    pub fn with_extra_root_ca_der(mut self, der: Vec<u8>) -> Self {
        self.extra_root_ca_der.push(der);
        self
    }

    /// Restrict handshakes to TLS 1.3 only.
    pub const fn with_tls13_only(mut self) -> Self {
        self.allow_tls12 = false;
        self
    }

    /// Build a verified [`rustls::ClientConfig`] enforcing certificate chain and hostname checks.
    pub fn build_rustls_config(&self) -> Result<Arc<ClientConfig>, ObserverError> {
        let mut root_store = RootCertStore::empty();
        if self.use_webpki_roots {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }

        let mut added_extra: usize = 0;

        if let Some(pem) = &self.extra_root_ca_pem {
            if pem.len() > MAX_TLS_PEM_BYTES {
                return Err(ObserverError::CapacityExceeded(format!(
                    "extra root CA PEM bundle of {} bytes exceeds {MAX_TLS_PEM_BYTES}-byte limit",
                    pem.len()
                )));
            }
            let mut pem_certs_parsed: usize = 0;
            for parsed in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let cert = parsed.map_err(|err| {
                    ObserverError::TlsConfig(format!("invalid PEM root CA certificate: {err}"))
                })?;
                added_extra = added_extra.saturating_add(1);
                if added_extra > MAX_TLS_ROOT_CERTS {
                    return Err(ObserverError::CapacityExceeded(format!(
                        "extra root CA certificate count exceeds {MAX_TLS_ROOT_CERTS}"
                    )));
                }
                root_store.add(cert).map_err(|err| {
                    ObserverError::TlsConfig(format!("rejected PEM root CA certificate: {err}"))
                })?;
                pem_certs_parsed = pem_certs_parsed.saturating_add(1);
            }
            if pem_certs_parsed == 0 {
                return Err(ObserverError::TlsConfig(
                    "extra_root_ca_pem contained zero valid PEM certificates".to_owned(),
                ));
            }
        }

        // Enforce cumulative DER byte and count ceilings upfront before parsing any DER cert.
        let mut total_der_bytes: usize = 0;
        let mut planned_extra = added_extra;
        for der in &self.extra_root_ca_der {
            if der.is_empty() {
                return Err(ObserverError::TlsConfig(
                    "extra_root_ca_der contains an empty DER certificate".to_owned(),
                ));
            }
            total_der_bytes = total_der_bytes.checked_add(der.len()).ok_or_else(|| {
                ObserverError::CapacityExceeded("extra_root_ca_der total size overflow".to_owned())
            })?;
            if total_der_bytes > MAX_TLS_PEM_BYTES {
                return Err(ObserverError::CapacityExceeded(format!(
                    "extra root CA DER bundle of {total_der_bytes} bytes exceeds {MAX_TLS_PEM_BYTES}-byte limit"
                )));
            }
            planned_extra = planned_extra.saturating_add(1);
            if planned_extra > MAX_TLS_ROOT_CERTS {
                return Err(ObserverError::CapacityExceeded(format!(
                    "extra root CA certificate count exceeds {MAX_TLS_ROOT_CERTS}"
                )));
            }
        }

        for der in &self.extra_root_ca_der {
            root_store
                .add(CertificateDer::from(der.clone()))
                .map_err(|err| {
                    ObserverError::TlsConfig(format!("rejected DER root CA certificate: {err}"))
                })?;
        }

        if root_store.is_empty() {
            return Err(ObserverError::TlsConfig(
                "TLS client configuration has zero trusted root CA certificates".to_owned(),
            ));
        }

        let provider = Arc::new(default_provider());
        let versions: &[&rustls::SupportedProtocolVersion] = if self.allow_tls12 {
            &[&TLS13, &TLS12]
        } else {
            &[&TLS13]
        };
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|err| {
                ObserverError::TlsConfig(format!("invalid TLS protocol version list: {err}"))
            })?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Ok(Arc::new(config))
    }

    /// Build a `tokio-tungstenite` [`Connector::Rustls`] from this TLS configuration.
    pub fn build_ws_connector(&self) -> Result<Connector, ObserverError> {
        Ok(Connector::Rustls(self.build_rustls_config()?))
    }
}
