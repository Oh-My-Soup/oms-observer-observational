//! Static provider-token prefix tables, sensitive credential key tables, and boundary predicates
//! shared by `oms-observer-observational` pre-egress secret scrubbing (`CS-55`).

/// Longest-first well-known provider and cloud credential token prefixes with minimum total length.
pub(super) const KNOWN_SECRET_PREFIXES: &[(&str, usize)] = &[
    ("github_pat_", 24),
    ("sk-svcacct-", 16),
    ("sk-proj-", 16),
    ("sk-ant-", 16),
    ("sk-live-", 16),
    ("sk-test-", 16),
    ("rk_live_", 16),
    ("pk_live_", 16),
    ("sq0atp-", 16),
    ("sq0csp-", 16),
    ("whsec_", 14),
    ("glpat-", 14),
    ("xoxb-", 14),
    ("xoxp-", 14),
    ("xoxa-", 14),
    ("xoxr-", 14),
    ("xoxs-", 14),
    ("pypi-", 14),
    ("ghp_", 14),
    ("gho_", 14),
    ("ghu_", 14),
    ("ghs_", 14),
    ("ghr_", 14),
    ("xai-", 14),
    ("gsk_", 14),
    ("npm_", 14),
    ("AIza", 16),
    ("AKIA", 20),
    ("ASIA", 20),
    ("sk-", 14),
    ("hf_", 12),
    ("SG.", 20),
];

/// Longest-first sensitive assignment, JSON field, HTTP header, and environment key names.
pub(super) const SENSITIVE_ASSIGNMENT_KEYS: &[&str] = &[
    "aws_secret_access_key",
    "awssecretaccesskey",
    "proxy-authorization",
    "aws_access_key_id",
    "awsaccesskeyid",
    "aws_session_token",
    "awssessiontoken",
    "secret_access_key",
    "secretaccesskey",
    "dpop_private_key",
    "dpop-private-key",
    "dpopprivatekey",
    "x-honeycomb-team",
    "x-access-token",
    "x-secret-key",
    "x-auth-token",
    "authorization",
    "refresh_token",
    "refresh-token",
    "refreshtoken",
    "client_secret",
    "client-secret",
    "clientsecret",
    "session_token",
    "session-token",
    "sessiontoken",
    "access_token",
    "access-token",
    "accesstoken",
    "bearer_token",
    "bearer-token",
    "bearertoken",
    "private_key",
    "private-key",
    "privatekey",
    "secret_key",
    "secret-key",
    "secretkey",
    "auth_token",
    "auth-token",
    "authtoken",
    "api_secret",
    "api-secret",
    "apisecret",
    "signing_key",
    "signing-key",
    "signingkey",
    "dd-api-key",
    "set-cookie",
    "x-api-key",
    "password",
    "api_key",
    "api-key",
    "apikey",
    "passwd",
    "cookie",
    "secret",
    "token",
];

/// Match a sensitive credential field key by suffix respecting word / camelCase boundaries.
pub(super) fn match_sensitive_key_suffix(raw_key: &str) -> Option<&'static str> {
    let raw_bytes = raw_key.as_bytes();
    for &key in SENSITIVE_ASSIGNMENT_KEYS {
        if raw_key.len() < key.len() {
            continue;
        }
        let prefix_len = raw_key.len().saturating_sub(key.len());
        let suffix = raw_key.get(prefix_len..)?;
        if !suffix.eq_ignore_ascii_case(key) {
            continue;
        }
        if prefix_len == 0 {
            return Some(key);
        }
        let prev = raw_bytes.get(prefix_len.saturating_sub(1)).copied()?;
        let first = suffix.as_bytes().first().copied()?;
        let second = suffix.as_bytes().get(1).copied();
        if is_sensitive_prefix_boundary(prev, first, second) {
            return Some(key);
        }
    }
    None
}

pub(super) const fn is_scheme_continuation_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

pub(super) const fn is_quoted_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/')
}

pub(super) const fn is_sensitive_prefix_boundary(prev: u8, first: u8, second: Option<u8>) -> bool {
    !prev.is_ascii_alphanumeric()
        || ((prev.is_ascii_lowercase() || prev.is_ascii_digit()) && first.is_ascii_uppercase())
        || (prev.is_ascii_uppercase()
            && first.is_ascii_uppercase()
            && matches!(second, Some(byte) if byte.is_ascii_lowercase()))
}

/// RFC 6750 `b64token` characters plus `_` and `=` for provider tokens and auth schemes.
pub(super) const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+' | b'/' | b'=' | b'~')
}

pub(super) const fn is_assignment_value_byte(byte: u8) -> bool {
    is_token_byte(byte) || matches!(byte, b':' | b'@' | b'%' | b'$')
}
