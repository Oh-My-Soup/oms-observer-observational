//! Zero-regex structural secret extractors feeding `oms-redaction-kernel` (`CS-55`).
//!
//! Extracts concrete secret spans from raw byte buffers and UTF-8 text into bounded
//! [`oms_redaction_kernel::LiteralRule`] tables so EVERY replacement executes through
//! [`oms_redaction_kernel::redact_multi_whole_exec`]:
//! - Complete and truncated/unterminated `PEM` private key blocks (balanced-chunk safe up to 64 KiB).
//! - Arbitrary RFC 3986 URL userinfo credentials (`scheme://user:pass@host` and `scheme://token@host`,
//!   using `rfind('@')` so `@` inside passwords cannot leak).
//! - Provider and cloud API tokens (`sk-*`, `ghp_*`, `github_pat_*`, `AKIA*`, `ASIA*`, `glpat-*`,
//!   `hf_*`, `gsk_*`, `AIza*`, `xox*-`, `xai-*`, `npm_*`, `pypi-*`, etc.).
//! - Compact 3-segment `JWT`s (`eyJ<header>.<payload>.<signature>`).
//! - `Bearer`, `Basic`, and `Token` authorization headers (case-insensitive, multi-space/tab
//!   separators, RFC 6750 `b64token` `'~'` support).
//! - Sensitive JSON, key-value, environment, and HTTP header assignments.
//! - ANSI-CSI boundary aware (7-bit `ESC [` and 8-bit UTF-8 C1 `U+009B`) and `utf8_chunks`-safe.

use oms_redaction_kernel::LiteralRule;

use crate::{
    error::ObserverError,
    mask::{MAX_CHUNKED_SECRET_SPAN_BYTES, MAX_REDACTION_PATTERN_BYTES, REDACTED_MARKER},
};

/// Minimum credential value length for `Bearer` / `Basic` / `Token` auth schemes.
const MIN_AUTH_SCHEME_TOKEN_BYTES: usize = 6;

/// Minimum value length for sensitive key/value/JSON assignments.
const MIN_ASSIGNMENT_VALUE_BYTES: usize = 4;

/// Maximum quoted key byte length inspected during assignment scanning.
const MAX_QUOTED_KEY_BYTES: usize = 128;

/// Maximum RFC 3986 URL scheme length inspected before `://`.
const MAX_URL_SCHEME_BYTES: usize = 32;

/// Maximum ANSI CSI parameter/intermediate bytes inspected backwards for boundary detection.
const MAX_ANSI_CSI_LOOKBACK_BYTES: usize = 64;

/// Longest-first well-known provider and cloud credential token prefixes with minimum total length.
const KNOWN_SECRET_PREFIXES: &[(&str, usize)] = &[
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
const SENSITIVE_ASSIGNMENT_KEYS: &[&str] = &[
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

pub(super) struct BuiltinRuleScan {
    pub(super) rules: Vec<LiteralRule>,
    pub(super) more_detected: bool,
}

struct RuleCollector {
    rules: Vec<LiteralRule>,
    max_rules: usize,
    more_detected: bool,
    fatal_error: Option<ObserverError>,
}

impl RuleCollector {
    fn new(max_rules: usize) -> Self {
        Self {
            rules: Vec::new(),
            max_rules,
            more_detected: false,
            fatal_error: None,
        }
    }

    fn push_span_str(&mut self, span: &str) {
        self.push_pair_bytes(span.as_bytes(), REDACTED_MARKER.as_bytes(), true);
    }

    fn push_pair_str(&mut self, pattern: &str, replacement: &str) {
        self.push_pair_bytes(pattern.as_bytes(), replacement.as_bytes(), true);
    }

    fn push_span_bytes(&mut self, span: &[u8]) {
        self.push_pair_bytes(span, REDACTED_MARKER.as_bytes(), false);
    }

    fn push_pair_bytes(&mut self, pattern: &[u8], replacement: &[u8], preserve_utf8: bool) {
        if self.fatal_error.is_some() || pattern.is_empty() {
            return;
        }
        if pattern.len() > MAX_CHUNKED_SECRET_SPAN_BYTES {
            self.fatal_error = Some(ObserverError::RedactionFailed(format!(
                "detected secret span of {} bytes exceeds chunked ceiling of {MAX_CHUNKED_SECRET_SPAN_BYTES} bytes",
                pattern.len()
            )));
            return;
        }
        if pattern.len() <= MAX_REDACTION_PATTERN_BYTES {
            self.push_single_rule(pattern, replacement);
            return;
        }

        // Split oversized spans (e.g. 8192-bit PEM private keys) into balanced chunks so no
        // short trailing slice can accidentally match benign text elsewhere in the payload.
        let chunk_count = pattern.len().div_ceil(MAX_REDACTION_PATTERN_BYTES);
        let base_len = pattern.len() / chunk_count;
        let extra = pattern.len() % chunk_count;

        let mut start: usize = 0;
        let mut chunk_idx: usize = 0;
        while start < pattern.len() {
            let remaining = pattern.len().saturating_sub(start);
            let target_len = if remaining <= MAX_REDACTION_PATTERN_BYTES {
                remaining
            } else {
                base_len
                    .saturating_add(usize::from(chunk_idx < extra))
                    .min(MAX_REDACTION_PATTERN_BYTES)
            };
            let mut end = start.saturating_add(target_len).min(pattern.len());
            if preserve_utf8 {
                while end > start && !is_utf8_boundary(pattern, end) {
                    end = end.saturating_sub(1);
                }
            }
            if end == start {
                self.fatal_error = Some(ObserverError::RedactionFailed(
                    "unable to split oversized secret span on a UTF-8 boundary".to_owned(),
                ));
                return;
            }
            if let Some(chunk) = pattern.get(start..end) {
                let chunk_replacement = if start == 0 { replacement } else { b"" };
                self.push_single_rule(chunk, chunk_replacement);
            }
            start = end;
            chunk_idx = chunk_idx.saturating_add(1);
        }
    }

    fn push_single_rule(&mut self, pattern: &[u8], replacement: &[u8]) {
        if pattern.is_empty()
            || self
                .rules
                .iter()
                .any(|existing| existing.pattern.as_slice() == pattern)
        {
            return;
        }
        if self.rules.len() >= self.max_rules {
            self.more_detected = true;
            return;
        }
        self.rules
            .push(LiteralRule::new(pattern.to_vec(), replacement.to_vec()));
    }

    fn finish(self) -> Result<BuiltinRuleScan, ObserverError> {
        if let Some(err) = self.fatal_error {
            return Err(err);
        }
        Ok(BuiltinRuleScan {
            rules: self.rules,
            more_detected: self.more_detected,
        })
    }
}

/// Build balanced bounded [`LiteralRule`]s replacing an entire secret string with [`REDACTED_MARKER`].
pub(super) fn compile_whole_secret_rules(
    secret: &str,
    max_rules: usize,
) -> Result<Vec<LiteralRule>, ObserverError> {
    let mut collector = RuleCollector::new(max_rules);
    collector.push_span_str(secret);
    let scan = collector.finish()?;
    if scan.more_detected {
        return Err(ObserverError::CapacityExceeded(
            "secret value exceeded maximum redaction rules".to_owned(),
        ));
    }
    Ok(scan.rules)
}

/// Scan UTF-8 text and extract concrete secret spans into bounded [`LiteralRule`]s.
pub(super) fn extract_builtin_rules_str(
    input: &str,
    max_rules: usize,
) -> Result<BuiltinRuleScan, ObserverError> {
    let mut collector = RuleCollector::new(max_rules);
    scan_pem_private_keys_bytes(input.as_bytes(), true, &mut collector);
    scan_url_userinfo_bytes(input.as_bytes(), true, &mut collector);
    scan_text_tokens(input, &mut collector);
    collector.finish()
}

/// Scan raw bytes safely using byte-level PEM/URL extraction plus `utf8_chunks` token scanning.
///
/// Never synthesizes lossy `U+FFFD` replacement characters, ensuring every extracted rule
/// pattern matches an exact byte subslice of `input`.
pub(super) fn extract_builtin_rules_bytes(
    input: &[u8],
    max_rules: usize,
) -> Result<BuiltinRuleScan, ObserverError> {
    let mut collector = RuleCollector::new(max_rules);
    scan_pem_private_keys_bytes(input, false, &mut collector);
    scan_url_userinfo_bytes(input, false, &mut collector);
    for chunk in input.utf8_chunks() {
        let valid = chunk.valid();
        if !valid.is_empty() {
            scan_text_tokens(valid, &mut collector);
        }
    }
    collector.finish()
}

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

fn is_utf8_boundary(bytes: &[u8], idx: usize) -> bool {
    match bytes.get(idx) {
        None => true,
        Some(&byte) => (byte & 0b1100_0000) != 0b1000_0000,
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Returns `true` when `prefix` ends with a complete ANSI CSI escape sequence (`ESC [ ... <final>`
/// or 8-bit UTF-8 C1 CSI `\u{009B} ... <final>`).
fn ends_with_ansi_csi(prefix: &[u8]) -> bool {
    let Some(&final_byte) = prefix.last() else {
        return false;
    };
    if !(0x40..=0x7e).contains(&final_byte) {
        return false;
    }
    let mut idx = prefix.len().saturating_sub(1);
    let min_idx = idx.saturating_sub(MAX_ANSI_CSI_LOOKBACK_BYTES);

    // Optional intermediate bytes `0x20..=0x2f`
    while idx > min_idx {
        let prev_idx = idx.saturating_sub(1);
        if prefix
            .get(prev_idx)
            .is_some_and(|&byte| (0x20..=0x2f).contains(&byte))
        {
            idx = prev_idx;
        } else {
            break;
        }
    }

    // Optional parameter bytes `0x30..=0x3f`
    while idx > min_idx {
        let prev_idx = idx.saturating_sub(1);
        if prefix
            .get(prev_idx)
            .is_some_and(|&byte| (0x30..=0x3f).contains(&byte))
        {
            idx = prev_idx;
        } else {
            break;
        }
    }

    // 7-bit CSI introducer: `ESC [` (`0x1b, 0x5b`)
    if idx >= 2
        && prefix.get(idx.saturating_sub(1)) == Some(&b'[')
        && prefix.get(idx.saturating_sub(2)) == Some(&0x1b)
    {
        return true;
    }

    // 8-bit UTF-8 C1 CSI introducer: `U+009B` (`0xc2, 0x9b`)
    idx >= 2
        && prefix.get(idx.saturating_sub(1)) == Some(&0x9b)
        && prefix.get(idx.saturating_sub(2)) == Some(&0xc2)
}

fn starts_with_c1_csi(bytes: &[u8]) -> bool {
    bytes.first() == Some(&0xc2) && bytes.get(1) == Some(&0x9b)
}

fn scan_pem_private_keys_bytes(bytes: &[u8], preserve_utf8: bool, collector: &mut RuleCollector) {
    const BEGIN_MARKER: &[u8] = b"-----BEGIN ";
    const END_DASHER: &[u8] = b"-----";

    let mut pos: usize = 0;
    while pos < bytes.len() {
        let Some(rest) = bytes.get(pos..) else {
            break;
        };
        let Some(rel_begin) = find_bytes(rest, BEGIN_MARKER) else {
            break;
        };
        let begin_idx = pos.saturating_add(rel_begin);
        let Some(from_begin) = bytes.get(begin_idx..) else {
            break;
        };
        let Some(after_begin) = from_begin.get(BEGIN_MARKER.len()..) else {
            break;
        };
        let line_limit = after_begin
            .iter()
            .position(|&byte| byte == b'\n' || byte == b'\r')
            .unwrap_or(after_begin.len());
        let header_segment = after_begin.get(..line_limit).unwrap_or_default();

        let matched_header = find_bytes(header_segment, END_DASHER).and_then(|close_pos| {
            let label_bytes = header_segment.get(..close_pos)?;
            let label_str = std::str::from_utf8(label_bytes).ok()?.trim();
            is_private_key_pem_label(label_str).then_some((label_str, close_pos))
        });

        let Some((label, close_pos)) = matched_header else {
            pos = begin_idx.saturating_add(BEGIN_MARKER.len());
            continue;
        };

        let expected_end = format!("-----END {label}-----");
        let body_start = BEGIN_MARKER
            .len()
            .saturating_add(close_pos)
            .saturating_add(END_DASHER.len());
        let after_header = from_begin.get(body_start..).unwrap_or_default();

        if let Some(end_pos) = find_bytes(after_header, expected_end.as_bytes()) {
            let total_len = body_start
                .saturating_add(end_pos)
                .saturating_add(expected_end.len());
            if let Some(pem_slice) = from_begin.get(..total_len) {
                if preserve_utf8 {
                    collector.push_pair_bytes(pem_slice, REDACTED_MARKER.as_bytes(), true);
                } else {
                    collector.push_span_bytes(pem_slice);
                }
            }
            pos = begin_idx.saturating_add(total_len);
        } else {
            // Truncated / unterminated PEM private key block: fail closed through end of input.
            if preserve_utf8 {
                collector.push_pair_bytes(from_begin, REDACTED_MARKER.as_bytes(), true);
            } else {
                collector.push_span_bytes(from_begin);
            }
            break;
        }
    }
}

fn is_private_key_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label.contains("PRIVATE KEY")
        && label.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || matches!(byte, b' ' | b'-')
        })
}

/// Scan any RFC 3986 `scheme://userinfo@authority` URL and scrub both `user:pass@` and
/// single-token `token@` credentials using `rfind('@')` so `@` inside passwords cannot leak.
fn scan_url_userinfo_bytes(bytes: &[u8], preserve_utf8: bool, collector: &mut RuleCollector) {
    const SEP: &[u8] = b"://";

    let mut search_from: usize = 0;
    while search_from < bytes.len() {
        let Some(tail) = bytes.get(search_from..) else {
            break;
        };
        let Some(rel_sep) = find_bytes(tail, SEP) else {
            break;
        };
        let sep_idx = search_from.saturating_add(rel_sep);
        let after_sep_idx = sep_idx.saturating_add(SEP.len());

        // Walk backward across valid RFC 3986 scheme bytes (`ALPHA *(ALPHA/DIGIT/"+"/"-"/".")`),
        // stopping immediately if the prefix ends with an ANSI CSI sequence.
        let min_scheme_start = sep_idx.saturating_sub(MAX_URL_SCHEME_BYTES);
        let mut scheme_start = sep_idx;
        while scheme_start > min_scheme_start {
            if ends_with_ansi_csi(bytes.get(..scheme_start).unwrap_or_default()) {
                break;
            }
            let prev_idx = scheme_start.saturating_sub(1);
            if bytes
                .get(prev_idx)
                .is_some_and(|&byte| is_scheme_continuation_byte(byte))
            {
                scheme_start = prev_idx;
            } else {
                break;
            }
        }

        let scheme_bytes = bytes.get(scheme_start..sep_idx).unwrap_or_default();
        let valid_scheme =
            !scheme_bytes.is_empty() && scheme_bytes.first().is_some_and(u8::is_ascii_alphabetic);
        let before_scheme = bytes.get(..scheme_start).unwrap_or_default();
        let valid_boundary = before_scheme.last().is_none_or(|&prev| {
            ends_with_ansi_csi(before_scheme)
                || (!prev.is_ascii_alphanumeric() && !matches!(prev, b'+' | b'-' | b'.' | b'_'))
        });

        if !valid_scheme || !valid_boundary {
            search_from = after_sep_idx;
            continue;
        }

        let after_scheme = bytes.get(after_sep_idx..).unwrap_or_default();
        let mut authority_len: usize = 0;
        while let Some(&byte) = after_scheme.get(authority_len) {
            if byte <= 0x20
                || byte == 0x7f
                || matches!(
                    byte,
                    b'/' | b'?'
                        | b'#'
                        | b'"'
                        | b'\''
                        | b'<'
                        | b'>'
                        | b')'
                        | b']'
                        | b','
                        | b';'
                        | 0x1b
                )
            {
                break;
            }
            if starts_with_c1_csi(after_scheme.get(authority_len..).unwrap_or_default()) {
                break;
            }
            authority_len = authority_len.saturating_add(1);
        }
        let authority = after_scheme.get(..authority_len).unwrap_or_default();

        // Use `rposition` so passwords containing `@` (e.g. `postgres://u:p@ss@host`) are fully
        // captured up to the final host delimiter.
        if let Some(at_idx) = authority.iter().rposition(|&byte| byte == b'@') {
            let userinfo = authority.get(..at_idx).unwrap_or_default();
            let host_part = authority
                .get(at_idx.saturating_add(1)..)
                .unwrap_or_default();
            if !userinfo.is_empty()
                && !host_part.is_empty()
                && userinfo != REDACTED_MARKER.as_bytes()
            {
                let mut full_pattern = Vec::with_capacity(
                    scheme_bytes
                        .len()
                        .saturating_add(userinfo.len())
                        .saturating_add(4),
                );
                full_pattern.extend_from_slice(scheme_bytes);
                full_pattern.extend_from_slice(SEP);
                full_pattern.extend_from_slice(userinfo);
                full_pattern.push(b'@');

                let mut replacement = Vec::with_capacity(
                    scheme_bytes
                        .len()
                        .saturating_add(REDACTED_MARKER.len())
                        .saturating_add(4),
                );
                replacement.extend_from_slice(scheme_bytes);
                replacement.extend_from_slice(SEP);
                replacement.extend_from_slice(REDACTED_MARKER.as_bytes());
                replacement.push(b'@');

                collector.push_pair_bytes(&full_pattern, &replacement, preserve_utf8);
            }
        }

        search_from = after_sep_idx.saturating_add(authority_len);
    }
}

fn scan_text_tokens(text: &str, collector: &mut RuleCollector) {
    let bytes = text.as_bytes();
    let mut pos: usize = 0;

    while pos < bytes.len() {
        let Some(remaining) = text.get(pos..) else {
            break;
        };
        let prefix_bytes = bytes.get(..pos).unwrap_or_default();
        let preceded_by_ansi = ends_with_ansi_csi(prefix_bytes);
        let prev_byte = if preceded_by_ansi {
            None
        } else {
            prefix_bytes.last().copied()
        };
        let at_word_boundary =
            preceded_by_ansi || prev_byte.is_none_or(|prev| !prev.is_ascii_alphanumeric());

        if let Some((prefix_len, secret_len)) = match_sensitive_assignment(remaining, prev_byte) {
            let total_len = prefix_len.saturating_add(secret_len);
            if let (Some(full_span), Some(prefix)) =
                (remaining.get(..total_len), remaining.get(..prefix_len))
            {
                let replacement = format!("{prefix}{REDACTED_MARKER}");
                collector.push_pair_str(full_span, &replacement);
            }
            pos = pos.saturating_add(total_len);
            continue;
        }

        if at_word_boundary {
            if let Some((prefix_len, secret_len)) = match_auth_scheme(remaining) {
                let total_len = prefix_len.saturating_add(secret_len);
                if let (Some(full_span), Some(prefix)) =
                    (remaining.get(..total_len), remaining.get(..prefix_len))
                {
                    let replacement = format!("{prefix}{REDACTED_MARKER}");
                    collector.push_pair_str(full_span, &replacement);
                }
                pos = pos.saturating_add(total_len);
                continue;
            }
            if let Some(secret_len) = match_known_secret_prefix(remaining) {
                if let Some(span) = remaining.get(..secret_len) {
                    collector.push_span_str(span);
                }
                pos = pos.saturating_add(secret_len);
                continue;
            }
            if let Some(jwt_len) = match_jwt_token(remaining) {
                if let Some(span) = remaining.get(..jwt_len) {
                    collector.push_span_str(span);
                }
                pos = pos.saturating_add(jwt_len);
                continue;
            }
        }

        pos = advance_one_char(text, pos);
    }
}

fn advance_one_char(text: &str, pos: usize) -> usize {
    match text.get(pos..).and_then(|slice| slice.chars().next()) {
        Some(ch) => pos.saturating_add(ch.len_utf8()),
        None => text.len(),
    }
}

fn match_auth_scheme(tail: &str) -> Option<(usize, usize)> {
    for scheme in ["bearer", "basic", "token"] {
        if tail.len() <= scheme.len() {
            continue;
        }
        let head = tail.get(..scheme.len())?;
        if !head.eq_ignore_ascii_case(scheme) {
            continue;
        }
        let rest = tail.get(scheme.len()..)?;
        let ws_len = rest
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        if ws_len == 0 {
            continue;
        }
        let ws_slice = rest.get(..ws_len)?;
        let mut prefix_len = scheme.len().saturating_add(ws_len);
        let quote_byte = tail
            .as_bytes()
            .get(prefix_len)
            .copied()
            .filter(|byte| matches!(byte, b'"' | b'\''));
        if quote_byte.is_some() {
            prefix_len = prefix_len.saturating_add(1);
        }
        let val_tail = tail.get(prefix_len..)?;
        let token_len = match quote_byte {
            Some(quote) => take_quoted_value_len(val_tail, quote),
            None => take_unquoted_token_len(val_tail),
        };
        let raw_token = val_tail.get(..token_len)?;
        if raw_token.trim() == REDACTED_MARKER || token_len < MIN_AUTH_SCHEME_TOKEN_BYTES {
            continue;
        }
        if scheme == "token" && !looks_like_token_auth_header(head, ws_slice, quote_byte, raw_token)
        {
            continue;
        }
        return Some((prefix_len, token_len));
    }
    None
}

/// Distinguish `Token <credential>` authorization headers from lowercase English prose such as
/// `"the token budget is 100"` while matching capitalized `Token`/`TOKEN`, multi-space/tab
/// separators, quoted values, RFC 6750 `~`/digit/symbol/mixed-case credentials, and long tokens.
fn looks_like_token_auth_header(
    head: &str,
    ws_slice: &str,
    quote_byte: Option<u8>,
    raw_token: &str,
) -> bool {
    if head.starts_with('T')
        || ws_slice.len() >= 2
        || ws_slice.contains('\t')
        || quote_byte.is_some()
        || raw_token.len() >= 16
    {
        return true;
    }
    raw_token.bytes().any(|byte| !byte.is_ascii_lowercase())
}

fn match_known_secret_prefix(text: &str) -> Option<usize> {
    for &(prefix, min_total_len) in KNOWN_SECRET_PREFIXES {
        if text.starts_with(prefix) {
            let token_len = take_unquoted_token_len(text);
            if token_len >= min_total_len {
                return Some(token_len);
            }
        }
    }
    None
}

fn match_jwt_token(text: &str) -> Option<usize> {
    if !text.starts_with("eyJ") {
        return None;
    }
    let token_len = text
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        .count();
    let candidate = text.get(..token_len)?;
    let mut parts = candidate.split('.');
    let header = parts.next()?;
    let payload = parts.next()?;
    let signature = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if header.len() >= 8 && payload.len() >= 4 && signature.len() >= 8 {
        Some(token_len)
    } else {
        None
    }
}

const fn is_scheme_continuation_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

const fn is_quoted_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/')
}

const fn is_sensitive_prefix_boundary(prev: u8, first: u8, second: Option<u8>) -> bool {
    !prev.is_ascii_alphanumeric()
        || ((prev.is_ascii_lowercase() || prev.is_ascii_digit()) && first.is_ascii_uppercase())
        || (prev.is_ascii_uppercase()
            && first.is_ascii_uppercase()
            && matches!(second, Some(byte) if byte.is_ascii_lowercase()))
}

fn match_sensitive_assignment(remaining: &str, prev_byte: Option<u8>) -> Option<(usize, usize)> {
    let key_quote = remaining
        .as_bytes()
        .first()
        .copied()
        .filter(|byte| matches!(byte, b'"' | b'\''));
    let (matched_key, mut consumed) =
        if let Some(quote) = key_quote {
            let key_slice = remaining.get(1..)?;
            let key_len = key_slice
                .bytes()
                .take(MAX_QUOTED_KEY_BYTES.saturating_add(1))
                .take_while(|&byte| is_quoted_key_byte(byte))
                .count();
            if key_len == 0 || key_len > MAX_QUOTED_KEY_BYTES {
                return None;
            }
            let close_pos = 1usize.saturating_add(key_len);
            if remaining.as_bytes().get(close_pos).copied() != Some(quote) {
                return None;
            }
            let raw_key = key_slice.get(..key_len)?;
            let matched = match_sensitive_key_suffix(raw_key)?;
            (matched, close_pos.saturating_add(1))
        } else {
            let first_byte = remaining.as_bytes().first().copied()?;
            if let Some(prev) = prev_byte {
                let second = remaining.as_bytes().get(1).copied();
                if !is_sensitive_prefix_boundary(prev, first_byte, second) {
                    return None;
                }
            }
            let mut found = None;
            for &key in SENSITIVE_ASSIGNMENT_KEYS {
                if remaining.len() < key.len() {
                    continue;
                }
                let Some(candidate) = remaining.get(..key.len()) else {
                    continue;
                };
                if !candidate.eq_ignore_ascii_case(key) {
                    continue;
                }
                if remaining.as_bytes().get(key.len()).is_some_and(|next| {
                    next.is_ascii_alphanumeric() || *next == b'_' || *next == b'-'
                }) {
                    continue;
                }
                found = Some((key, key.len()));
                break;
            }
            found?
        };

    let ws_before_sep = remaining
        .get(consumed..)?
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    consumed = consumed.saturating_add(ws_before_sep);

    let sep = remaining.as_bytes().get(consumed).copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    consumed = consumed.saturating_add(1);

    let ws_after_sep = remaining
        .get(consumed..)?
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    consumed = consumed.saturating_add(ws_after_sep);

    let val_quote = remaining
        .as_bytes()
        .get(consumed)
        .copied()
        .filter(|byte| matches!(byte, b'"' | b'\''));
    if val_quote.is_some() {
        consumed = consumed.saturating_add(1);
    }

    let val_tail = remaining.get(consumed..)?;
    let is_auth_header = matches!(matched_key, "authorization" | "proxy-authorization");
    let val_len = match val_quote {
        Some(quote) => take_quoted_value_len(val_tail, quote),
        None if is_auth_header => take_auth_header_value_len(val_tail),
        None => take_unquoted_assignment_len(val_tail),
    };
    let val_slice = val_tail.get(..val_len)?;
    if val_slice.trim() == REDACTED_MARKER || val_len < MIN_ASSIGNMENT_VALUE_BYTES {
        return None;
    }
    Some((consumed, val_len))
}

fn take_quoted_value_len(text: &str, quote: u8) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if matches!(byte, b'\n' | b'\r') {
            return text.get(..idx).map_or(0, |slice| slice.trim_end().len());
        }
        if byte == b'\\' {
            idx = advance_escaped_char(text, idx);
            continue;
        }
        if byte == quote {
            return idx;
        }
        idx = idx.saturating_add(1);
    }
    text.trim_end_matches(['\r', '\n']).len()
}

fn advance_escaped_char(text: &str, backslash_idx: usize) -> usize {
    let next_idx = backslash_idx.saturating_add(1);
    match text.get(next_idx..).and_then(|slice| slice.chars().next()) {
        Some(ch) => next_idx.saturating_add(ch.len_utf8()),
        None => text.len(),
    }
}

fn take_unquoted_token_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if text
            .get(idx..)
            .is_some_and(|rest| rest.starts_with(REDACTED_MARKER))
        {
            idx = idx.saturating_add(REDACTED_MARKER.len());
            continue;
        }
        if starts_with_c1_csi(bytes.get(idx..).unwrap_or_default()) {
            break;
        }
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if !is_token_byte(byte) {
            break;
        }
        idx = idx.saturating_add(1);
    }
    idx
}

fn take_unquoted_assignment_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if text
            .get(idx..)
            .is_some_and(|rest| rest.starts_with(REDACTED_MARKER))
        {
            idx = idx.saturating_add(REDACTED_MARKER.len());
            continue;
        }
        if starts_with_c1_csi(bytes.get(idx..).unwrap_or_default()) {
            break;
        }
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if !is_assignment_value_byte(byte) {
            break;
        }
        idx = idx.saturating_add(1);
    }
    idx
}

fn take_auth_header_value_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if starts_with_c1_csi(bytes.get(idx..).unwrap_or_default()) {
            break;
        }
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if matches!(byte, b'\r' | b'\n' | b',' | b';' | b'}' | b']' | 0x1b) {
            break;
        }
        idx = idx.saturating_add(1);
    }
    text.get(..idx).map_or(0, |slice| slice.trim_end().len())
}

/// RFC 6750 `b64token` characters plus `_` and `=` for provider tokens and auth schemes.
const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+' | b'/' | b'=' | b'~')
}

const fn is_assignment_value_byte(byte: u8) -> bool {
    is_token_byte(byte) || matches!(byte, b':' | b'@' | b'%' | b'$')
}
