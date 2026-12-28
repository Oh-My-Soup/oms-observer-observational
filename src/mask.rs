//! Deterministic OS-username masker and mandatory pre-egress `oms-redaction-kernel` secret
//! scrubber (`CS-55`, parity with `mask.ts` of the TypeScript plugin `observational`).
//!
//! Combines two defense-in-depth scrubbing layers before WebSocket serialization and egress:
//! - [`UsernameMasker`]: derives a deterministic three-word hyphenated placeholder from the
//!   SHA-256 digest of the OS username and recursively masks case-insensitive occurrences across
//!   all JSON string values and object keys without corrupting JSON structure.
//! - [`SecretScrubber`] and [`scrub_item_secrets`]: execute every secret replacement through
//!   [`oms_redaction_kernel::redact_multi_whole_exec`] to scrub complete and truncated PEM private
//!   keys, provider API tokens, 3-segment JWTs, `Bearer`/`Basic`/`Token` headers, JSON/KV secrets,
//!   and arbitrary-scheme URL userinfo credentials across tool arguments, tool results, file
//!   contents, and error messages.

mod secrets;
mod tables;

use std::{collections::HashSet, fmt, mem};

use oms_redaction_kernel::{LiteralRule, RedactionKernelError, redact_multi_whole_exec};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use self::{
    secrets::{compile_whole_secret_rules, extract_builtin_rules_bytes, extract_builtin_rules_str},
    tables::match_sensitive_key_suffix,
};
use crate::{error::ObserverError, items::ItemSpec};

/// Canonical sentinel written whenever sensitive secret material is scrubbed (`CS-55`).
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Minimum byte length for explicitly registered literal secrets (`CS-55`).
pub const MIN_REDACTED_SECRET_BYTES: usize = 8;

/// Hard upper bound on literal rules processed per `oms-redaction-kernel` pass.
pub const MAX_REDACTION_RULES: usize = 256;

/// Hard upper bound on a single redaction pattern length in bytes.
pub const MAX_REDACTION_PATTERN_BYTES: usize = 4_096;

/// Maximum bounded built-in detection passes executed per payload before failing closed.
pub const MAX_BUILTIN_REDACTION_PASSES: usize = 16;

/// Maximum single detected secret span size chunked across kernel rules (64 KiB).
pub const MAX_CHUNKED_SECRET_SPAN_BYTES: usize = 64 * 1024;

/// Exact 108-word dictionary from `observational/plugin/mask.ts`.
pub const PLACEHOLDER_WORDS: &[&str] = &[
    "amber", "arbor", "basil", "birch", "bison", "bogo", "brisk", "cactus", "cedar", "clover",
    "comet", "coral", "cosmos", "crocus", "dawn", "delta", "denim", "dune", "ember", "falcon",
    "fern", "fjord", "flora", "frost", "gale", "ginkgo", "glacier", "granite", "grape", "grove",
    "harbor", "hazel", "heather", "helix", "heron", "hollow", "honey", "horizon", "iris", "ivory",
    "jade", "jumble", "juniper", "lagoon", "laurel", "lemon", "lilac", "lotus", "maple", "marble",
    "marsh", "meadow", "mica", "mint", "mist", "moss", "moth", "nectar", "nickel", "ocean",
    "olive", "opal", "orchid", "otter", "oyster", "panda", "pebble", "pepper", "pine", "plum",
    "poppy", "quartz", "quill", "rabbit", "raven", "reef", "ridge", "river", "robin", "rose",
    "ruby", "sage", "salmon", "sierra", "silver", "slate", "sparrow", "spruce", "star", "stone",
    "storm", "sugar", "summit", "super", "swan", "thyme", "tiger", "timber", "tulip", "tundra",
    "velvet", "violet", "walnut", "wasp", "willow", "wren", "yarrow", "zephyr",
];

/// Masking error for serialized JSON helpers.
#[derive(Debug, Error)]
pub enum MaskError {
    #[error("invalid json input: {0}")]
    Json(#[from] serde_json::Error),
}

/// Derive a deterministic 3-word hyphenated placeholder from the SHA-256 of `username`.
///
/// Matches the exact SHA-256 big-endian `u16` word-selection algorithm in `mask.ts`.
pub fn derive_placeholder(username: &str) -> String {
    derive_placeholder_with_seed(username, username)
}

/// Derive a deterministic 3-word hyphenated placeholder seeded by `seed` (e.g. a session
/// family root ID), ensuring no chosen word contains `username` (parity with `mask.ts`).
pub fn derive_placeholder_with_seed(seed: &str, username: &str) -> String {
    let username_lower = username.to_lowercase();
    let mut digest = Sha256::digest(format!("username-redirect:{seed}").as_bytes());
    let mut offset: usize = 0;
    let mut chosen: Vec<&'static str> = Vec::with_capacity(3);
    let mut used_words: HashSet<&'static str> = HashSet::with_capacity(3);
    let mut guard: usize = 0;

    while chosen.len() < 3 && guard < 10_000 {
        guard = guard.saturating_add(1);
        if offset.saturating_add(2) > digest.len() {
            digest = Sha256::digest(digest);
            offset = 0;
        }
        let Some(&high) = digest.get(offset) else {
            break;
        };
        let Some(&low) = digest.get(offset.saturating_add(1)) else {
            break;
        };
        let idx = usize::from(u16::from_be_bytes([high, low])) % PLACEHOLDER_WORDS.len();
        offset = offset.saturating_add(2);
        let Some(&word) = PLACEHOLDER_WORDS.get(idx) else {
            break;
        };
        if used_words.contains(word) {
            continue;
        }
        if !username_lower.is_empty() && word.contains(&username_lower) {
            continue;
        }
        used_words.insert(word);
        chosen.push(word);
    }

    chosen.join("-")
}

/// Deterministic case-insensitive username masker for strings and arbitrary JSON documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernameMasker {
    username: String,
    username_lower_chars: Vec<char>,
    placeholder: String,
}

impl UsernameMasker {
    /// Construct a masker deriving a deterministic 3-word placeholder from SHA-256 of `username`.
    pub fn new(username: impl Into<String>) -> Self {
        let username = username.into();
        let placeholder = derive_placeholder(&username);
        Self::with_placeholder(username, placeholder)
    }

    /// Construct a masker with an explicit placeholder (e.g. from `derive_placeholder_with_seed`).
    pub fn with_placeholder(username: impl Into<String>, placeholder: impl Into<String>) -> Self {
        let username = username.into();
        let username_lower_chars: Vec<char> =
            username.chars().flat_map(char::to_lowercase).collect();
        Self {
            username,
            username_lower_chars,
            placeholder: placeholder.into(),
        }
    }

    /// The deterministic 3-word placeholder substituted for occurrences of the username.
    pub fn placeholder(&self) -> &str {
        &self.placeholder
    }

    /// The configured raw username being scrubbed.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Replace every case-insensitive occurrence of `username` in `input` with `placeholder`.
    pub fn mask_text(&self, input: &str) -> String {
        if self.username_lower_chars.is_empty() || input.is_empty() {
            return input.to_owned();
        }
        let needle = &self.username_lower_chars;
        let chars: Vec<char> = input.chars().collect();
        let mut out = String::with_capacity(input.len());
        let mut idx = 0usize;

        while let Some(rest @ &[first, ..]) = chars.get(idx..) {
            if let Some(advance) = match_case_insensitive_prefix(rest, needle) {
                out.push_str(&self.placeholder);
                idx = idx.saturating_add(advance);
            } else {
                out.push(first);
                idx = idx.saturating_add(1);
            }
        }
        out
    }

    /// Recursively scrub `username` from all JSON string values AND object keys without
    /// altering JSON structure or non-string primitives.
    pub fn mask_json(&self, value: &Value) -> Value {
        if self.username_lower_chars.is_empty() {
            return value.clone();
        }
        match value {
            Value::String(text) => Value::String(self.mask_text(text)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.mask_json(item)).collect())
            }
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (key, child) in map {
                    out.insert(self.mask_text(key), self.mask_json(child));
                }
                Value::Object(out)
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        }
    }

    /// Parse a serialized JSON document, recursively mask all keys and string values,
    /// and re-serialize back into guaranteed-valid JSON.
    pub fn mask_json_str(&self, serialized: &str) -> Result<String, MaskError> {
        let parsed: Value = serde_json::from_str(serialized)?;
        let masked = self.mask_json(&parsed);
        Ok(serde_json::to_string(&masked)?)
    }
}

/// Zeroizing container for compiled [`oms_redaction_kernel::LiteralRule`] tables.
///
/// Stores `Vec<LiteralRule>` directly so [`redact_multi_whole_exec`] borrows the compiled slice
/// in place on every scrub pass without copying secret patterns into plain non-zeroizing
/// `Vec<u8>` allocations, and wipes every pattern and replacement buffer (including spare
/// capacity) on drop.
pub(super) struct ZeroizingLiteralRules {
    rules: Vec<LiteralRule>,
    #[cfg(test)]
    verified_zero_bytes: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

impl ZeroizingLiteralRules {
    pub(super) const fn new() -> Self {
        Self {
            rules: Vec::new(),
            #[cfg(test)]
            verified_zero_bytes: None,
        }
    }

    pub(super) fn as_slice(&self) -> &[LiteralRule] {
        &self.rules
    }

    pub(super) fn len(&self) -> usize {
        self.rules.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub(super) fn contains_pattern(&self, pattern: &[u8]) -> bool {
        self.rules
            .iter()
            .any(|existing| existing.pattern.as_slice() == pattern)
    }

    pub(super) fn push(&mut self, pattern: &[u8], replacement: &[u8]) {
        let mut pat = Vec::with_capacity(pattern.len());
        pat.extend_from_slice(pattern);
        let mut rep = Vec::with_capacity(replacement.len());
        rep.extend_from_slice(replacement);
        self.rules.push(LiteralRule::new(pat, rep));
    }

    fn wipe_patterns_in_place(&mut self) {
        for rule in &mut self.rules {
            rule.pattern.as_mut_slice().zeroize();
            rule.pattern.spare_capacity_mut().zeroize();
        }
    }
}

impl Default for ZeroizingLiteralRules {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for ZeroizingLiteralRules {
    fn clone(&self) -> Self {
        let mut cloned = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            let mut pat = Vec::with_capacity(rule.pattern.len());
            pat.extend_from_slice(&rule.pattern);
            let mut rep = Vec::with_capacity(rule.replacement.len());
            rep.extend_from_slice(&rule.replacement);
            cloned.push(LiteralRule::new(pat, rep));
        }
        Self {
            rules: cloned,
            #[cfg(test)]
            verified_zero_bytes: None,
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.zeroize();
        self.rules.reserve(source.rules.len());
        for rule in &source.rules {
            self.push(&rule.pattern, &rule.replacement);
        }
    }
}

impl Zeroize for ZeroizingLiteralRules {
    fn zeroize(&mut self) {
        self.wipe_patterns_in_place();
        #[cfg(test)]
        if let Some(counter) = &self.verified_zero_bytes {
            let mut wiped: usize = 0;
            for rule in &self.rules {
                if rule.pattern.iter().all(|&byte| byte == 0) {
                    wiped = wiped.saturating_add(rule.pattern.len());
                }
            }
            counter.fetch_add(wiped, std::sync::atomic::Ordering::SeqCst);
        }
        for rule in &mut self.rules {
            rule.pattern.clear();
            rule.replacement.zeroize();
        }
        self.rules.clear();
    }
}

impl ZeroizeOnDrop for ZeroizingLiteralRules {}

impl Drop for ZeroizingLiteralRules {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Mandatory pre-egress secret scrubber backed by `oms-redaction-kernel` (`CS-55`).
///
/// Explicit caller-registered secret literals are kept in zeroizing compiled [`LiteralRule`]
/// storage borrowed directly by `oms-redaction-kernel` on every scrub pass, wiped on drop, and
/// omitted from [`fmt::Debug`].
pub struct SecretScrubber {
    explicit_rules: ZeroizingLiteralRules,
}

impl Clone for SecretScrubber {
    fn clone(&self) -> Self {
        Self {
            explicit_rules: self.explicit_rules.clone(),
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.explicit_rules.clone_from(&source.explicit_rules);
    }
}

impl Default for SecretScrubber {
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for SecretScrubber {
    fn zeroize(&mut self) {
        self.explicit_rules.zeroize();
    }
}

impl ZeroizeOnDrop for SecretScrubber {}

impl fmt::Debug for SecretScrubber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretScrubber")
            .field("explicit_rule_count", &self.explicit_rules.len())
            .finish()
    }
}

impl SecretScrubber {
    /// Construct a [`SecretScrubber`] with all built-in secret detectors enabled.
    pub const fn new() -> Self {
        Self {
            explicit_rules: ZeroizingLiteralRules::new(),
        }
    }

    /// Construct a [`SecretScrubber`] seeded with explicit caller-registered literal secrets.
    pub fn with_secrets<I, S>(secrets: I) -> Result<Self, ObserverError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut scrubber = Self::new();
        for secret in secrets {
            scrubber.register_secret(secret.as_ref())?;
        }
        Ok(scrubber)
    }

    /// Register an explicit literal secret (`>= 8` bytes, `<= 4096` bytes) to scrub through
    /// `oms-redaction-kernel`.
    pub fn register_secret(&mut self, secret: &[u8]) -> Result<(), ObserverError> {
        if secret.len() < MIN_REDACTED_SECRET_BYTES {
            return Ok(());
        }
        if secret.len() > MAX_REDACTION_PATTERN_BYTES {
            return Err(ObserverError::RedactionFailed(format!(
                "secret literal length {} exceeds maximum of {MAX_REDACTION_PATTERN_BYTES} bytes",
                secret.len()
            )));
        }
        if self.explicit_rules.contains_pattern(secret) {
            return Ok(());
        }
        if self.explicit_rules.len() >= MAX_REDACTION_RULES {
            return Err(ObserverError::CapacityExceeded(format!(
                "scrubber reached maximum of {MAX_REDACTION_RULES} registered secret rules"
            )));
        }
        self.explicit_rules.push(secret, REDACTED_MARKER.as_bytes());
        Ok(())
    }

    /// Number of explicitly registered literal secret rules.
    pub fn explicit_rule_count(&self) -> usize {
        self.explicit_rules.len()
    }

    /// Scrub UTF-8 text through `oms-redaction-kernel`, failing closed if detected secrets
    /// cannot be completely removed within bounded passes.
    pub fn scrub_str(&self, input: &str) -> Result<String, ObserverError> {
        if input.is_empty() {
            return Ok(String::new());
        }

        let explicit = self.explicit_rules.as_slice();
        let mut current = Zeroizing::new(if explicit.is_empty() {
            input.to_owned()
        } else {
            let scrubbed_bytes =
                redact_multi_whole_exec(explicit, input.as_bytes()).map_err(map_kernel_error)?;
            String::from_utf8(scrubbed_bytes).map_err(|_| {
                ObserverError::RedactionFailed(
                    "redaction kernel produced non-UTF-8 output for UTF-8 input".to_owned(),
                )
            })?
        });

        let mut completed = false;
        for _pass in 0..MAX_BUILTIN_REDACTION_PASSES {
            let scan = extract_builtin_rules_str(&current, MAX_REDACTION_RULES)?;
            if scan.rules.is_empty() {
                completed = true;
                break;
            }
            let next_bytes = redact_multi_whole_exec(scan.rules.as_slice(), current.as_bytes())
                .map_err(map_kernel_error)?;
            let next = String::from_utf8(next_bytes).map_err(|_| {
                ObserverError::RedactionFailed(
                    "redaction kernel produced non-UTF-8 output during built-in pass".to_owned(),
                )
            })?;
            if next == *current {
                return Err(ObserverError::RedactionFailed(
                    "built-in redaction pass made no progress while secrets were detected"
                        .to_owned(),
                ));
            }
            current = Zeroizing::new(next);
            if !scan.more_detected {
                completed = true;
                break;
            }
        }

        if !completed {
            let residual = extract_builtin_rules_str(&current, 1)?;
            if !residual.rules.is_empty() || residual.more_detected {
                return Err(ObserverError::RedactionFailed(format!(
                    "payload exceeded maximum of {MAX_BUILTIN_REDACTION_PASSES} redaction passes with unscrubbed secrets remaining"
                )));
            }
        }

        Ok(mem::take(&mut *current))
    }

    /// Scrub arbitrary raw byte buffers (`utf8_chunks`-safe) through `oms-redaction-kernel`.
    ///
    /// Preserves non-UTF-8 binary regions while scrubbing embedded PEM blocks, URL credentials,
    /// tokens, JWTs, auth headers, and KV secrets without `U+FFFD` replacement mismatches.
    pub fn scrub_bytes(&self, input: &[u8]) -> Result<Vec<u8>, ObserverError> {
        if input.is_empty() {
            return Ok(Vec::new());
        }

        let explicit = self.explicit_rules.as_slice();
        let mut current = Zeroizing::new(if explicit.is_empty() {
            input.to_vec()
        } else {
            redact_multi_whole_exec(explicit, input).map_err(map_kernel_error)?
        });

        let mut completed = false;
        for _pass in 0..MAX_BUILTIN_REDACTION_PASSES {
            let scan = extract_builtin_rules_bytes(&current, MAX_REDACTION_RULES)?;
            if scan.rules.is_empty() {
                completed = true;
                break;
            }
            let next = redact_multi_whole_exec(scan.rules.as_slice(), &current)
                .map_err(map_kernel_error)?;
            if next == *current {
                return Err(ObserverError::RedactionFailed(
                    "byte-level redaction pass made no progress while secrets were detected"
                        .to_owned(),
                ));
            }
            current = Zeroizing::new(next);
            if !scan.more_detected {
                completed = true;
                break;
            }
        }

        if !completed {
            let residual = extract_builtin_rules_bytes(&current, 1)?;
            if !residual.rules.is_empty() || residual.more_detected {
                return Err(ObserverError::RedactionFailed(format!(
                    "byte payload exceeded maximum of {MAX_BUILTIN_REDACTION_PASSES} redaction passes with unscrubbed secrets remaining"
                )));
            }
        }

        Ok(mem::take(&mut *current))
    }

    /// Recursively scrub secrets across all JSON object keys and string values through
    /// `oms-redaction-kernel`, including sensitive credential object fields (strings, numbers,
    /// arrays, and nested objects under sensitive keys).
    pub fn scrub_json(&self, value: &Value) -> Result<Value, ObserverError> {
        match value {
            Value::String(text) => Ok(Value::String(self.scrub_str(text)?)),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.scrub_json(item)?);
                }
                Ok(Value::Array(out))
            }
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (key, child) in map {
                    let scrubbed_key = self.scrub_str(key)?;
                    let scrubbed_child = if is_sensitive_field_key(key) {
                        self.scrub_sensitive_json_value(child)?
                    } else {
                        self.scrub_json(child)?
                    };
                    out.insert(scrubbed_key, scrubbed_child);
                }
                Ok(Value::Object(out))
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => Ok(value.clone()),
        }
    }

    /// Recursively redact string and number leaves beneath a sensitive JSON key via
    /// `oms-redaction-kernel` (covering multi-value header arrays, numeric PINs/passwords,
    /// and nested credential maps).
    fn scrub_sensitive_json_value(&self, value: &Value) -> Result<Value, ObserverError> {
        match value {
            Value::String(text) => {
                if text.is_empty() || text.trim() == REDACTED_MARKER {
                    Ok(Value::String(text.clone()))
                } else {
                    Ok(Value::String(Self::redact_whole_field_value(text)?))
                }
            }
            Value::Number(num) => {
                let raw = Zeroizing::new(num.to_string());
                Ok(Value::String(Self::redact_whole_field_value(&raw)?))
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.scrub_sensitive_json_value(item)?);
                }
                Ok(Value::Array(out))
            }
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (key, child) in map {
                    out.insert(
                        self.scrub_str(key)?,
                        self.scrub_sensitive_json_value(child)?,
                    );
                }
                Ok(Value::Object(out))
            }
            Value::Null | Value::Bool(_) => Ok(value.clone()),
        }
    }

    /// Scrub all secret material from an [`ItemSpec`] (`payload`, `text_path`, `text_override`,
    /// `provider_item_id`, `created_at`) through `oms-redaction-kernel` before WebSocket egress.
    pub fn scrub_item(&self, item: &ItemSpec) -> Result<ItemSpec, ObserverError> {
        let payload = self.scrub_json(&item.payload)?;
        let text_path = match &item.text_path {
            Some(path) => Some(self.scrub_str(path)?),
            None => None,
        };
        let text_override = match &item.text_override {
            Some(text) => Some(self.scrub_str(text)?),
            None => None,
        };
        let provider_item_id = match &item.provider_item_id {
            Some(provider_id) => Some(self.scrub_str(provider_id)?),
            None => None,
        };
        let created_at = self.scrub_str(&item.created_at)?;
        Ok(ItemSpec {
            id: item.id,
            kind: item.kind,
            role: item.role,
            payload,
            text_path,
            text_override,
            provider_item_id,
            created_at,
        })
    }

    fn redact_whole_field_value(secret: &str) -> Result<String, ObserverError> {
        let rules = compile_whole_secret_rules(secret, MAX_REDACTION_RULES)?;
        if rules.is_empty() {
            return Ok(String::new());
        }
        let redacted_bytes = redact_multi_whole_exec(rules.as_slice(), secret.as_bytes())
            .map_err(map_kernel_error)?;
        String::from_utf8(redacted_bytes).map_err(|_| {
            ObserverError::RedactionFailed(
                "redaction kernel produced non-UTF-8 output for sensitive field value".to_owned(),
            )
        })
    }
}

/// Returns `true` if a JSON field or HTTP header key names a sensitive credential field
/// (e.g. `authorization`, `api_key`, `x-api-key`, `dbPassword`, `aws_secret_access_key`).
pub fn is_sensitive_field_key(raw_key: &str) -> bool {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return false;
    }
    match_sensitive_key_suffix(trimmed).is_some()
}

/// Scrub all built-in secret patterns from UTF-8 text via `oms-redaction-kernel`.
pub fn scrub_text_secrets(input: &str) -> Result<String, ObserverError> {
    SecretScrubber::new().scrub_str(input)
}

/// Scrub all built-in secret patterns from raw bytes (`utf8_chunks`-safe) via `oms-redaction-kernel`.
pub fn scrub_bytes_secrets(input: &[u8]) -> Result<Vec<u8>, ObserverError> {
    SecretScrubber::new().scrub_bytes(input)
}

/// Recursively scrub all built-in secret patterns from a JSON [`Value`] via `oms-redaction-kernel`.
pub fn scrub_json_secrets(value: &Value) -> Result<Value, ObserverError> {
    SecretScrubber::new().scrub_json(value)
}

/// Pre-egress `oms-redaction-kernel` secret scrubber for an observational [`ItemSpec`].
///
/// Scrubs PEM private keys (complete & truncated), provider API tokens, 3-segment JWTs,
/// `Bearer`/`Basic`/`Token` headers, JSON/KV secrets, and arbitrary-scheme URL userinfo across
/// `item.payload`, `item.text_override`, and `item.provider_item_id` before WebSocket
/// serialization and egress (`CS-55`).
pub fn scrub_item_secrets(item: &ItemSpec) -> Result<ItemSpec, ObserverError> {
    SecretScrubber::new().scrub_item(item)
}

fn map_kernel_error(err: RedactionKernelError) -> ObserverError {
    match err {
        RedactionKernelError::EmptyPattern => {
            ObserverError::RedactionFailed("empty literal redaction pattern rejected".to_owned())
        }
        RedactionKernelError::PatternTooLong => ObserverError::RedactionFailed(
            "literal redaction pattern exceeded length cap".to_owned(),
        ),
        RedactionKernelError::InvalidMaxPatternLen => {
            ObserverError::RedactionFailed("invalid redaction max pattern length".to_owned())
        }
    }
}

/// Check whether `haystack` begins with a case-insensitive match for `needle_lower`.
/// Returns `Some(consumed_chars)` on match.
fn match_case_insensitive_prefix(haystack: &[char], needle_lower: &[char]) -> Option<usize> {
    let mut haystack_idx = 0usize;
    let mut needle_idx = 0usize;
    while needle_idx < needle_lower.len() {
        let ch = *haystack.get(haystack_idx)?;
        for lower_ch in ch.to_lowercase() {
            if *needle_lower.get(needle_idx)? != lower_ch {
                return None;
            }
            needle_idx = needle_idx.saturating_add(1);
        }
        haystack_idx = haystack_idx.saturating_add(1);
    }
    Some(haystack_idx)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::items::{ItemKind, ItemRole};

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn explicit_secret_rules_borrow_zeroizing_storage_across_scrubs_and_wipe_on_drop() {
        assert_zeroize_on_drop::<ZeroizingLiteralRules>();
        assert_zeroize_on_drop::<SecretScrubber>();
        assert!(mem::needs_drop::<ZeroizingLiteralRules>());
        assert!(mem::needs_drop::<SecretScrubber>());

        let short_secret = b"corp-explicit-secret";
        let long_secret = b"corp-explicit-secret-extended-9999";
        let extra_secret = b"another-tenant-key-5678";
        let expected_total_bytes = short_secret.len() + long_secret.len() + extra_secret.len();

        let mut scrubber = SecretScrubber::with_secrets([
            short_secret.as_slice(),
            long_secret.as_slice(),
            extra_secret.as_slice(),
        ])
        .expect("register explicit secrets");

        let wiped_on_drop = Arc::new(AtomicUsize::new(0));
        scrubber.explicit_rules.verified_zero_bytes = Some(Arc::clone(&wiped_on_drop));

        let backing_before: Vec<(*const u8, usize)> = scrubber
            .explicit_rules
            .as_slice()
            .iter()
            .map(|rule| (rule.pattern.as_ptr(), rule.pattern.len()))
            .collect();
        assert_eq!(backing_before.len(), 3);

        // Repeated scrub passes across str, bytes, JSON, and ItemSpec must preserve full
        // multi-literal longest-match semantics AND borrow compiled rules in place.
        for _ in 0..4 {
            let scrubbed_str = scrubber
                .scrub_str(
                    "a=corp-explicit-secret-extended-9999 b=corp-explicit-secret c=another-tenant-key-5678 https://alice:pa,ss@example.com/",
                )
                .expect("scrub_str");
            assert_eq!(
                scrubbed_str,
                "a=[REDACTED] b=[REDACTED] c=[REDACTED] https://[REDACTED]@example.com/"
            );

            let mut raw = vec![0xff, 0xfe];
            raw.extend_from_slice(long_secret);
            raw.extend_from_slice(b" ");
            raw.extend_from_slice(short_secret);
            let scrubbed_bytes = scrubber.scrub_bytes(&raw).expect("scrub_bytes");
            assert_eq!(scrubbed_bytes, b"\xff\xfe[REDACTED] [REDACTED]");

            let scrubbed_json = scrubber
                .scrub_json(&json!({
                    "nested": ["corp-explicit-secret-extended-9999", "https://u:p;w@example.com/"]
                }))
                .expect("scrub_json");
            assert_eq!(
                scrubbed_json,
                json!({
                    "nested": ["[REDACTED]", "https://[REDACTED]@example.com/"]
                })
            );

            let scrubbed_item = scrubber
                .scrub_item(&ItemSpec {
                    id: Uuid::from_u128(42),
                    kind: ItemKind::Other,
                    role: Some(ItemRole::Tool),
                    payload: json!({"val": "corp-explicit-secret-extended-9999"}),
                    text_path: Some("$.another-tenant-key-5678".to_owned()),
                    text_override: Some("corp-explicit-secret".to_owned()),
                    provider_item_id: None,
                    created_at: "2026-01-01T00:00:00Z".to_owned(),
                })
                .expect("scrub_item");
            assert_eq!(scrubbed_item.payload, json!({"val": "[REDACTED]"}));
            assert_eq!(scrubbed_item.text_path.as_deref(), Some("$.[REDACTED]"));
            assert_eq!(scrubbed_item.text_override.as_deref(), Some("[REDACTED]"));
        }

        let backing_after: Vec<(*const u8, usize)> = scrubber
            .explicit_rules
            .as_slice()
            .iter()
            .map(|rule| (rule.pattern.as_ptr(), rule.pattern.len()))
            .collect();
        assert_eq!(
            backing_after, backing_before,
            "compiled explicit rules must stay in place without recompilation across scrub passes"
        );
        assert_eq!(wiped_on_drop.load(Ordering::SeqCst), 0);

        // Clone gets independent zeroizing storage; dropping the clone wipes only the clone.
        let mut cloned = scrubber.clone();
        let cloned_wiped = Arc::new(AtomicUsize::new(0));
        cloned.explicit_rules.verified_zero_bytes = Some(Arc::clone(&cloned_wiped));
        let cloned_backing: Vec<(*const u8, usize)> = cloned
            .explicit_rules
            .as_slice()
            .iter()
            .map(|rule| (rule.pattern.as_ptr(), rule.pattern.len()))
            .collect();
        assert_ne!(cloned_backing, backing_before);
        assert_eq!(
            cloned
                .scrub_str("corp-explicit-secret-extended-9999")
                .expect("cloned scrub"),
            REDACTED_MARKER
        );
        drop(cloned);
        assert_eq!(cloned_wiped.load(Ordering::SeqCst), expected_total_bytes);

        // `clone_from` wipes prior explicit rules on the destination before replacing them.
        let prior_secret = b"replaced-prior-secret-1234";
        let mut target =
            SecretScrubber::with_secrets([prior_secret.as_slice()]).expect("register prior");
        let target_wiped = Arc::new(AtomicUsize::new(0));
        target.explicit_rules.verified_zero_bytes = Some(Arc::clone(&target_wiped));
        target.clone_from(&scrubber);
        assert_eq!(target_wiped.load(Ordering::SeqCst), prior_secret.len());
        assert_eq!(
            target
                .scrub_str("replaced-prior-secret-1234 corp-explicit-secret-extended-9999")
                .expect("target scrub after clone_from"),
            "replaced-prior-secret-1234 [REDACTED]"
        );
        drop(target);
        assert_eq!(
            target_wiped.load(Ordering::SeqCst),
            prior_secret.len() + expected_total_bytes
        );

        // Original scrubber remains completely functional until dropped.
        assert_eq!(
            scrubber
                .scrub_str("corp-explicit-secret-extended-9999")
                .expect("original still scrubs"),
            REDACTED_MARKER
        );
        drop(scrubber);
        assert_eq!(wiped_on_drop.load(Ordering::SeqCst), expected_total_bytes);
    }

    #[test]
    fn wipe_patterns_in_place_overwrites_same_backing_allocations_with_zeroes() {
        let secret_one = b"in-place-wipe-secret-alpha";
        let secret_two = b"in-place-wipe-secret-beta-99";
        let mut scrubber =
            SecretScrubber::with_secrets([secret_one.as_slice(), secret_two.as_slice()])
                .expect("register secrets");

        let before: Vec<(*const u8, usize)> = scrubber
            .explicit_rules
            .as_slice()
            .iter()
            .map(|rule| (rule.pattern.as_ptr(), rule.pattern.len()))
            .collect();

        scrubber.explicit_rules.wipe_patterns_in_place();

        let after: Vec<(*const u8, usize)> = scrubber
            .explicit_rules
            .as_slice()
            .iter()
            .map(|rule| (rule.pattern.as_ptr(), rule.pattern.len()))
            .collect();
        assert_eq!(after, before);
        for rule in scrubber.explicit_rules.as_slice() {
            assert_ne!(rule.pattern.len(), 0);
            assert!(
                rule.pattern.iter().all(|&byte| byte == 0),
                "every byte of compiled pattern allocation must be zeroed in place"
            );
        }

        scrubber.zeroize();
        assert_eq!(scrubber.explicit_rule_count(), 0);
        // Built-in detectors remain active even after explicit secrets are zeroized.
        assert_eq!(
            scrubber
                .scrub_str("in-place-wipe-secret-alpha https://alice:pa'ss@example.com/")
                .expect("scrub after zeroize"),
            "in-place-wipe-secret-alpha https://[REDACTED]@example.com/"
        );
    }

    #[test]
    fn builtin_extracted_rule_tables_wipe_secret_bytes_on_drop() {
        let mut scan = extract_builtin_rules_str(
            "https://alice:pa,ss;1@example.com/ and sk-proj-secretBuiltIn12345678",
            MAX_REDACTION_RULES,
        )
        .expect("extract builtin rules");
        assert_eq!(scan.rules.len(), 2);
        let expected_bytes: usize = scan
            .rules
            .as_slice()
            .iter()
            .map(|rule| rule.pattern.len())
            .sum();
        assert!(expected_bytes > 30);

        let wiped = Arc::new(AtomicUsize::new(0));
        scan.rules.verified_zero_bytes = Some(Arc::clone(&wiped));
        drop(scan);
        assert_eq!(wiped.load(Ordering::SeqCst), expected_bytes);

        let mut whole =
            compile_whole_secret_rules("sensitive-field-value-9999", MAX_REDACTION_RULES)
                .expect("compile whole secret");
        let whole_wiped = Arc::new(AtomicUsize::new(0));
        whole.verified_zero_bytes = Some(Arc::clone(&whole_wiped));
        drop(whole);
        assert_eq!(
            whole_wiped.load(Ordering::SeqCst),
            "sensitive-field-value-9999".len()
        );
    }
}
