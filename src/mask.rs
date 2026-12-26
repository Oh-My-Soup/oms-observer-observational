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

use std::{collections::HashSet, fmt};

use oms_redaction_kernel::{LiteralRule, RedactionKernelError, redact_multi_whole_exec};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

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

#[derive(Clone)]
struct SecretLiteralRule {
    pattern: Zeroizing<Vec<u8>>,
    replacement: Vec<u8>,
}

/// Mandatory pre-egress secret scrubber backed by `oms-redaction-kernel` (`CS-55`).
///
/// Explicit caller-registered secret literals are zeroized on drop and omitted from [`fmt::Debug`].
#[derive(Clone)]
pub struct SecretScrubber {
    explicit_rules: Vec<SecretLiteralRule>,
}

impl Default for SecretScrubber {
    fn default() -> Self {
        Self::new()
    }
}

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
            explicit_rules: Vec::new(),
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
        if self
            .explicit_rules
            .iter()
            .any(|existing| existing.pattern.as_slice() == secret)
        {
            return Ok(());
        }
        if self.explicit_rules.len() >= MAX_REDACTION_RULES {
            return Err(ObserverError::CapacityExceeded(format!(
                "scrubber reached maximum of {MAX_REDACTION_RULES} registered secret rules"
            )));
        }
        self.explicit_rules.push(SecretLiteralRule {
            pattern: Zeroizing::new(secret.to_vec()),
            replacement: REDACTED_MARKER.as_bytes().to_vec(),
        });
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

        let explicit = self.compiled_explicit_rules();
        let mut current = if explicit.is_empty() {
            input.to_owned()
        } else {
            let scrubbed_bytes =
                redact_multi_whole_exec(&explicit, input.as_bytes()).map_err(map_kernel_error)?;
            String::from_utf8(scrubbed_bytes).map_err(|_| {
                ObserverError::RedactionFailed(
                    "redaction kernel produced non-UTF-8 output for UTF-8 input".to_owned(),
                )
            })?
        };

        let mut completed = false;
        for _pass in 0..MAX_BUILTIN_REDACTION_PASSES {
            let scan = extract_builtin_rules_str(&current, MAX_REDACTION_RULES)?;
            if scan.rules.is_empty() {
                completed = true;
                break;
            }
            let next_bytes = redact_multi_whole_exec(&scan.rules, current.as_bytes())
                .map_err(map_kernel_error)?;
            let next = String::from_utf8(next_bytes).map_err(|_| {
                ObserverError::RedactionFailed(
                    "redaction kernel produced non-UTF-8 output during built-in pass".to_owned(),
                )
            })?;
            if next == current {
                return Err(ObserverError::RedactionFailed(
                    "built-in redaction pass made no progress while secrets were detected"
                        .to_owned(),
                ));
            }
            current = next;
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

        Ok(current)
    }

    /// Scrub arbitrary raw byte buffers (`utf8_chunks`-safe) through `oms-redaction-kernel`.
    ///
    /// Preserves non-UTF-8 binary regions while scrubbing embedded PEM blocks, URL credentials,
    /// tokens, JWTs, auth headers, and KV secrets without `U+FFFD` replacement mismatches.
    pub fn scrub_bytes(&self, input: &[u8]) -> Result<Vec<u8>, ObserverError> {
        if input.is_empty() {
            return Ok(Vec::new());
        }

        let explicit = self.compiled_explicit_rules();
        let mut current = if explicit.is_empty() {
            input.to_vec()
        } else {
            redact_multi_whole_exec(&explicit, input).map_err(map_kernel_error)?
        };

        let mut completed = false;
        for _pass in 0..MAX_BUILTIN_REDACTION_PASSES {
            let scan = extract_builtin_rules_bytes(&current, MAX_REDACTION_RULES)?;
            if scan.rules.is_empty() {
                completed = true;
                break;
            }
            let next = redact_multi_whole_exec(&scan.rules, &current).map_err(map_kernel_error)?;
            if next == current {
                return Err(ObserverError::RedactionFailed(
                    "byte-level redaction pass made no progress while secrets were detected"
                        .to_owned(),
                ));
            }
            current = next;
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

        Ok(current)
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
                let raw = num.to_string();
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
        let redacted_bytes =
            redact_multi_whole_exec(&rules, secret.as_bytes()).map_err(map_kernel_error)?;
        String::from_utf8(redacted_bytes).map_err(|_| {
            ObserverError::RedactionFailed(
                "redaction kernel produced non-UTF-8 output for sensitive field value".to_owned(),
            )
        })
    }

    fn compiled_explicit_rules(&self) -> Vec<LiteralRule> {
        self.explicit_rules
            .iter()
            .map(|rule| LiteralRule::new(rule.pattern.to_vec(), rule.replacement.clone()))
            .collect()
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
