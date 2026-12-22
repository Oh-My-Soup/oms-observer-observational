//! Deterministic OS-username masker (parity with `mask.ts` of the TypeScript plugin
//! `observational`).
//!
//! Derives a deterministic three-word hyphenated placeholder from the SHA-256 digest of
//! the username (or session seed) and recursively scrubs case-insensitive occurrences of
//! the username across all JSON string values AND object keys without corrupting JSON structure.

use std::collections::HashSet;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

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
        guard += 1;
        if offset + 2 > digest.len() {
            digest = Sha256::digest(digest);
            offset = 0;
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "the digest is rehashed above unless `offset + 2 <= digest.len()`"
        )]
        let idx = u16::from_be_bytes([digest[offset], digest[offset + 1]]) as usize
            % PLACEHOLDER_WORDS.len();
        offset += 2;
        #[expect(
            clippy::indexing_slicing,
            reason = "`idx` is reduced modulo `PLACEHOLDER_WORDS.len()`"
        )]
        let word = PLACEHOLDER_WORDS[idx];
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
        let mut i = 0;

        while let Some(rest @ &[first, ..]) = chars.get(i..) {
            if let Some(advance) = match_case_insensitive_prefix(rest, needle) {
                out.push_str(&self.placeholder);
                i += advance;
            } else {
                out.push(first);
                i += 1;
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

/// Check whether `haystack` begins with a case-insensitive match for `needle_lower`.
/// Returns `Some(consumed_chars)` on match.
fn match_case_insensitive_prefix(haystack: &[char], needle_lower: &[char]) -> Option<usize> {
    let mut h_idx = 0;
    let mut n_idx = 0;
    while n_idx < needle_lower.len() {
        let ch = *haystack.get(h_idx)?;
        for lc in ch.to_lowercase() {
            if *needle_lower.get(n_idx)? != lc {
                return None;
            }
            n_idx += 1;
        }
        h_idx += 1;
    }
    Some(h_idx)
}
