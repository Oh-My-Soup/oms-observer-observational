//! RFC 9562 `UUIDv8` content-addressed `ItemSpec` normalization
//! (parity with `items.ts` and `protocol.ts` of the TypeScript plugin `observational`).
//!
//! Normalizes [`TrajectoryEvent`] payloads with mandatory pre-egress `oms-redaction-kernel`
//! secret scrubbing (`CS-55`) and deterministic OS-username masking BEFORE deriving the
//! content-addressed `UUIDv8` item identifier.

use std::collections::BTreeMap;

use oms_contracts::TrajectoryEvent;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::mask::{REDACTED_MARKER, SecretScrubber, UsernameMasker};

/// Observational ingest item kind (matches `protocol.ts` `ItemKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Message,
    Reasoning,
    ToolCall,
    ToolResult,
    Compaction,
    Other,
}

impl ItemKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Reasoning => "reasoning",
            Self::ToolCall => "tool_call",
            Self::ToolResult => "tool_result",
            Self::Compaction => "compaction",
            Self::Other => "other",
        }
    }
}

/// Observational ingest item role (matches `protocol.ts` `ItemRole`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemRole {
    System,
    User,
    Assistant,
    Tool,
}

/// Content-addressed observational item streamed over the ingest WebSocket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemSpec {
    pub id: Uuid,
    pub kind: ItemKind,
    pub role: Option<ItemRole>,
    pub payload: Value,
    #[serde(rename = "textPath")]
    pub text_path: Option<String>,
    #[serde(rename = "textOverride")]
    pub text_override: Option<String>,
    #[serde(rename = "providerItemId")]
    pub provider_item_id: Option<String>,
    #[serde(rename = "createdAt")]
    pub created_at: String,
}

/// Serialize a JSON value canonically with recursively sorted object keys and no extra whitespace.
///
/// Ensures identical semantic JSON objects hash identically regardless of key insertion order.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(flag) => {
            if *flag {
                "true".to_owned()
            } else {
                "false".to_owned()
            }
        }
        Value::Number(number) => number.to_string(),
        Value::String(text) => serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_owned()),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let parts: Vec<String> = sorted
                .into_iter()
                .map(|(key, child)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_owned()),
                        canonical_json(child)
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

/// Derive a deterministic RFC 9562 `UUIDv8` (`version = 8`, `variant = RFC 4122 / 0b10`)
/// from the SHA-256 digest of `input` (bit-exact parity with `items.ts::uuidFromHash`).
pub fn uuidv8_from_sha256(input: &[u8]) -> Uuid {
    let digest = Sha256::digest(input);
    let mut bytes = [0_u8; 16];
    for (byte, hashed) in bytes.iter_mut().zip(digest.iter()) {
        *byte = *hashed;
    }
    // RFC 9562 §5.8: version 8 in high 4 bits of octet 6 (`0b1000xxxx`).
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    // RFC 9562 §4.1: RFC 4122 variant in high 2 bits of octet 8 (`0b10xxxxxx`).
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// Compute a deterministic content-addressed RFC 9562 `UUIDv8` from canonical `(kind, content)`.
///
/// Identical `(kind, content)` pairs ALWAYS yield the exact same `UUIDv8` across reconnects,
/// restarts, and `welcome.knownItemIds` deduplication checks.
pub fn content_addressed_item_id(kind: ItemKind, content: &Value) -> Uuid {
    let canonical_input = format!("{}\n{}", kind.as_str(), canonical_json(content));
    uuidv8_from_sha256(canonical_input.as_bytes())
}

/// Format Unix epoch milliseconds as an ISO-8601 / RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
#[expect(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "days are at most u64::MAX / 86_400_000, day-of-era is in 0..146_097 and year-of-era in 0..400"
)]
pub fn format_unix_ms_iso8601(unix_ms: u64) -> String {
    let total_secs = unix_ms / 1_000;
    let millis = unix_ms % 1_000;
    let days_since_epoch = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (exact proleptic Gregorian UTC calendar).
    let z_days = days_since_epoch.saturating_add(719_468);
    let era = if z_days >= 0 {
        z_days
    } else {
        z_days.saturating_sub(146_096)
    } / 146_097;
    let doe = z_days.saturating_sub(era.saturating_mul(146_097)) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year_base = (yoe as i64).saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(365 * yoe + yoe / 4 - yoe / 100);
    let month_prime = (5 * doy + 2) / 153;
    let day = doy.saturating_sub((153 * month_prime + 2) / 5) + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime.saturating_sub(9)
    };
    let year = if month <= 2 {
        year_base.saturating_add(1)
    } else {
        year_base
    };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn infer_text_location(payload: &Value) -> (Option<String>, Option<String>) {
    let Some(obj) = payload.as_object() else {
        return (None, None);
    };
    if let Some(Value::String(_)) = obj.get("text") {
        return (Some("$.text".to_owned()), None);
    }
    if let Some(Value::String(thinking)) = obj.get("thinking") {
        return if thinking.trim().is_empty() {
            (None, None)
        } else {
            (Some("$.thinking".to_owned()), None)
        };
    }
    if let Some(Value::String(_)) = obj.get("summary") {
        return (Some("$.summary".to_owned()), None);
    }
    match obj.get("content") {
        Some(Value::String(_)) => (Some("$.content".to_owned()), None),
        Some(Value::Array(parts)) => {
            let mut text_indices = Vec::new();
            for (idx, part) in parts.iter().enumerate() {
                if part.get("type").and_then(Value::as_str) == Some("text") {
                    text_indices.push(idx);
                }
            }
            match text_indices.as_slice() {
                [] => (None, None),
                [only] => (Some(format!("$.content[{only}].text")), None),
                many => {
                    let joined = many
                        .iter()
                        .filter_map(|&idx| {
                            parts
                                .get(idx)
                                .and_then(|part| part.get("text"))
                                .and_then(Value::as_str)
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    (None, Some(joined))
                }
            }
        }
        _ => (None, None),
    }
}

fn parse_known_role(role: &str) -> Option<(&'static str, ItemRole)> {
    match role.trim().to_ascii_lowercase().as_str() {
        "system" => Some(("system", ItemRole::System)),
        "developer" => Some(("developer", ItemRole::System)),
        "user" => Some(("user", ItemRole::User)),
        "assistant" => Some(("assistant", ItemRole::Assistant)),
        "tool" => Some(("tool", ItemRole::Tool)),
        "toolresult" => Some(("toolresult", ItemRole::Tool)),
        "tool_result" => Some(("tool_result", ItemRole::Tool)),
        _ => None,
    }
}

fn parse_known_category(category: &str) -> Option<(&'static str, ItemKind, ItemRole)> {
    match category.trim().to_ascii_lowercase().as_str() {
        "message" => Some(("message", ItemKind::Message, ItemRole::User)),
        "user_message" => Some(("user_message", ItemKind::Message, ItemRole::User)),
        "assistant_message" => Some(("assistant_message", ItemKind::Message, ItemRole::Assistant)),
        "system_message" => Some(("system_message", ItemKind::Message, ItemRole::System)),
        "reasoning" => Some(("reasoning", ItemKind::Reasoning, ItemRole::Assistant)),
        "thinking" => Some(("thinking", ItemKind::Reasoning, ItemRole::Assistant)),
        "tool_call" => Some(("tool_call", ItemKind::ToolCall, ItemRole::Assistant)),
        "toolcall" => Some(("toolcall", ItemKind::ToolCall, ItemRole::Assistant)),
        "tool_result" => Some(("tool_result", ItemKind::ToolResult, ItemRole::Tool)),
        "toolresult" => Some(("toolresult", ItemKind::ToolResult, ItemRole::Tool)),
        "compaction" => Some(("compaction", ItemKind::Compaction, ItemRole::User)),
        "compaction_summary" => Some(("compaction_summary", ItemKind::Compaction, ItemRole::User)),
        _ => None,
    }
}

fn canonical_known_content_part_type(part_type: &str) -> Option<&'static str> {
    match part_type {
        "text" => Some("text"),
        "thinking" => Some("thinking"),
        "reasoning" => Some("reasoning"),
        "tool_use" => Some("tool_use"),
        "tool_call" => Some("tool_call"),
        "tool_result" => Some("tool_result"),
        "image" => Some("image"),
        "image_url" => Some("image_url"),
        _ => None,
    }
}

fn canonical_known_envelope_type(envelope_type: &str) -> Option<&'static str> {
    parse_known_category(envelope_type)
        .map(|(canonical, _, _)| canonical)
        .or_else(|| canonical_known_content_part_type(envelope_type))
        .or_else(|| (envelope_type == "other").then_some("other"))
}

fn is_reserved_envelope_key(key: &str) -> bool {
    matches!(
        key,
        "role"
            | "category"
            | "text"
            | "thinking"
            | "summary"
            | "content"
            | "type"
            | "providerItemId"
            | "provider_item_id"
    )
}

fn is_reserved_content_part_key(key: &str) -> bool {
    matches!(key, "type" | "text" | "thinking" | "summary")
}

fn mask_category(category: &str, masker: &UsernameMasker, scrubber: &SecretScrubber) -> String {
    parse_known_category(category).map_or_else(
        || {
            let cleaned = scrubber
                .scrub_str(category)
                .unwrap_or_else(|_| REDACTED_MARKER.to_owned());
            masker.mask_text(&cleaned)
        },
        |(canonical, _, _)| canonical.to_owned(),
    )
}

fn mask_content_part_object(
    map: &Map<String, Value>,
    masker: &UsernameMasker,
) -> Map<String, Value> {
    let mut out = Map::with_capacity(map.len());
    for (key, value) in map {
        if !is_reserved_content_part_key(key) {
            out.insert(masker.mask_text(key), masker.mask_json(value));
        }
    }
    for (key, value) in map {
        if is_reserved_content_part_key(key) {
            let masked_value = match (key.as_str(), value) {
                ("type", Value::String(part_type)) => Value::String(
                    canonical_known_content_part_type(part_type)
                        .map_or_else(|| masker.mask_text(part_type), str::to_owned),
                ),
                _ => masker.mask_json(value),
            };
            out.insert(key.clone(), masked_value);
        }
    }
    out
}

fn mask_content_parts(parts: &[Value], masker: &UsernameMasker) -> Value {
    Value::Array(
        parts
            .iter()
            .map(|part| match part {
                Value::Object(map) => Value::Object(mask_content_part_object(map, masker)),
                other => masker.mask_json(other),
            })
            .collect(),
    )
}

fn mask_envelope_value(
    key: &str,
    value: &Value,
    masker: &UsernameMasker,
    scrubber: &SecretScrubber,
) -> Value {
    match (key, value) {
        ("role", Value::String(role)) => Value::String(parse_known_role(role).map_or_else(
            || masker.mask_text(role),
            |(canonical, _)| canonical.to_owned(),
        )),
        ("category", Value::String(category)) => {
            Value::String(mask_category(category, masker, scrubber))
        }
        ("type", Value::String(envelope_type)) => Value::String(
            canonical_known_envelope_type(envelope_type)
                .map_or_else(|| masker.mask_text(envelope_type), str::to_owned),
        ),
        ("content", Value::Array(parts)) => mask_content_parts(parts, masker),
        _ => masker.mask_json(value),
    }
}

fn mask_envelope_object(
    map: &Map<String, Value>,
    masker: &UsernameMasker,
    scrubber: &SecretScrubber,
) -> Map<String, Value> {
    let mut out = Map::with_capacity(map.len());
    // Mask non-reserved keys first so a custom placeholder cannot overwrite a preserved
    // protocol envelope key from the input.
    for (key, value) in map {
        if !is_reserved_envelope_key(key) {
            out.insert(masker.mask_text(key), masker.mask_json(value));
        }
    }
    for (key, value) in map {
        if is_reserved_envelope_key(key) {
            out.insert(
                key.clone(),
                mask_envelope_value(key, value, masker, scrubber),
            );
        }
    }
    out
}

fn classify_category(category: &str, payload: &Value) -> (ItemKind, Option<ItemRole>) {
    let inferred_role = payload
        .get("role")
        .and_then(Value::as_str)
        .and_then(parse_known_role)
        .map(|(_, role)| role);

    match parse_known_category(category) {
        Some((_, kind, default_role)) => (kind, inferred_role.or(Some(default_role))),
        None => (ItemKind::Other, inferred_role),
    }
}

impl ItemSpec {
    /// Construct a content-addressed [`ItemSpec`] directly from `(kind, role, content)`.
    pub fn from_content(
        kind: ItemKind,
        role: Option<ItemRole>,
        content: Value,
        created_at_unix_ms: u64,
    ) -> Self {
        let id = content_addressed_item_id(kind, &content);
        let (text_path, text_override) = infer_text_location(&content);
        let provider_item_id = content
            .get("providerItemId")
            .or_else(|| content.get("provider_item_id"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        Self {
            id,
            kind,
            role,
            payload: content,
            text_path,
            text_override,
            provider_item_id,
            created_at: format_unix_ms_iso8601(created_at_unix_ms),
        }
    }

    /// Normalize, secret-scrub via `oms-redaction-kernel`, and username-mask an OMS
    /// [`TrajectoryEvent`] into a content-addressed `UUIDv8` [`ItemSpec`].
    pub fn from_trajectory_event(event: &TrajectoryEvent, masker: &UsernameMasker) -> Self {
        Self::from_trajectory_event_with_scrubber(event, masker, &SecretScrubber::new())
    }

    /// Normalize, secret-scrub using an explicit [`SecretScrubber`] (`oms-redaction-kernel`),
    /// and username-mask an OMS [`TrajectoryEvent`] into a content-addressed `UUIDv8` [`ItemSpec`].
    pub fn from_trajectory_event_with_scrubber(
        event: &TrajectoryEvent,
        masker: &UsernameMasker,
        scrubber: &SecretScrubber,
    ) -> Self {
        // Classify BEFORE masking/scrubbing: `ItemKind` and `ItemRole` are closed enums that
        // cannot leak secrets or usernames, whereas masking first corrupts protocol tokens when
        // the username matches a category, role, or envelope key (such as `"user"`).
        let (kind, role) = classify_category(&event.category, &event.redacted_payload_json);
        let normalized_category = mask_category(&event.category, masker, scrubber);

        // Scrub secrets through `oms-redaction-kernel` FIRST (failing closed if scrubbing fails),
        // then mask OS username occurrences before deriving the content-addressed UUIDv8.
        let payload = match scrubber.scrub_json(&event.redacted_payload_json) {
            Ok(Value::Object(map)) => {
                let mut masked_map = mask_envelope_object(&map, masker, scrubber);
                masked_map
                    .entry("category".to_owned())
                    .or_insert_with(|| Value::String(normalized_category));
                Value::Object(masked_map)
            }
            Ok(Value::Array(parts)) => {
                let mut map = Map::new();
                map.insert("category".to_owned(), Value::String(normalized_category));
                map.insert("content".to_owned(), mask_content_parts(&parts, masker));
                Value::Object(map)
            }
            Ok(other) => {
                let mut map = Map::new();
                map.insert("category".to_owned(), Value::String(normalized_category));
                map.insert("content".to_owned(), masker.mask_json(&other));
                Value::Object(map)
            }
            Err(_) => {
                // Fail closed: never emit unscrubbed payload bytes if bounded redaction fails.
                let mut map = Map::new();
                map.insert("category".to_owned(), Value::String(normalized_category));
                map.insert("text".to_owned(), Value::String(REDACTED_MARKER.to_owned()));
                Value::Object(map)
            }
        };

        Self::from_content(kind, role, payload, event.timestamp_unix_ms)
    }
}
