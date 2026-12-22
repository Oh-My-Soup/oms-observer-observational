//! RFC 9562 `UUIDv8` content-addressed `ItemSpec` normalization
//! (parity with `items.ts` and `protocol.ts` of the TypeScript plugin `observational`).

use std::collections::BTreeMap;

use oms_contracts::TrajectoryEvent;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::mask::UsernameMasker;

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
#[expect(
    clippy::expect_used,
    reason = "serializing a string to JSON in memory cannot fail"
)]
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
        Value::String(text) => serde_json::to_string(text).expect("string JSON serialization"),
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
                        serde_json::to_string(key).expect("key JSON serialization"),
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
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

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

fn classify_category(category: &str, payload: &Value) -> (ItemKind, Option<ItemRole>) {
    let lower = category.trim().to_ascii_lowercase();
    let role_hint = payload
        .get("role")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let inferred_role = match role_hint.as_deref() {
        Some("system" | "developer") => Some(ItemRole::System),
        Some("user") => Some(ItemRole::User),
        Some("assistant") => Some(ItemRole::Assistant),
        Some("tool" | "toolresult" | "tool_result") => Some(ItemRole::Tool),
        _ => None,
    };

    match lower.as_str() {
        "message" | "user_message" => (ItemKind::Message, inferred_role.or(Some(ItemRole::User))),
        "assistant_message" => (
            ItemKind::Message,
            inferred_role.or(Some(ItemRole::Assistant)),
        ),
        "system_message" => (ItemKind::Message, inferred_role.or(Some(ItemRole::System))),
        "reasoning" | "thinking" => (
            ItemKind::Reasoning,
            inferred_role.or(Some(ItemRole::Assistant)),
        ),
        "tool_call" | "toolcall" => (
            ItemKind::ToolCall,
            inferred_role.or(Some(ItemRole::Assistant)),
        ),
        "tool_result" | "toolresult" => {
            (ItemKind::ToolResult, inferred_role.or(Some(ItemRole::Tool)))
        }
        "compaction" | "compaction_summary" => {
            (ItemKind::Compaction, inferred_role.or(Some(ItemRole::User)))
        }
        _ => (ItemKind::Other, inferred_role),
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

    /// Normalize and username-mask an OMS [`TrajectoryEvent`] into a content-addressed `UUIDv8` [`ItemSpec`].
    pub fn from_trajectory_event(event: &TrajectoryEvent, masker: &UsernameMasker) -> Self {
        let masked_payload = masker.mask_json(&event.redacted_payload_json);
        let masked_category = masker.mask_text(&event.category);
        let (kind, role) = classify_category(&masked_category, &masked_payload);

        // Normalize into a stable object payload carrying category + masked payload so
        // identical content hashes to the exact same UUIDv8 across reconnects and retries.
        let payload = match masked_payload {
            Value::Object(mut map) => {
                map.entry("category".to_owned())
                    .or_insert_with(|| Value::String(masked_category));
                Value::Object(map)
            }
            other => {
                let mut map = Map::new();
                map.insert("category".to_owned(), Value::String(masked_category));
                map.insert("content".to_owned(), other);
                Value::Object(map)
            }
        };

        Self::from_content(kind, role, payload, event.timestamp_unix_ms)
    }
}
