//! Versioned NDJSON-over-stdio framing (`protocol_version: 1`, `16 MiB` line cap) for external state resolvers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain::ExternalItemState;

/// Wire protocol version negotiated during `hello` handshake.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum permitted byte length of one NDJSON response line (`16 MiB`).
pub const MAX_NDJSON_LINE_BYTES: usize = 16 * 1024 * 1024;

const STATE_OPEN: &str = "open";
const STATE_CLOSED_FIXED: &str = "closed_fixed";
const STATE_CLOSED_OTHER: &str = "closed_other";

/// Error encoding or decoding a versioned NDJSON resolver frame.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NdjsonError {
    /// Wire line exceeded [`MAX_NDJSON_LINE_BYTES`].
    #[error("NDJSON response exceeded {limit}-byte line cap")]
    LineTooLarge {
        /// Enforced byte limit.
        limit: usize,
    },
    /// JSON serialization or deserialization failed.
    #[error("invalid NDJSON frame: {0}")]
    MalformedJson(String),
    /// Resolver returned a mismatched `protocol_version`.
    #[error("unsupported resolver protocol_version {got} (expected {expected})")]
    UnsupportedVersion {
        /// Reported protocol version.
        got: u32,
        /// Required protocol version.
        expected: u32,
    },
    /// Resolver reported a structured application error.
    #[error("resolver returned error: {0}")]
    RemoteError(String),
}

/// Encodes the initial `hello` handshake NDJSON request line (without trailing newline).
///
/// # Errors
///
/// Returns [`NdjsonError::MalformedJson`] if serialization fails.
pub fn encode_hello_request() -> Result<String, NdjsonError> {
    let request = HelloRequest {
        protocol_version: PROTOCOL_VERSION,
        op: "hello",
    };
    serde_json::to_string(&request).map_err(|error| NdjsonError::MalformedJson(error.to_string()))
}

/// Encodes a `resolve_batch` NDJSON request line for `item_ids` (without trailing newline).
///
/// # Errors
///
/// Returns [`NdjsonError::MalformedJson`] if serialization fails.
pub fn encode_resolve_batch_request(item_ids: &[String]) -> Result<String, NdjsonError> {
    let request = ResolveBatchRequest {
        protocol_version: PROTOCOL_VERSION,
        op: "resolve_batch",
        ids: item_ids,
    };
    serde_json::to_string(&request).map_err(|error| NdjsonError::MalformedJson(error.to_string()))
}

/// Encodes a clean `shutdown` NDJSON request line (without trailing newline).
///
/// # Errors
///
/// Returns [`NdjsonError::MalformedJson`] if serialization fails.
pub fn encode_shutdown_request() -> Result<String, NdjsonError> {
    let request = ShutdownRequest {
        protocol_version: PROTOCOL_VERSION,
        op: "shutdown",
    };
    serde_json::to_string(&request).map_err(|error| NdjsonError::MalformedJson(error.to_string()))
}

/// Decodes and validates a `hello` handshake NDJSON response line.
///
/// # Errors
///
/// Returns [`NdjsonError`] on oversized line, malformed JSON, wrong protocol version, or error payload.
pub fn decode_hello_response(line: &str) -> Result<u32, NdjsonError> {
    ensure_line_size(line)?;
    let response: HelloResponse = serde_json::from_str(line.trim())
        .map_err(|error| NdjsonError::MalformedJson(error.to_string()))?;
    if let Some(remote_error) = response.error {
        return Err(NdjsonError::RemoteError(remote_error));
    }
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(NdjsonError::UnsupportedVersion {
            got: response.protocol_version,
            expected: PROTOCOL_VERSION,
        });
    }
    Ok(response.protocol_version)
}

/// Decodes a `resolve_batch` NDJSON response line into canonical [`ExternalItemState`] entries.
///
/// Unknown or unrecognized item states fail closed to [`ExternalItemState::Unknown`].
///
/// # Errors
///
/// Returns [`NdjsonError`] on oversized line, malformed JSON, wrong protocol version, or error payload.
pub fn decode_resolve_batch_response(
    line: &str,
) -> Result<BTreeMap<String, ExternalItemState>, NdjsonError> {
    ensure_line_size(line)?;
    let response: ResolveBatchResponse = serde_json::from_str(line.trim())
        .map_err(|error| NdjsonError::MalformedJson(error.to_string()))?;
    if let Some(remote_error) = response.error {
        return Err(NdjsonError::RemoteError(remote_error));
    }
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(NdjsonError::UnsupportedVersion {
            got: response.protocol_version,
            expected: PROTOCOL_VERSION,
        });
    }
    let items = response.items.ok_or_else(|| {
        NdjsonError::MalformedJson(
            "resolve_batch response missing required `items` field".to_owned(),
        )
    })?;
    let mut resolved = BTreeMap::new();
    for (item_id, wire_item) in items {
        resolved.insert(item_id, map_wire_state(wire_item));
    }
    Ok(resolved)
}

const fn ensure_line_size(line: &str) -> Result<(), NdjsonError> {
    if line.len() > MAX_NDJSON_LINE_BYTES {
        return Err(NdjsonError::LineTooLarge {
            limit: MAX_NDJSON_LINE_BYTES,
        });
    }
    Ok(())
}

#[derive(Serialize)]
struct HelloRequest<'a> {
    protocol_version: u32,
    op: &'a str,
}

#[derive(Serialize)]
struct ResolveBatchRequest<'a> {
    protocol_version: u32,
    op: &'a str,
    ids: &'a [String],
}

#[derive(Serialize)]
struct ShutdownRequest<'a> {
    protocol_version: u32,
    op: &'a str,
}

#[derive(Deserialize)]
struct HelloResponse {
    protocol_version: u32,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct ResolveBatchResponse {
    protocol_version: u32,
    #[serde(default)]
    items: Option<BTreeMap<String, WireItemState>>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct WireItemState {
    state: String,
    #[serde(default)]
    assigned_to_me: bool,
    #[serde(default)]
    priority: Option<String>,
}

fn map_wire_state(wire: WireItemState) -> ExternalItemState {
    match wire.state.to_ascii_lowercase().as_str() {
        STATE_OPEN => ExternalItemState::Open {
            assigned_to_me: wire.assigned_to_me,
            priority: wire.priority.unwrap_or_default(),
        },
        STATE_CLOSED_FIXED => ExternalItemState::ClosedFixed,
        STATE_CLOSED_OTHER => ExternalItemState::ClosedOther,
        _ => ExternalItemState::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_requests_and_validates_hello_version() {
        let hello = encode_hello_request().unwrap();
        let batch = encode_resolve_batch_request(&["12345".to_owned()]).unwrap();
        let ok_reply = decode_hello_response(r#"{"protocol_version":1}"#).unwrap();
        let bad_version = decode_hello_response(r#"{"protocol_version":2}"#);

        assert!(hello.contains(r#""op":"hello""#));
        assert!(batch.contains(r#""ids":["12345"]"#));
        assert_eq!(ok_reply, PROTOCOL_VERSION);
        assert!(matches!(
            bad_version,
            Err(NdjsonError::UnsupportedVersion {
                got: 2,
                expected: 1
            })
        ));
    }

    #[test]
    fn decodes_all_states_and_fails_closed_on_unknown_state_string() {
        let line = concat!(
            r#"{"protocol_version":1,"items":{"#,
            r#""10":{"state":"open","assigned_to_me":true,"priority":"P1"},"#,
            r#""20":{"state":"closed_fixed"},"#,
            r#""30":{"state":"closed_other"},"#,
            r#""40":{"state":"unrecognized_future_state"}"#,
            r#"}}"#,
        );
        let resolved = decode_resolve_batch_response(line).unwrap();

        assert_eq!(
            resolved.get("10"),
            Some(&ExternalItemState::Open {
                assigned_to_me: true,
                priority: "P1".to_owned(),
            })
        );
        assert_eq!(resolved.get("20"), Some(&ExternalItemState::ClosedFixed));
        assert_eq!(resolved.get("30"), Some(&ExternalItemState::ClosedOther));
        assert_eq!(resolved.get("40"), Some(&ExternalItemState::Unknown));
    }
}
