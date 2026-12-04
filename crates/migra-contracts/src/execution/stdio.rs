//! Admission for the external adapter's bounded, one-message stdio exchange.
use super::{
    AdapterRpcSuccess, InitializeResult, InitializeRpcRequest, OperationKey, STDIO_MAX_FRAME_BYTES,
    STDIO_MAX_JSON_DEPTH, STDIO_PROTOCOL_MAJOR,
};
use crate::{
    UInt64Decimal,
    codec::parse_json,
    commands::{CodecErrorCode, CodecLimits},
};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameViolation {
    Partial,
    Empty,
    TooLarge,
    Bom,
    Utf8,
    EmbeddedNewline,
    DuplicateKey,
    Json,
    ObjectRequired,
    Depth,
    ResponseShape,
    IdentityMismatch,
    CapabilityMismatch,
}

pub fn decode_frame(frame: &[u8]) -> Result<Value, FrameViolation> {
    use FrameViolation as F;
    let bytes = frame
        .strip_suffix(b"\r\n")
        .or_else(|| frame.strip_suffix(b"\n"))
        .ok_or(F::Partial)?;
    if bytes.is_empty() {
        return Err(F::Empty);
    }
    if bytes.len() > STDIO_MAX_FRAME_BYTES as usize {
        return Err(F::TooLarge);
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(F::Bom);
    }
    if bytes.iter().any(|byte| matches!(byte, b'\r' | b'\n')) {
        return Err(F::EmbeddedNewline);
    }
    let value = parse_json(
        bytes,
        &CodecLimits {
            max_bytes: UInt64Decimal(STDIO_MAX_FRAME_BYTES.to_string()),
            // Each scalar may occupy one level below the deepest allowed container.
            max_depth: STDIO_MAX_JSON_DEPTH + 1,
            max_items: UInt64Decimal(STDIO_MAX_FRAME_BYTES.to_string()),
        },
    )
    .map_err(|error| match error.code {
        CodecErrorCode::InvalidUtf8 => F::Utf8,
        CodecErrorCode::DuplicateKey => F::DuplicateKey,
        CodecErrorCode::ResourceLimit => F::Depth,
        _ => F::Json,
    })?;
    if !value.is_object() {
        return Err(F::ObjectRequired);
    }
    fn exceeds_container_depth(value: &Value, remaining: u32) -> bool {
        match value {
            Value::Array(items) => {
                remaining == 0
                    || items
                        .iter()
                        .any(|value| exceeds_container_depth(value, remaining - 1))
            }
            Value::Object(fields) => {
                remaining == 0
                    || fields
                        .values()
                        .any(|value| exceeds_container_depth(value, remaining - 1))
            }
            _ => false,
        }
    }
    if exceeds_container_depth(&value, STDIO_MAX_JSON_DEPTH) {
        return Err(F::Depth);
    }
    Ok(value)
}

pub fn decode_initialize_response(
    frame: &[u8],
    request: &InitializeRpcRequest,
    declared_operations: &[OperationKey],
) -> Result<InitializeResult, FrameViolation> {
    use FrameViolation as F;
    let response: AdapterRpcSuccess<InitializeResult> =
        serde_json::from_value(decode_frame(frame)?).map_err(|_| F::ResponseShape)?;
    let received = response.result;
    let sent = &request.params;
    if response.id != request.id
        || sent.descriptor != sent.profile.descriptor
        || received.protocol_major.0 != STDIO_PROTOCOL_MAJOR
        || received.protocol_major != sent.protocol_major
        || received.protocol_minor.0 > sent.protocol_minor.0
        || received.descriptor != sent.descriptor
        || received.profile != sent.profile
    {
        return Err(F::IdentityMismatch);
    }
    fn operation_key(operation: &OperationKey) -> (&str, &str, u32) {
        (
            &operation.namespace.0,
            &operation.name.0,
            operation.semantic_revision.0,
        )
    }
    let allowed: std::collections::BTreeSet<_> =
        declared_operations.iter().map(operation_key).collect();
    let mut claimed = std::collections::BTreeSet::new();
    if received.supported_operations.iter().any(|operation| {
        let key = operation_key(operation);
        !claimed.insert(key) || !allowed.contains(&key)
    }) {
        return Err(F::CapabilityMismatch);
    }
    Ok(received)
}
