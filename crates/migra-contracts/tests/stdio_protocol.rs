//! A bounded, test-only framing oracle. It supplements the shared raw JSON
//! duplicate-key tests; it is not a transport, streaming parser or sandbox.
use migra_contracts::execution::{STDIO_MAX_FRAME_BYTES, STDIO_MAX_JSON_DEPTH};
use serde_json::{Value, json};

#[derive(Debug, Eq, PartialEq)]
enum FrameViolation {
    Partial,
    Empty,
    TooLarge,
    Bom,
    Utf8,
    EmbeddedNewline,
    Json,
    ObjectRequired,
    Depth,
}

fn container_depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(container_depth).max().unwrap_or(0),
        Value::Object(fields) => 1 + fields.values().map(container_depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn frame_shape(frame: &[u8]) -> Result<Value, FrameViolation> {
    let payload = frame
        .strip_suffix(b"\r\n")
        .or_else(|| frame.strip_suffix(b"\n"))
        .ok_or(FrameViolation::Partial)?;
    if payload.is_empty() {
        return Err(FrameViolation::Empty);
    }
    if payload.len() > STDIO_MAX_FRAME_BYTES as usize {
        return Err(FrameViolation::TooLarge);
    }
    if payload.starts_with(b"\xef\xbb\xbf") {
        return Err(FrameViolation::Bom);
    }
    if std::str::from_utf8(payload).is_err() {
        return Err(FrameViolation::Utf8);
    }
    if payload.contains(&b'\n') || payload.contains(&b'\r') {
        return Err(FrameViolation::EmbeddedNewline);
    }
    let value: Value = serde_json::from_slice(payload).map_err(|_| FrameViolation::Json)?;
    if !value.is_object() {
        return Err(FrameViolation::ObjectRequired);
    }
    if container_depth(&value) > STDIO_MAX_JSON_DEPTH as usize {
        return Err(FrameViolation::Depth);
    }
    Ok(value)
}

#[test]
fn utf8_object_frames_accept_lf_and_crlf_but_no_partial_or_raw_log() {
    let text = "{\"jsonrpc\":\"2.0\",\"id\":\"rpc:1\",\"이름\":\"preview/한글-A\"}";
    assert_eq!(
        frame_shape(format!("{text}\n").as_bytes()).unwrap(),
        frame_shape(format!("{text}\r\n").as_bytes()).unwrap()
    );
    assert_eq!(frame_shape(text.as_bytes()), Err(FrameViolation::Partial));
    for bytes in [b"log: started\n".as_slice(), b"{} {}\n", b"{\"a\":}\n"] {
        assert_eq!(frame_shape(bytes), Err(FrameViolation::Json));
    }
    for bytes in [b"[]\n".as_slice(), b"null\n", b"[{},{}]\n"] {
        assert_eq!(frame_shape(bytes), Err(FrameViolation::ObjectRequired));
    }
}

#[test]
fn bom_blank_invalid_unicode_and_multiple_lines_are_rejected() {
    assert_eq!(frame_shape(b"\n"), Err(FrameViolation::Empty));
    assert_eq!(frame_shape(b"\r\n"), Err(FrameViolation::Empty));
    assert_eq!(frame_shape(b"\xef\xbb\xbf{}\n"), Err(FrameViolation::Bom));
    assert_eq!(
        frame_shape(b"{\"x\":\"\xff\"}\n"),
        Err(FrameViolation::Utf8)
    );
    assert_eq!(
        frame_shape(b"{}\n{}\n"),
        Err(FrameViolation::EmbeddedNewline)
    );
    assert_eq!(
        frame_shape(b"{\r\"x\":1}\n"),
        Err(FrameViolation::EmbeddedNewline)
    );
    assert_eq!(
        frame_shape(b"{\"x\":\"\\n\\r\"}\n").unwrap(),
        json!({"x":"\n\r"})
    );
    // A lone JSON Unicode surrogate is valid UTF-8 text but invalid JSON Unicode.
    assert_eq!(
        frame_shape(b"{\"x\":\"\\ud800\"}\n"),
        Err(FrameViolation::Json)
    );
}

#[test]
fn the_frame_budget_counts_utf8_payload_bytes_excluding_line_terminator() {
    let mut exact = Vec::from(b"{}".as_slice());
    exact.resize(STDIO_MAX_FRAME_BYTES as usize, b' ');
    exact.extend_from_slice(b"\r\n");
    assert_eq!(frame_shape(&exact).unwrap(), json!({}));
    exact.insert(2, b' ');
    assert_eq!(frame_shape(&exact), Err(FrameViolation::TooLarge));
    let characters = "한".repeat((STDIO_MAX_FRAME_BYTES as usize / 3) + 1);
    let multibyte = format!("{{\"x\":\"{characters}\"}}\n");
    assert!(characters.chars().count() < STDIO_MAX_FRAME_BYTES as usize);
    assert_eq!(
        frame_shape(multibyte.as_bytes()),
        Err(FrameViolation::TooLarge)
    );
}

#[test]
fn json_container_depth_has_an_exact_boundary() {
    let nested = |depth: usize| {
        let mut text = "{\"a\":".repeat(depth);
        text.push('0');
        text.push_str(&"}".repeat(depth));
        text.push('\n');
        text
    };
    assert!(frame_shape(nested(STDIO_MAX_JSON_DEPTH as usize).as_bytes()).is_ok());
    assert_eq!(
        frame_shape(nested(STDIO_MAX_JSON_DEPTH as usize + 1).as_bytes()),
        Err(FrameViolation::Depth)
    );
}
