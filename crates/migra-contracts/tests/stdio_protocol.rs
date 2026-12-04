//! Byte and identity checks at the production stdio admission boundary.
use migra_contracts::execution::{
    STDIO_MAX_FRAME_BYTES, STDIO_MAX_JSON_DEPTH,
    stdio::{FrameViolation, decode_frame as frame_shape},
};
use serde_json::json;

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
    assert_eq!(
        frame_shape(b"{\"outer\":{\"id\":1,\"id\":2}}\n"),
        Err(FrameViolation::DuplicateKey)
    );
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
