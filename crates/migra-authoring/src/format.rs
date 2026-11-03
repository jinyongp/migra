//! Formatting produces replacement bytes only. The source-write port owns CAS.
use crate::{
    AuthoringBoundaryFailure as Failure,
    toml::{self, ParsedToml, ReadFailure, ReadLimits},
};

#[derive(Clone, Debug)]
pub struct FormattedSource {
    pub bytes: Vec<u8>,
    pub changed: bool,
    pub original_digest: migra_contracts::Digest,
    pub formatted_digest: migra_contracts::Digest,
}
#[derive(Debug, Eq, PartialEq)]
struct Attachment {
    text: String,
    pointer: Option<String>,
    inline: bool,
}
fn failure(kind: Failure) -> ReadFailure {
    ReadFailure {
        kind,
        range: None,
        pointer: None,
        related: vec![],
    }
}
fn attachments(raw: &str, parsed: &ParsedToml) -> Vec<Attachment> {
    let leaves = parsed
        .source_map
        .iter()
        .filter(|entry| {
            parsed
                .value
                .pointer(&entry.pointer)
                .is_some_and(|value| !value.is_object() && !value.is_array())
        })
        .flat_map(|entry| {
            entry
                .ranges
                .iter()
                .map(move |range| (&entry.pointer, range))
        })
        .collect::<Vec<_>>();
    taplo::parser::parse(raw)
        .into_syntax()
        .descendants_with_tokens()
        .filter_map(|element| {
            let token = element.into_token()?;
            if token.kind() != taplo::syntax::SyntaxKind::COMMENT {
                return None;
            }
            let start = u32::from(token.text_range().start()) as usize;
            let end = u32::from(token.text_range().end()) as usize;
            let line_start = raw[..start].rfind('\n').map_or(0, |index| index + 1);
            let previous = leaves
                .iter()
                .filter(|(_, range)| range.raw_end <= start && range.raw_end >= line_start)
                .max_by_key(|(_, range)| range.raw_end);
            let next = leaves
                .iter()
                .filter(|(_, range)| range.raw_start >= end)
                .min_by_key(|(_, range)| range.raw_start);
            Some(Attachment {
                text: token.text().to_string(),
                pointer: previous.or(next).map(|(pointer, _)| (*pointer).clone()),
                inline: previous.is_some(),
            })
        })
        .collect()
}

/// Default formatting never sorts declarations or changes decoded values.
/// Comment text, order and attachment to scalar fields must remain identical.
pub fn source(bytes: &[u8], limits: ReadLimits) -> Result<FormattedSource, ReadFailure> {
    let before = toml::parse(bytes, limits)?;
    let raw = std::str::from_utf8(bytes).map_err(|_| failure(Failure::InvalidUtf8))?;
    let formatted = taplo::formatter::format(raw, Default::default());
    let after = toml::parse(formatted.as_bytes(), limits)?;
    if before.value != after.value {
        return Err(failure(Failure::FormatSemanticChange));
    }
    if attachments(raw, &before) != attachments(&formatted, &after) {
        return Err(failure(Failure::CommentAttachmentChanged));
    }
    Ok(FormattedSource {
        changed: bytes != formatted.as_bytes(),
        original_digest: migra_contracts::codec::sha256(bytes),
        formatted_digest: migra_contracts::codec::sha256(formatted.as_bytes()),
        bytes: formatted.into_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn format_preserves_order_comments_table_attachment_and_literal_interpolation() {
        let raw = b"# first\r\n[[items]]\r\nid='one' # inline\r\n[items.value]\r\nx=1\r\n# second\r\n[[items]]\r\nid='two'\r\n[items.value]\r\nx=2\r\nliteral='${unchanged}'\r\n";
        let formatted = source(raw, ReadLimits::default()).unwrap();
        assert!(formatted.changed);
        assert_eq!(
            toml::parse(raw, ReadLimits::default()).unwrap().value,
            toml::parse(&formatted.bytes, ReadLimits::default())
                .unwrap()
                .value
        );
        assert!(
            !source(&formatted.bytes, ReadLimits::default())
                .unwrap()
                .changed
        );
    }
    #[test]
    fn strings_with_comment_characters_remain_literal_and_inputs_are_bounded() {
        let raw = b"text='# not a comment'\narray=[1,2,3] # keep\n";
        let formatted = source(raw, ReadLimits::default()).unwrap();
        assert!(
            String::from_utf8(formatted.bytes)
                .unwrap()
                .contains("# not a comment")
        );
        assert_eq!(
            source(
                raw,
                ReadLimits {
                    max_bytes: 1,
                    ..ReadLimits::default()
                }
            )
            .unwrap_err()
            .kind,
            Failure::BudgetExceeded
        );
    }
}
