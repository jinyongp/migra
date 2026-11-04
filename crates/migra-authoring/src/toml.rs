//! Bounded, offline TOML reading. Raw bytes and source ranges are preserved;
//! parsing does not resolve files, execute interpolation or confer core proofs.
use crate::AuthoringBoundaryFailure as Failure;
use migra_contracts::{codec, documents::AuthoredDocument};
use serde_json::Value;
use taplo::dom::KeyOrIndex;

pub const NORMALIZED_DOMAIN: &str = "migra/authored-document/1/jcs-rfc8785-v1";

#[derive(Clone, Copy, Debug)]
pub struct ReadLimits {
    pub max_bytes: usize,
    pub max_nodes: usize,
    pub max_depth: usize,
    pub max_string_bytes: usize,
}
impl Default for ReadLimits {
    fn default() -> Self {
        Self {
            max_bytes: 1024 * 1024,
            max_nodes: 65_536,
            max_depth: 64,
            max_string_bytes: 262_144,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceRange {
    pub raw_start: usize,
    pub raw_end: usize,
    pub line: usize,
    /// One-based Unicode scalar column; offsets remain UTF-8 byte offsets.
    pub column: usize,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MappedValue {
    pub pointer: String,
    pub ranges: Vec<SourceRange>,
}
#[derive(Clone, Debug)]
pub struct ReadFailure {
    pub kind: Failure,
    pub range: Option<SourceRange>,
    pub pointer: Option<String>,
    pub related: Vec<SourceRange>,
}
#[derive(Clone, Debug)]
pub struct ParsedToml {
    pub value: Value,
    pub source_map: Vec<MappedValue>,
}
#[derive(Clone, Debug)]
pub struct ReadDocument {
    pub document: AuthoredDocument,
    /// Includes schema-defined structural defaults through the typed carrier.
    pub normalized: Value,
    pub canonical: migra_contracts::commands::CanonicalDocument,
    pub raw_digest: migra_contracts::Digest,
    pub source_map: Vec<MappedValue>,
}
fn fail(kind: Failure) -> ReadFailure {
    ReadFailure {
        kind,
        range: None,
        pointer: None,
        related: vec![],
    }
}
fn range(raw: &str, start: usize, end: usize) -> SourceRange {
    let prefix = &raw[..start];
    let line_start = prefix.rfind('\n').map_or(0, |i| i + 1);
    SourceRange {
        raw_start: start,
        raw_end: end,
        line: prefix.bytes().filter(|b| *b == b'\n').count() + 1,
        column: raw[line_start..start].chars().count() + 1,
    }
}
fn parse_view(raw: &str) -> (String, Vec<usize>) {
    let bytes = raw.as_bytes();
    let mut view = Vec::with_capacity(bytes.len());
    let mut offsets = Vec::with_capacity(bytes.len() + 1);
    let mut i = 0;
    while i < bytes.len() {
        offsets.push(i);
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            view.push(b'\n');
            i += 2;
        } else {
            view.push(bytes[i]);
            i += 1;
        }
    }
    offsets.push(bytes.len());
    (
        String::from_utf8(view).expect("removing CR from UTF-8 preserves UTF-8"),
        offsets,
    )
}
// Taplo's recursive parser/DOM must never receive unbounded nesting. Scan only
// lexical boundaries here; Taplo remains responsible for TOML syntax/semantics.
fn preflight(view: &str, limits: ReadLimits) -> Result<(), ReadFailure> {
    let bytes = view.as_bytes();
    let mut i = 0;
    let mut quote = None;
    let mut multiline = false;
    let mut nesting = 0usize;
    let mut dots = 0usize;
    let cap = limits.max_depth.min(128);
    while i < bytes.len() {
        let byte = bytes[i];
        if let Some(delimiter) = quote {
            if delimiter == b'"' && byte == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if byte == delimiter {
                if !multiline {
                    quote = None;
                } else if bytes
                    .get(i..i + 3)
                    .is_some_and(|v| v.iter().all(|b| *b == delimiter))
                {
                    let count = bytes[i..].iter().take_while(|b| **b == delimiter).count();
                    quote = None;
                    i += count;
                    continue;
                }
            }
        } else {
            match byte {
                b'"' | b'\'' => {
                    quote = Some(byte);
                    multiline = bytes
                        .get(i..i + 3)
                        .is_some_and(|v| v.iter().all(|b| *b == byte));
                    if multiline {
                        i += 3;
                        continue;
                    }
                }
                b'#' => {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                b'[' | b'{' => {
                    nesting += 1;
                    if nesting > cap {
                        return Err(fail(Failure::BudgetExceeded));
                    }
                }
                b']' | b'}' => nesting = nesting.saturating_sub(1),
                b'.' => {
                    dots += 1;
                    if dots > cap {
                        return Err(fail(Failure::BudgetExceeded));
                    }
                }
                b'\n' | b'=' | b',' => dots = 0,
                _ => {}
            }
        }
        i += 1;
    }
    Ok(())
}
fn check(
    value: &Value,
    limits: ReadLimits,
    depth: usize,
    count: &mut usize,
) -> Result<(), ReadFailure> {
    *count = count.saturating_add(1);
    if depth > limits.max_depth || *count > limits.max_nodes {
        return Err(fail(Failure::BudgetExceeded));
    }
    match value {
        Value::Null => return Err(fail(Failure::UnsupportedTomlValue)),
        Value::Number(number)
            if !number
                .as_i64()
                .is_some_and(|v| (-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&v)) =>
        {
            return Err(fail(Failure::UnsafeInteger));
        }
        Value::String(v) if v.len() > limits.max_string_bytes => {
            return Err(fail(Failure::BudgetExceeded));
        }
        Value::Array(values) => {
            for value in values {
                check(value, limits, depth + 1, count)?;
            }
        }
        Value::Object(fields) => {
            for (key, value) in fields {
                if key.len() > limits.max_string_bytes {
                    return Err(fail(Failure::BudgetExceeded));
                }
                check(value, limits, depth + 1, count)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Parse the public literal profile without assuming an authored-document kind.
pub fn parse(bytes: &[u8], limits: ReadLimits) -> Result<ParsedToml, ReadFailure> {
    if bytes.len() > limits.max_bytes || bytes.len() > u32::MAX as usize {
        return Err(fail(Failure::BudgetExceeded));
    }
    let raw = std::str::from_utf8(bytes).map_err(|_| fail(Failure::InvalidUtf8))?;
    let (view, offsets) = parse_view(raw);
    preflight(&view, limits)?;
    let parsed = taplo::parser::parse(&view);
    if let Some(error) = parsed.errors.first() {
        let start = u32::from(error.range.start()) as usize;
        let end = u32::from(error.range.end()) as usize;
        return Err(ReadFailure {
            kind: Failure::TomlSyntax,
            range: Some(range(raw, offsets[start], offsets[end])),
            pointer: None,
            related: vec![],
        });
    }
    let dom = parsed.into_dom();
    if let Err(mut errors) = dom.validate() {
        let mut failure = fail(Failure::DuplicateDefinition);
        if let Some(taplo::dom::Error::ConflictingKeys { key, other }) = errors.next() {
            let locate = |key: &taplo::dom::node::Key| {
                key.text_ranges()
                    .map(|r| {
                        range(
                            raw,
                            offsets[u32::from(r.start()) as usize],
                            offsets[u32::from(r.end()) as usize],
                        )
                    })
                    .collect::<Vec<_>>()
            };
            let mut ranges = locate(&key);
            ranges.extend(locate(&other));
            ranges.sort_by_key(|r| r.raw_start);
            failure.range = ranges.last().cloned();
            failure.related = ranges.into_iter().rev().skip(1).collect();
        }
        return Err(failure);
    }
    let mut source_map = Vec::new();
    for (keys, node) in dom.flat_iter() {
        if source_map.len() >= limits.max_nodes || keys.len() > limits.max_depth {
            return Err(fail(Failure::BudgetExceeded));
        }
        let pointer = keys
            .iter()
            .map(|key| match key {
                KeyOrIndex::Key(key) => {
                    format!("/{}", key.value().replace('~', "~0").replace('/', "~1"))
                }
                KeyOrIndex::Index(index) => format!("/{index}"),
            })
            .collect::<String>();
        let ranges = node
            .text_ranges(false)
            .map(|r| {
                range(
                    raw,
                    offsets[u32::from(r.start()) as usize],
                    offsets[u32::from(r.end()) as usize],
                )
            })
            .collect::<Vec<_>>();
        if node.is_float() || node.is_date() {
            return Err(ReadFailure {
                kind: Failure::UnsupportedTomlValue,
                range: ranges.first().cloned(),
                pointer: Some(pointer),
                related: vec![],
            });
        }
        source_map.push(MappedValue { pointer, ranges });
    }
    let value = serde_json::to_value(dom).map_err(|_| fail(Failure::UnsupportedTomlValue))?;
    check(&value, limits, 0, &mut 0)?;
    Ok(ParsedToml { value, source_map })
}

pub fn read(bytes: &[u8], limits: ReadLimits) -> Result<ReadDocument, ReadFailure> {
    let parsed = parse(bytes, limits)?;
    let kind = parsed
        .value
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| fail(Failure::UnknownDocumentKind))?;
    if ![
        "migra.project",
        "migra.change",
        "migra.fragment",
        "migra.values",
        "migra.targets",
        "migra.test_suite",
    ]
    .contains(&kind)
    {
        return Err(fail(Failure::UnknownDocumentKind));
    }
    if kind == "migra.project" {
        if let Some(field) = migra_contracts::documents::FORBIDDEN_PROJECT_VERSION_FIELDS
            .iter()
            .find(|field| parsed.value.get(**field).is_some())
        {
            let mut issue = fail(Failure::ProjectInlineVersion);
            issue.pointer = Some(format!("/{field}"));
            issue.range = parsed
                .source_map
                .iter()
                .find(|entry| Some(&entry.pointer) == issue.pointer.as_ref())
                .and_then(|entry| entry.ranges.first())
                .cloned();
            return Err(issue);
        }
    } else if parsed.value.get("dsl_version").and_then(Value::as_u64) != Some(1) {
        return Err(fail(Failure::UnsupportedDslVersion));
    }
    migra_contracts::document_codec::validate(&parsed.value).map_err(|issue| {
        let location = issue
            .pointer
            .as_ref()
            .and_then(|pointer| {
                parsed
                    .source_map
                    .iter()
                    .find(|entry| &entry.pointer == pointer)
            })
            .and_then(|entry| entry.ranges.first())
            .cloned();
        ReadFailure {
            kind: if issue.unknown_field {
                Failure::UnknownSemanticField
            } else {
                Failure::TypeMismatch
            },
            range: location,
            pointer: issue.pointer,
            related: vec![],
        }
    })?;
    let document: AuthoredDocument =
        serde_json::from_value(parsed.value).map_err(|_| fail(Failure::UnknownSemanticField))?;
    let normalized =
        serde_json::to_value(&document).map_err(|_| fail(Failure::UnknownSemanticField))?;
    let canonical = codec::canonical_json(NORMALIZED_DOMAIN, &normalized)
        .map_err(|_| fail(Failure::UnsafeInteger))?;
    Ok(ReadDocument {
        document,
        normalized,
        canonical,
        raw_digest: codec::sha256(bytes),
        source_map: parsed.source_map,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_crlf_and_quoted_keys_map_to_exact_raw_values() {
        let raw = "name = \"한글\"\r\nvalue = 3\r\n\"a/b~c\" = 7\r\n";
        let parsed = parse(raw.as_bytes(), ReadLimits::default()).unwrap();
        let name = parsed
            .source_map
            .iter()
            .find(|e| e.pointer == "/name")
            .unwrap();
        assert_eq!(
            name.ranges[0],
            SourceRange {
                raw_start: 7,
                raw_end: 15,
                line: 1,
                column: 8
            }
        );
        let value = parsed
            .source_map
            .iter()
            .find(|e| e.pointer == "/value")
            .unwrap();
        assert_eq!(
            &raw[value.ranges[0].raw_start..value.ranges[0].raw_end],
            "3"
        );
        assert_eq!(value.ranges[0].line, 2);
        assert_eq!(value.ranges[0].column, 9);
        assert!(parsed.source_map.iter().any(|e| e.pointer == "/a~1b~0c"));
    }
    #[test]
    fn physical_newlines_normalize_but_escapes_do_not() {
        let lf = parse(b"s = '''a\nb'''\ne = \"\\r\\n\"\n", ReadLimits::default()).unwrap();
        let crlf = parse(
            b"s = '''a\r\nb'''\r\ne = \"\\r\\n\"\r\n",
            ReadLimits::default(),
        )
        .unwrap();
        assert_eq!(lf.value, crlf.value);
        assert_eq!(lf.value["e"], "\r\n");
    }
    #[test]
    fn closed_profile_refuses_duplicates_non_integer_literals_and_budgets() {
        for (raw, expected) in [
            (&b"x = 1\nx = 2\n"[..], Failure::DuplicateDefinition),
            (&b"x = 1.5\n"[..], Failure::UnsupportedTomlValue),
            (&b"x = 2026-01-01\n"[..], Failure::UnsupportedTomlValue),
            (&b"x = 9007199254740992\n"[..], Failure::UnsafeInteger),
        ] {
            assert_eq!(
                parse(raw, ReadLimits::default()).unwrap_err().kind,
                expected
            );
        }
        assert_eq!(
            parse(
                b"x=1",
                ReadLimits {
                    max_bytes: 2,
                    ..ReadLimits::default()
                }
            )
            .unwrap_err()
            .kind,
            Failure::BudgetExceeded
        );
        let duplicate = parse(b"x=1\r\nx=2\r\n", ReadLimits::default()).unwrap_err();
        assert_eq!(duplicate.range.unwrap().line, 2);
        assert_eq!(duplicate.related[0].line, 1);
        let deep = format!("x={}0{}", "[".repeat(1024), "]".repeat(1024));
        assert_eq!(
            parse(deep.as_bytes(), ReadLimits::default())
                .unwrap_err()
                .kind,
            Failure::BudgetExceeded
        );
        assert!(
            parse(
                b"x='[[[[[[[[[[' # [[[\n",
                ReadLimits {
                    max_depth: 2,
                    ..ReadLimits::default()
                }
            )
            .is_ok()
        );
    }
    #[test]
    fn shipped_documents_read_with_arbitrary_environment_names_and_no_inline_config_version() {
        for fixture in [
            include_bytes!("../fixtures/project.toml").as_slice(),
            include_bytes!("../fixtures/change.toml").as_slice(),
            include_bytes!("../fixtures/fragment.toml").as_slice(),
            include_bytes!("../fixtures/values.toml").as_slice(),
            include_bytes!("../fixtures/rollout.targets.toml").as_slice(),
            include_bytes!("../fixtures/labels.migra-test.toml").as_slice(),
        ] {
            read(fixture, ReadLimits::default()).unwrap();
        }
        let raw = format!("{}\nversion=1\n", include_str!("../fixtures/project.toml"));
        // Place the forbidden field at the root, before any table headers.
        let raw = format!("version=1\n{}", raw);
        assert_eq!(
            read(raw.as_bytes(), ReadLimits::default())
                .unwrap_err()
                .kind,
            Failure::ProjectInlineVersion
        );
    }
}
