//! Byte admission, canonicalization and offline schema validation. No I/O.
use crate::{
    Digest,
    commands::{CanonicalDocument, CodecErrorCode, CodecLimits},
};
use serde::{
    Deserializer,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value};
use sha2::{Digest as _, Sha256};
use std::{cell::Cell, collections::BTreeMap, fmt};

/// Input errors never include a source excerpt, arbitrary key or provider text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsonBoundaryError {
    pub code: CodecErrorCode,
    pub line: usize,
    pub column: usize,
}

/// Safe native facts passed to the invocation's diagnostic publisher. Schema
/// locations are taken from the fixed schema, never arbitrary input keys.
#[derive(Clone, Debug)]
pub struct CodecFailure {
    pub code: CodecErrorCode,
    pub field: Option<String>,
    pub schema: Option<Box<crate::SchemaRef>>,
    pub line: usize,
    pub column: usize,
}
impl From<CodecErrorCode> for CodecFailure {
    fn from(code: CodecErrorCode) -> Self {
        Self {
            code,
            field: None,
            schema: None,
            line: 0,
            column: 0,
        }
    }
}
impl From<JsonBoundaryError> for CodecFailure {
    fn from(error: JsonBoundaryError) -> Self {
        Self {
            code: error.code,
            field: None,
            schema: None,
            line: error.line,
            column: error.column,
        }
    }
}

fn error(code: CodecErrorCode) -> JsonBoundaryError {
    JsonBoundaryError {
        code,
        line: 0,
        column: 0,
    }
}

fn decimal(raw: &str) -> Result<u64, JsonBoundaryError> {
    if raw.is_empty()
        || (raw.len() > 1 && raw.starts_with('0'))
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(error(CodecErrorCode::InvalidValue));
    }
    raw.parse().map_err(|_| error(CodecErrorCode::InvalidValue))
}

struct Admission {
    remaining: Cell<u64>,
    max_depth: u32,
    failure: Cell<Option<CodecErrorCode>>,
}

impl Admission {
    fn reject<E: de::Error>(&self, code: CodecErrorCode) -> E {
        self.failure.set(Some(code));
        E::custom("JSON admission rejected")
    }
    fn item<E: de::Error>(&self) -> Result<(), E> {
        let Some(remaining) = self.remaining.get().checked_sub(1) else {
            return Err(self.reject(CodecErrorCode::ResourceLimit));
        };
        self.remaining.set(remaining);
        Ok(())
    }
}

struct Seed<'a> {
    admission: &'a Admission,
    depth: u32,
}
impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<Value, D::Error> {
        if self.depth > self.admission.max_depth {
            return Err(self.admission.reject(CodecErrorCode::ResourceLimit));
        }
        self.admission.item()?;
        decoder.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("one bounded JSON value with unique keys")
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| self.admission.reject(CodecErrorCode::NoncanonicalValue))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.into()))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut output = vec![];
        while let Some(value) = items.next_element_seed(Seed {
            admission: self.admission,
            depth: self.depth + 1,
        })? {
            output.push(value);
        }
        Ok(Value::Array(output))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Value, A::Error> {
        let mut output = Map::new();
        while let Some(key) = fields.next_key::<String>()? {
            self.admission.item()?;
            if output.contains_key(&key) {
                return Err(self.admission.reject(CodecErrorCode::DuplicateKey));
            }
            let value = fields.next_value_seed(Seed {
                admission: self.admission,
                depth: self.depth + 1,
            })?;
            output.insert(key, value);
        }
        Ok(Value::Object(output))
    }
}

pub fn parse_json(bytes: &[u8], limits: &CodecLimits) -> Result<Value, JsonBoundaryError> {
    let max_bytes = decimal(&limits.max_bytes.0)?;
    let max_items = decimal(&limits.max_items.0)?;
    if limits.max_depth == 0 || limits.max_depth > 128 || max_items == 0 {
        return Err(error(CodecErrorCode::ResourceLimit));
    }
    if bytes.len() as u64 > max_bytes {
        return Err(error(CodecErrorCode::ResourceLimit));
    }
    let source = std::str::from_utf8(bytes).map_err(|_| error(CodecErrorCode::InvalidUtf8))?;
    let admission = Admission {
        remaining: Cell::new(max_items),
        max_depth: limits.max_depth,
        failure: Cell::new(None),
    };
    let mut decoder = serde_json::Deserializer::from_str(source);
    let value = Seed {
        admission: &admission,
        depth: 1,
    }
    .deserialize(&mut decoder)
    .map_err(|e| JsonBoundaryError {
        code: admission.failure.get().unwrap_or_else(|| {
            if e.to_string().starts_with("recursion limit exceeded") {
                CodecErrorCode::ResourceLimit
            } else {
                CodecErrorCode::InvalidJson
            }
        }),
        line: e.line(),
        column: e.column(),
    })?;
    decoder.end().map_err(|e| JsonBoundaryError {
        code: CodecErrorCode::TrailingDocument,
        line: e.line(),
        column: e.column(),
    })?;
    Ok(value)
}

pub fn sha256(bytes: &[u8]) -> Digest {
    let digest = Sha256::digest(bytes);
    let mut output = String::from("sha256:");
    for byte in digest {
        use std::fmt::Write;
        write!(&mut output, "{byte:02x}").unwrap();
    }
    Digest(output)
}

pub fn domain_digest(domain: &str, bytes: &[u8]) -> Result<Digest, JsonBoundaryError> {
    if domain.is_empty() || domain.contains('\0') {
        return Err(error(CodecErrorCode::InvalidValue));
    }
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0]);
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut output = String::from("sha256:");
    for byte in digest {
        use std::fmt::Write;
        write!(&mut output, "{byte:02x}").unwrap();
    }
    Ok(Digest(output))
}

/// Never silently round a wire integer into a different canonical meaning.
fn canonical_numbers(value: &Value, depth: u32) -> Result<(), JsonBoundaryError> {
    if depth > 128 {
        return Err(error(CodecErrorCode::ResourceLimit));
    }
    match value {
        Value::Number(n) => {
            if n.as_i64()
                .is_some_and(|n| !(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&n))
                || n.as_u64().is_some_and(|n| n > 9_007_199_254_740_991)
            {
                return Err(error(CodecErrorCode::NoncanonicalValue));
            }
        }
        Value::Array(values) => {
            for v in values {
                canonical_numbers(v, depth + 1)?;
            }
        }
        Value::Object(values) => {
            for v in values.values() {
                canonical_numbers(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn canonical_json(domain: &str, value: &Value) -> Result<CanonicalDocument, JsonBoundaryError> {
    canonical_numbers(value, 1)?;
    let bytes = serde_json_canonicalizer::to_vec(value)
        .map_err(|_| error(CodecErrorCode::NoncanonicalValue))?;
    let digest = domain_digest(domain, &bytes)?;
    Ok(CanonicalDocument { bytes, digest })
}

/// Build only from supplied schema bytes. Even feature unification elsewhere
/// cannot enable network or file retrieval for this validator instance.
pub fn offline_validator(schema: &Value) -> Result<jsonschema::Validator, JsonBoundaryError> {
    jsonschema::draft202012::options()
        .offline()
        .should_validate_formats(true)
        .build(schema)
        .map_err(|_| error(CodecErrorCode::UnresolvedSchema))
}

/// Materialize only reachable definitions from a supplied builtin schema index.
/// The exact resulting bytes are bound by the generated registry reference.
pub fn schema_slice(source: &Value, root: &str) -> Result<Value, JsonBoundaryError> {
    serde_json::to_value(reachable_schema(source, root)?)
        .map_err(|_| error(CodecErrorCode::NoncanonicalValue))
}

#[derive(serde::Serialize)]
struct BorrowedSchema<'a> {
    #[serde(rename = "$schema")]
    dialect: &'static str,
    #[serde(rename = "$ref")]
    entry: String,
    #[serde(rename = "$defs")]
    definitions: BTreeMap<&'a str, &'a Value>,
}

pub(crate) fn canonical_schema_slice(
    domain: &str,
    source: &Value,
    root: &str,
) -> Result<CanonicalDocument, JsonBoundaryError> {
    let schema = reachable_schema(source, root)?;
    for definition in schema.definitions.values() {
        // An individual definition is nested beneath the root and $defs.
        canonical_numbers(definition, 3)?;
    }
    let bytes = serde_json_canonicalizer::to_vec(&schema)
        .map_err(|_| error(CodecErrorCode::NoncanonicalValue))?;
    let digest = domain_digest(domain, &bytes)?;
    Ok(CanonicalDocument { bytes, digest })
}

fn reachable_schema<'a>(
    source: &'a Value,
    root: &str,
) -> Result<BorrowedSchema<'a>, JsonBoundaryError> {
    fn references<'a>(value: &'a Value, found: &mut Vec<&'a str>) {
        match value {
            Value::Object(fields) => {
                if let Some(reference) = fields.get("$ref").and_then(Value::as_str) {
                    found.push(reference);
                }
                for value in fields.values() {
                    references(value, found);
                }
            }
            Value::Array(values) => {
                for value in values {
                    references(value, found);
                }
            }
            _ => {}
        }
    }
    let mut definitions = BTreeMap::new();
    let entry = format!("#/$defs/{root}");
    // Resolve the supplied name against owned schema keys so returned borrows
    // are always tied to the immutable root document.
    let index = source["$defs"]
        .as_object()
        .ok_or_else(|| error(CodecErrorCode::UnresolvedSchema))?;
    let mut pending = vec![entry.as_str()];
    while let Some(reference) = pending.pop() {
        let name = reference
            .strip_prefix("#/$defs/")
            .and_then(|v| v.split('/').next())
            .ok_or_else(|| error(CodecErrorCode::UnresolvedSchema))?;
        if definitions.contains_key(name) {
            continue;
        }
        let (name, definition) = index
            .get_key_value(name)
            .ok_or_else(|| error(CodecErrorCode::UnresolvedSchema))?;
        references(definition, &mut pending);
        definitions.insert(name.as_str(), definition);
    }
    Ok(BorrowedSchema {
        dialect: "https://json-schema.org/draft/2020-12/schema",
        entry,
        definitions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UInt64Decimal;
    use serde_json::json;
    fn limits() -> CodecLimits {
        CodecLimits {
            max_bytes: UInt64Decimal("1048576".into()),
            max_depth: 64,
            max_items: UInt64Decimal("10000".into()),
        }
    }

    #[test]
    fn distinct_raw_failures_have_exact_codes_without_input_echo() {
        for (bytes, code) in [
            (b"{\"x\":\"\xff\"}".as_slice(), CodecErrorCode::InvalidUtf8),
            (
                br#"{"a":1,"\u0061":2}"#.as_slice(),
                CodecErrorCode::DuplicateKey,
            ),
            (b"{}\nnull".as_slice(), CodecErrorCode::TrailingDocument),
            (b"{\"x\":}".as_slice(), CodecErrorCode::InvalidJson),
        ] {
            assert_eq!(parse_json(bytes, &limits()).unwrap_err().code, code);
        }
        assert!(parse_json(br#"{"left":{"x":1},"right":{"x":2}}"#, &limits()).is_ok());
    }

    #[test]
    fn budgets_reject_bytes_nesting_and_items() {
        let mut bounded = limits();
        bounded.max_bytes.0 = "1".into();
        assert_eq!(
            parse_json(b"{}", &bounded).unwrap_err().code,
            CodecErrorCode::ResourceLimit
        );
        let mut bounded = limits();
        bounded.max_depth = 2;
        assert_eq!(
            parse_json(b"[[[]]]", &bounded).unwrap_err().code,
            CodecErrorCode::ResourceLimit
        );
        let mut bounded = limits();
        bounded.max_items.0 = "2".into();
        assert_eq!(
            parse_json(b"[1,2]", &bounded).unwrap_err().code,
            CodecErrorCode::ResourceLimit
        );
    }

    #[test]
    fn canonical_bytes_follow_rfc8785_utf16_and_ecmascript_numbers() {
        let value = parse_json(
            "{\"€\":1,\"😀\":2,\"דּ\":3,\"n\":-0.0,\"small\":1e-7,\"normal\":1e-6}".as_bytes(),
            &limits(),
        )
        .unwrap();
        let result = canonical_json("test", &value).unwrap();
        assert_eq!(
            String::from_utf8(result.bytes).unwrap(),
            "{\"n\":0,\"normal\":0.000001,\"small\":1e-7,\"€\":1,\"😀\":2,\"דּ\":3}"
        );
        assert!(canonical_json("test", &json!(9_007_199_254_740_992_u64)).is_err());
    }

    #[test]
    fn hash_known_vector_and_domains_are_distinct() {
        assert_eq!(
            sha256(b"abc").0,
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(domain_digest("a\0b", b"c").is_err());
        assert_ne!(
            domain_digest("candidate", b"{}").unwrap(),
            domain_digest("plan", b"{}").unwrap()
        );
    }

    #[test]
    fn offline_schema_references_cannot_fetch_file_or_http() {
        for uri in [
            "file:///tmp/migra-untrusted-schema.json",
            "https://example.com/schema.json",
        ] {
            assert_eq!(
                offline_validator(&json!({"$ref":uri})).err().unwrap().code,
                CodecErrorCode::UnresolvedSchema
            );
        }
        assert!(
            offline_validator(&json!({"type":"integer","minimum":1}))
                .unwrap()
                .is_valid(&json!(1))
        );
    }
}
