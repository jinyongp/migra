//! Byte-boundary conformance oracle, not a product decoder.
//! Schema validation starts after this check; a Value has already lost duplicate keys.

use migra_contracts::commands::CodecErrorCode;
use serde::Deserializer;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use std::{cell::Cell, collections::BTreeSet, fmt};

struct UniqueJson<'a>(&'a Cell<bool>);

impl<'de> DeserializeSeed<'de> for UniqueJson<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        struct UniqueVisitor<'a>(&'a Cell<bool>);
        impl<'de> Visitor<'de> for UniqueVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("one JSON value with unique object keys")
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
                Ok(())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
                Ok(())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
                Ok(())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
                Ok(())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
                Ok(())
            }
            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
                while items.next_element_seed(UniqueJson(self.0))?.is_some() {}
                Ok(())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<(), A::Error> {
                let mut names = BTreeSet::new();
                while let Some(name) = fields.next_key::<String>()? {
                    if !names.insert(name) {
                        self.0.set(true);
                        // Never reflect an arbitrary input key in a public diagnostic.
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    fields.next_value_seed(UniqueJson(self.0))?;
                }
                Ok(())
            }
        }
        decoder.deserialize_any(UniqueVisitor(self.0))
    }
}

fn strict_document(bytes: &[u8]) -> Result<(), CodecErrorCode> {
    let text = std::str::from_utf8(bytes).map_err(|_| CodecErrorCode::InvalidUtf8)?;
    let duplicate = Cell::new(false);
    let mut decoder = serde_json::Deserializer::from_str(text);
    UniqueJson(&duplicate)
        .deserialize(&mut decoder)
        .map_err(|_| {
            if duplicate.get() {
                CodecErrorCode::DuplicateKey
            } else {
                CodecErrorCode::InvalidJson
            }
        })?;
    decoder.end().map_err(|_| CodecErrorCode::TrailingDocument)
}

#[test]
fn distinct_byte_failures_require_their_exact_native_and_public_diagnostic() {
    use migra_contracts::failure_scenarios::{FailureObservation, FailureScenarioPolicy};
    let parsed = taplo::parser::parse(include_str!("../policy/failure-scenarios.toml"));
    assert!(parsed.errors.is_empty());
    let dom = parsed.into_dom();
    dom.validate().unwrap();
    let policy: FailureScenarioPolicy =
        serde_json::from_value(serde_json::to_value(dom).unwrap()).unwrap();
    for (bytes, native, cause, public) in [
        (
            b"{\"x\":\"\xff\"}".as_slice(),
            CodecErrorCode::InvalidUtf8,
            FailureObservation::InputEncodingNotUtf8,
            "migra.input.invalid_utf8",
        ),
        (
            br#"{"a":1,"\u0061":2}"#.as_slice(),
            CodecErrorCode::DuplicateKey,
            FailureObservation::ObjectMemberRepeated,
            "migra.input.duplicate_key",
        ),
        (
            b"{}\nnull".as_slice(),
            CodecErrorCode::TrailingDocument,
            FailureObservation::JsonTrailingValueObserved,
            "migra.input.trailing_document",
        ),
        (
            b"{\"x\":}".as_slice(),
            CodecErrorCode::InvalidJson,
            FailureObservation::JsonGrammarRejected,
            "migra.input.invalid_json",
        ),
    ] {
        assert_eq!(strict_document(bytes), Err(native));
        let requirements: Vec<_> = policy
            .rules
            .iter()
            .filter(|rule| rule.observation == cause)
            .collect();
        assert_eq!(
            requirements.len(),
            1,
            "a byte violation has one exact requirement"
        );
        assert_eq!(requirements[0].diagnostic.0, public);
    }
}

#[test]
fn nested_and_escaped_duplicate_keys_are_rejected_before_schema_decode() {
    for invalid in [
        r#"{"outcome":"succeeded","outcome":"failed"}"#,
        r#"{"parameters":{"contract":{"kind":"text_safe","value":"a"},"contract":{"kind":"text_safe","value":"b"}}}"#,
        r#"{"related":[{"kind":"none","kind":"source_span"}]}"#,
        r#"{"a":1,"\u0061":2}"#,
        r#"{"parameters":{"x":true,"x":false}}"#,
    ] {
        assert!(strict_document(invalid.as_bytes()).is_err());
    }
    assert!(strict_document(br#"{"left":{"x":1},"right":{"x":2}}"#).is_ok());
}

#[test]
fn bytes_must_be_utf8_and_exactly_one_complete_json_document() {
    for invalid in [
        b"{} {}".as_slice(),
        b"{}\nnull",
        b"{} trailing",
        b"{\"x\":}",
        b"{\"x\":1,}",
        b"[NaN]",
        b"[Infinity]",
        b"/* comment */{}",
        b"\xef\xbb\xbf{}",
        b"{\"x\":\"\xff\"}",
        b"\"\xed\xa0\x80\"",
    ] {
        assert!(strict_document(invalid).is_err());
    }
    assert!(strict_document(" {\"이름\": [null, true, false, 1, -1, 0.5]}\n".as_bytes()).is_ok());
}

#[test]
fn checked_in_json_sources_pass_the_byte_boundary_check() {
    for directory in ["fixtures", "schemas"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(directory);
        for file in std::fs::read_dir(path).unwrap() {
            let path = file.unwrap().path();
            if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
                assert!(
                    strict_document(&std::fs::read(&path).unwrap()).is_ok(),
                    "invalid raw JSON {}",
                    path.display()
                );
            }
        }
    }
}
