//! Fixed offline validation at the catalog persistence boundary.
use crate::codec::{self, JsonBoundaryError};
use std::sync::OnceLock;

pub fn validate_catalog_record(value: &serde_json::Value) -> Result<(), JsonBoundaryError> {
    static VALIDATOR: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    let validator = VALIDATOR
        .get_or_init(|| {
            let document = serde_json::from_str(include_str!("../schemas/storage-v1.schema.json"))
                .map_err(|_| JsonBoundaryError {
                    code: crate::commands::CodecErrorCode::UnresolvedSchema,
                    line: 0,
                    column: 0,
                })?;
            codec::offline_validator(&codec::schema_slice(&document, "CatalogRecord")?)
        })
        .as_ref()
        .map_err(Clone::clone)?;
    if validator.is_valid(value) {
        Ok(())
    } else {
        Err(JsonBoundaryError {
            code: crate::commands::CodecErrorCode::InvalidValue,
            line: 0,
            column: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn operation_journal_has_a_closed_body_without_fabricated_artifact_refs() {
        let record = json!({"key":{"kind":"operation","id":"original"},"revision":"generation:journal",
            "body":{"kind":"operation","value":{"kind":"committed","commit":{"generation":"generation","changed":[]},
                "payload_digest":format!("sha256:{}", "a".repeat(64))}}});
        assert!(validate_catalog_record(&record).is_ok());
        let mut unknown = record.clone();
        unknown["body"]["value"]["unrecognized"] = json!(true);
        assert!(validate_catalog_record(&unknown).is_err());
        let mut malformed = record;
        malformed["body"]["value"]["payload_digest"] = json!("not-a-digest");
        assert!(validate_catalog_record(&malformed).is_err());
    }
}
