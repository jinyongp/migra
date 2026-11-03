//! Offline admission of authored documents against the shipped closed schema.
use crate::codec::{self, JsonBoundaryError};
use serde_json::Value;
use std::sync::OnceLock;

#[derive(Clone, Debug)]
pub struct DocumentIssue {
    pub cause: JsonBoundaryError,
    pub pointer: Option<String>,
    pub unknown_field: bool,
}
pub fn validate(value: &Value) -> Result<(), DocumentIssue> {
    static VALIDATORS: [OnceLock<Result<jsonschema::Validator, JsonBoundaryError>>; 6] =
        [const { OnceLock::new() }; 6];
    let kind = value.get("kind").and_then(Value::as_str);
    let (index, definition) = match kind {
        Some("migra.project") => (0, "ProjectDocument"),
        Some("migra.change") => (1, "ChangeDocument"),
        Some("migra.fragment") => (2, "FragmentDocument"),
        Some("migra.values") => (3, "ValuesDocument"),
        Some("migra.targets") => (4, "TargetsDocument"),
        Some("migra.test_suite") => (5, "TestSuiteDocument"),
        _ => {
            return Err(DocumentIssue {
                cause: JsonBoundaryError {
                    code: crate::commands::CodecErrorCode::InvalidValue,
                    line: 0,
                    column: 0,
                },
                pointer: Some("/kind".into()),
                unknown_field: false,
            });
        }
    };
    let validator = VALIDATORS[index]
        .get_or_init(|| {
            let source = serde_json::from_str(include_str!("../schemas/documents-v1.schema.json"))
                .map_err(|_| JsonBoundaryError {
                    code: crate::commands::CodecErrorCode::UnresolvedSchema,
                    line: 0,
                    column: 0,
                })?;
            codec::offline_validator(&codec::schema_slice(&source, definition)?)
        })
        .as_ref()
        .map_err(|cause| DocumentIssue {
            cause: cause.clone(),
            pointer: None,
            unknown_field: false,
        })?;
    if let Some(error) = validator.iter_errors(value).next() {
        Err(DocumentIssue {
            cause: JsonBoundaryError {
                code: crate::commands::CodecErrorCode::InvalidValue,
                line: 0,
                column: 0,
            },
            pointer: Some(error.instance_path().to_string()),
            unknown_field: matches!(
                error.kind(),
                jsonschema::error::ValidationErrorKind::AdditionalProperties { .. }
            ),
        })
    } else {
        Ok(())
    }
}
