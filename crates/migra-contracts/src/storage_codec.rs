//! Fixed offline validation at the catalog persistence boundary.
use crate::codec::{self, JsonBoundaryError};
use std::sync::OnceLock;

/// Stable IDs for ProjectRecordFilter. Compound keys use their canonical JSON
/// object, including the discriminator; artifact indexes use the artifact digest.
pub fn project_record_filter_identity(key: &crate::storage::ProjectRecordKey) -> String {
    use crate::storage::ProjectRecordKey::*;
    match key {
        Draft { id }
        | Context { id }
        | CompileAttempt { id }
        | RequestReceipt { id }
        | Environment { id }
        | Target { id }
        | Binding { id }
        | Scope { id }
        | Graph { id }
        | SupportEntry { id }
        | Waiver { id }
        | Squash { id } => id.0.clone(),
        ArtifactNamedRef { name } | EnvironmentName { name } | TargetName { name } => name.clone(),
        ContextForWorktree { worktree_id } => worktree_id.0.clone(),
        ArtifactIndex { artifact } => artifact.digest.0.clone(),
        Projection { .. } | BindingName { .. } => {
            let value = serde_json::to_value(key).expect("typed project key");
            String::from_utf8(
                codec::canonical_json("migra/project-key/1/jcs-rfc8785-v1", &value)
                    .expect("typed key encoding")
                    .bytes,
            )
            .expect("canonical UTF-8")
        }
    }
}

pub fn resource_identity(
    subject: &crate::storage::ResourceSubject,
) -> Result<crate::commands::CanonicalDocument, JsonBoundaryError> {
    let value = serde_json::to_value(subject).map_err(|_| JsonBoundaryError {
        code: crate::commands::CodecErrorCode::InvalidValue,
        line: 0,
        column: 0,
    })?;
    codec::canonical_json("migra/resource-subject/1/jcs-rfc8785-v1", &value)
}

pub fn validate_catalog_record(value: &serde_json::Value) -> Result<(), JsonBoundaryError> {
    static VALIDATOR: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    validate(value, "CatalogRecord", &VALIDATOR)
}

pub fn validate_materialization_marker(value: &serde_json::Value) -> Result<(), JsonBoundaryError> {
    static VALIDATOR: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    validate(value, "MaterializationMarker", &VALIDATOR)
}
pub fn validate_stored_closure(value: &serde_json::Value) -> Result<(), JsonBoundaryError> {
    static VALIDATOR: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    validate(value, "StoredClosure", &VALIDATOR)
}
pub fn validate_source_manifest(value: &serde_json::Value) -> Result<(), JsonBoundaryError> {
    static VALIDATOR: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    validate(value, "SourceSnapshotManifest", &VALIDATOR)
}
pub fn validate_source_entry_request(value: &serde_json::Value) -> Result<(), JsonBoundaryError> {
    static VALIDATOR: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    validate(value, "SourceEntryRequest", &VALIDATOR)
}
pub fn validate_source_path(value: &serde_json::Value) -> Result<(), JsonBoundaryError> {
    static VALIDATOR: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    validate(value, "SourcePath", &VALIDATOR)
}
pub fn validate_source_file_write(value: &serde_json::Value) -> Result<(), JsonBoundaryError> {
    static VALIDATOR: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    validate(value, "SourceFileWrite", &VALIDATOR)
}

pub fn validate_name_index(value: &serde_json::Value, kind: &str) -> Result<(), JsonBoundaryError> {
    static ENVIRONMENT: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> =
        OnceLock::new();
    static TARGET: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    static BINDING: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    static WORKTREE: OnceLock<Result<jsonschema::Validator, JsonBoundaryError>> = OnceLock::new();
    match kind {
        "migra.environment_name" => validate(value, "EnvironmentNameIndexRecord", &ENVIRONMENT),
        "migra.target_name" => validate(value, "TargetNameIndexRecord", &TARGET),
        "migra.binding_name" => validate(value, "BindingNameIndexRecord", &BINDING),
        "migra.worktree_context" => validate(value, "ContextForWorktreeIndexRecord", &WORKTREE),
        _ => Err(JsonBoundaryError {
            code: crate::commands::CodecErrorCode::UnsupportedContract,
            line: 0,
            column: 0,
        }),
    }
}

fn validate(
    value: &serde_json::Value,
    definition: &str,
    cache: &OnceLock<Result<jsonschema::Validator, JsonBoundaryError>>,
) -> Result<(), JsonBoundaryError> {
    let validator = cache
        .get_or_init(|| {
            let document = serde_json::from_str(include_str!("../schemas/storage-v1.schema.json"))
                .map_err(|_| JsonBoundaryError {
                    code: crate::commands::CodecErrorCode::UnresolvedSchema,
                    line: 0,
                    column: 0,
                })?;
            codec::offline_validator(&codec::schema_slice(&document, definition)?)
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
    fn source_manifest_excludes_its_own_reference_and_keeps_observed_consistency() {
        let manifest = json!({"kind":"migra.source_snapshot","format_version":1,
            "entries":[],"closure_digest":format!("sha256:{}", "a".repeat(64)),
            "consistency":{"kind":"verified_per_file"},"source_root":"root"});
        assert!(validate_source_manifest(&manifest).is_ok());
        let mut self_reference = manifest.clone();
        self_reference["manifest"] = json!({"kind":"migra.source_snapshot","format_revision":1,
            "digest":format!("sha256:{}", "a".repeat(64)),"byte_length":"1"});
        assert!(validate_source_manifest(&self_reference).is_err());
        let mut fabricated_snapshot = manifest;
        fabricated_snapshot["consistency"] = json!({"kind":"native_snapshot"});
        assert!(validate_source_manifest(&fabricated_snapshot).is_err());
    }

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

    #[test]
    fn materialization_marker_requires_exact_shape_and_generation() {
        let blob = json!({"digest":format!("sha256:{}", "b".repeat(64)),"byte_length":"0"});
        let marker = json!({"kind":"migra.materialization_marker","format_version":1,"subject":{"kind":"blob","blob":blob},
            "materialization_generation":"generation","content":blob,"fs_profile":"profile"});
        assert!(validate_materialization_marker(&marker).is_ok());
        let mut unsupported = marker.clone();
        unsupported["format_version"] = json!(2);
        assert!(validate_materialization_marker(&unsupported).is_err());
        let mut missing = marker;
        missing
            .as_object_mut()
            .unwrap()
            .remove("materialization_generation");
        assert!(validate_materialization_marker(&missing).is_err());
    }
}
