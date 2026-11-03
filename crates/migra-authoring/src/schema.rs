//! Builtin, fixed-byte, offline Draft 2020-12 validation. The private attestation
//! is issued only here after actual validation; report DTOs cannot restore it.
use crate::{
    AuthoringBoundaryFailure as Failure, SchemaValidationBytes, SchemaValidationProvider,
    SchemaValidationRequest, SchemaValidationResult,
};
use migra_app::foundation::PortError;
use migra_contracts::{
    self as w, codec,
    commands::{CodecLimits, SchemaValidationReport, SchemaValidationReportKind},
    semantic_json,
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const SCHEMA_DOMAIN: &str = "migra/schema/1/jcs-rfc8785-v1";
const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";
pub const VOCABULARIES: [&str; 8] = [
    "https://json-schema.org/draft/2020-12/vocab/core",
    "https://json-schema.org/draft/2020-12/vocab/applicator",
    "https://json-schema.org/draft/2020-12/vocab/validation",
    "https://json-schema.org/draft/2020-12/vocab/unevaluated",
    "https://json-schema.org/draft/2020-12/vocab/meta-data",
    "https://json-schema.org/draft/2020-12/vocab/format-annotation",
    "https://json-schema.org/draft/2020-12/vocab/format-assertion",
    "https://json-schema.org/draft/2020-12/vocab/content",
];
#[derive(Clone, Debug)]
pub struct SchemaFailure {
    pub kind: Failure,
    pub reference: Option<c::ArtifactRef>,
    /// Schema-defined instance location; no source excerpts or arbitrary values.
    pub pointer: Option<String>,
    pub observed_digest: Option<c::Digest>,
    pub observed_length: Option<u64>,
}
fn fail(kind: Failure) -> SchemaFailure {
    SchemaFailure {
        kind,
        reference: None,
        pointer: None,
        observed_digest: None,
        observed_length: None,
    }
}
pub(crate) fn name(value: &str) -> c::Name {
    StandardScalars
        .name(value.into())
        .expect("fixed domain/name")
}
pub(crate) fn digest(value: &w::Digest, domain: &str) -> c::Digest {
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value.0[7 + index * 2..9 + index * 2], 16)
            .expect("codec-issued SHA-256");
    }
    StandardScalars
        .digest(name(domain), c::DigestAlgorithm::Sha256, bytes)
        .expect("fixed SHA-256")
}
pub(crate) fn artifact(kind: &str, document: &w::commands::CanonicalDocument) -> c::ArtifactRef {
    c::ArtifactRef {
        kind: name(kind),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: digest(
            &document.digest,
            &format!(
                "migra/{}/1/jcs-rfc8785-v1",
                kind.strip_prefix("migra.").unwrap()
            ),
        ),
        byte_length: document.bytes.len() as u64,
    }
}
fn limit(budget: &c::ResourceBudget, key: &str) -> u64 {
    budget.limits.get(&name(key)).copied().unwrap_or(0)
}
fn count(value: &Value) -> u64 {
    1 + match value {
        Value::Array(v) => v.iter().map(count).sum::<u64>(),
        Value::Object(v) => v.values().map(count).sum::<u64>(),
        _ => 0,
    }
}
fn exact(
    reference: &c::ArtifactRef,
    bytes: &[u8],
    limits: CodecLimits,
) -> Result<Value, SchemaFailure> {
    let hash = codec::domain_digest(reference.digest.domain().as_str(), bytes)
        .map_err(|_| fail(Failure::TypeMismatch))?;
    let observed = digest(&hash, reference.digest.domain().as_str());
    if reference.byte_length != bytes.len() as u64 || reference.digest != observed {
        return Err(SchemaFailure {
            kind: Failure::GeneratedBlobMismatch,
            reference: Some(reference.clone()),
            pointer: None,
            observed_digest: Some(observed),
            observed_length: Some(bytes.len() as u64),
        });
    }
    let value = codec::parse_json(bytes, &limits).map_err(|error| {
        fail(
            if error.code == w::commands::CodecErrorCode::ResourceLimit {
                Failure::BudgetExceeded
            } else {
                Failure::TypeMismatch
            },
        )
    })?;
    let canonical = codec::canonical_json(reference.digest.domain().as_str(), &value)
        .map_err(|_| fail(Failure::TypeMismatch))?;
    if canonical.bytes != bytes
        || digest(&canonical.digest, reference.digest.domain().as_str()) != reference.digest
    {
        return Err(fail(Failure::TypeMismatch));
    }
    Ok(value)
}

pub struct CheckedSchema {
    schema: c::SchemaRef,
    subject: c::ArtifactRef,
    validator: c::PinnedComponent,
    report: c::ArtifactRef,
}
impl c::SchemaValidationAttestation for CheckedSchema {
    fn claims(&self) -> c::ValidationProofClaims<'_> {
        c::ValidationProofClaims {
            schema: &self.schema,
            subject: &self.subject,
            validator: &self.validator,
            report: &self.report,
        }
    }
}
pub struct BuiltinSchemaValidator<D> {
    component: c::PinnedComponent,
    manifest: Vec<u8>,
    errors: D,
}
impl<D> BuiltinSchemaValidator<D> {
    pub fn new(errors: D) -> Self {
        // This manifest names the implementation compiled into this release.
        // Host release verification binds the containing executable separately.
        let document = codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &serde_json::json!({
            "implementation":"migra/builtin-jsonschema", "package_version":env!("CARGO_PKG_VERSION"),
            "backend":"jsonschema", "backend_version":"0.60.2", "dialect":DIALECT,
            "profile":"offline-fixed-bytes-v1", "vocabularies":VOCABULARIES
        })).expect("fixed descriptor");
        let component = c::PinnedComponent {
            id: name("migra/builtin-jsonschema"),
            version: env!("CARGO_PKG_VERSION").into(),
            manifest: artifact("migra.data", &document),
            assets: vec![],
        };
        Self {
            component,
            manifest: document.bytes,
            errors,
        }
    }
    pub fn manifest(&self) -> SchemaValidationBytes {
        SchemaValidationBytes {
            reference: self.component.manifest.clone(),
            bytes: self.manifest.clone(),
        }
    }
    fn check(
        &self,
        request: SchemaValidationRequest,
    ) -> Result<SchemaValidationResult<CheckedSchema>, SchemaFailure> {
        if request.validator != self.component {
            return Err(fail(Failure::UnsupportedReader));
        }
        let max_bytes = limit(&request.budget, "schema.bytes").min(16 * 1024 * 1024);
        let max_docs = limit(&request.budget, "schema.documents").min(256);
        let max_nodes = limit(&request.budget, "schema.nodes").min(65_536);
        let max_depth = limit(&request.budget, "schema.depth").min(64) as u32;
        let regex_limit = limit(&request.budget, "schema.regex_backtracks").min(100_000);
        let total = request
            .schema_documents
            .iter()
            .try_fold(request.subject.bytes.len() as u64, |sum, doc| {
                sum.checked_add(doc.bytes.len() as u64)
            })
            .ok_or_else(|| fail(Failure::BudgetExceeded))?;
        if total > max_bytes
            || request.schema_documents.len() as u64 > max_docs
            || max_depth == 0
            || max_nodes == 0
            || regex_limit == 0
        {
            return Err(fail(Failure::BudgetExceeded));
        }
        if request.schemas.roots.len() > 256 || request.schemas.documents.len() > 256 {
            return Err(fail(Failure::BudgetExceeded));
        }
        if !request.schemas.roots.contains(&request.schema) {
            return Err(fail(Failure::SchemaClosureEscape));
        }
        if request
            .schemas
            .supported_vocabularies
            .iter()
            .any(|uri| !VOCABULARIES.contains(&uri.as_str()))
        {
            return Err(fail(Failure::UnsupportedVocabulary));
        }
        let expected = request
            .schemas
            .documents
            .iter()
            .map(|entry| entry.artifact.clone())
            .collect::<BTreeSet<_>>();
        let supplied = request
            .schema_documents
            .iter()
            .map(|doc| doc.reference.clone())
            .collect::<BTreeSet<_>>();
        if expected != supplied || supplied.len() != request.schema_documents.len() {
            return Err(fail(Failure::SchemaClosureEscape));
        }
        let mut remaining = max_nodes;
        let limits = |nodes: u64| CodecLimits {
            max_bytes: w::UInt64Decimal(max_bytes.to_string()),
            max_depth,
            max_items: w::UInt64Decimal(nodes.to_string()),
        };
        let subject = exact(
            &request.subject.reference,
            &request.subject.bytes,
            limits(remaining),
        )?;
        remaining = remaining
            .checked_sub(count(&subject))
            .ok_or_else(|| fail(Failure::BudgetExceeded))?;
        let mut documents = vec![];
        for document in &request.schema_documents {
            if document.reference.kind.as_str() != "migra.schema"
                || document.reference.format_revision.get() != 1
                || document.reference.digest.domain().as_str() != SCHEMA_DOMAIN
            {
                return Err(fail(Failure::UnsupportedReader));
            }
            let value = exact(&document.reference, &document.bytes, limits(remaining))?;
            remaining = remaining
                .checked_sub(count(&value))
                .ok_or_else(|| fail(Failure::BudgetExceeded))?;
            if !jsonschema::draft202012::meta::is_valid(&value) {
                return Err(fail(Failure::TypeMismatch));
            }
            documents.push((document.reference.clone(), value));
        }
        for root in &request.schemas.roots {
            if root.digest.domain().as_str() != SCHEMA_DOMAIN
                || !documents
                    .iter()
                    .any(|(reference, _)| reference.digest == root.digest)
            {
                return Err(fail(Failure::MissingPinnedBytes));
            }
        }
        let root_index = documents
            .iter()
            .position(|(reference, _)| reference.digest == request.schema.digest)
            .ok_or_else(|| fail(Failure::MissingPinnedBytes))?;
        let bases = documents
            .iter()
            .map(|(reference, _)| {
                format!(
                    "https://migra.invalid/fixed-schema/{}",
                    reference
                        .digest
                        .bytes()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                )
            })
            .collect::<Vec<_>>();
        let mut ids = bases
            .iter()
            .enumerate()
            .map(|(index, base)| (base.clone(), (index, String::new())))
            .collect::<BTreeMap<_, _>>();
        let mut registry = jsonschema::Registry::new().draft(jsonschema::Draft::Draft202012);
        for (index, (_, value)) in documents.iter().enumerate() {
            schema_nodes(
                value,
                &bases[index],
                index,
                "",
                &mut ids,
                &request.schemas.supported_vocabularies,
            )?;
            registry = registry
                .add(&bases[index], value.clone())
                .map_err(|_| fail(Failure::SchemaClosureEscape))?;
        }
        // Registry's default retriever rejects every fetch. Validator additionally
        // selects offline mode, including file:// and unknown HTTP resources.
        let registry = registry
            .prepare()
            .map_err(|_| fail(Failure::SchemaClosureEscape))?;
        let validator = jsonschema::draft202012::options()
            .offline()
            .with_registry(&registry)
            .with_base_uri(&bases[root_index])
            .should_validate_formats(true)
            .should_ignore_unknown_formats(false)
            .with_pattern_options(
                jsonschema::PatternOptions::fancy_regex()
                    .backtrack_limit(regex_limit as usize)
                    .size_limit(1024 * 1024)
                    .dfa_size_limit(1024 * 1024),
            )
            .build(&documents[root_index].1)
            .map_err(|_| fail(Failure::UnsupportedVocabulary))?;
        if let Err(error) = validator.validate(&subject) {
            use jsonschema::error::ValidationErrorKind;
            return Err(fail(match error.kind() {
                ValidationErrorKind::BacktrackLimitExceeded { .. } => Failure::BudgetExceeded,
                ValidationErrorKind::RegexEngineFailure { .. } => Failure::UnsupportedVocabulary,
                _ => Failure::TypeMismatch,
            }));
        }
        let report = SchemaValidationReport {
            kind: SchemaValidationReportKind::SchemaValidation,
            format_version: 1,
            schema: semantic_json::schema_ref(&request.schema)
                .map_err(|_| fail(Failure::TypeMismatch))?,
            subject: semantic_json::artifact_ref(&request.subject.reference)
                .map_err(|_| fail(Failure::TypeMismatch))?,
            validator: semantic_json::component(&self.component)
                .map_err(|_| fail(Failure::TypeMismatch))?,
            schema_documents: supplied
                .iter()
                .map(semantic_json::artifact_ref)
                .collect::<Result<_, _>>()
                .map_err(|_| fail(Failure::TypeMismatch))?,
            valid: true,
        };
        let report = codec::canonical_json(
            "migra/validation_report/1/jcs-rfc8785-v1",
            &serde_json::to_value(report).map_err(|_| fail(Failure::TypeMismatch))?,
        )
        .map_err(|_| fail(Failure::TypeMismatch))?;
        if report.bytes.len() as u64 > limit(&request.budget, "schema.report_bytes") {
            return Err(fail(Failure::BudgetExceeded));
        }
        let reference = artifact("migra.validation_report", &report);
        Ok(SchemaValidationResult {
            proof: CheckedSchema {
                schema: request.schema,
                subject: request.subject.reference,
                validator: self.component.clone(),
                report: reference.clone(),
            },
            report: SchemaValidationBytes {
                reference,
                bytes: report.bytes,
            },
        })
    }
}
impl<D: Fn(SchemaFailure) -> PortError + Send + Sync> SchemaValidationProvider
    for BuiltinSchemaValidator<D>
{
    type Proof = CheckedSchema;
    fn validator(&self) -> &c::PinnedComponent {
        &self.component
    }
    fn validate(
        &self,
        request: SchemaValidationRequest,
    ) -> Result<SchemaValidationResult<Self::Proof>, PortError> {
        self.check(request).map_err(&self.errors)
    }
}

// Traverse schema positions only. Literal/default/example objects are data.
fn schema_nodes(
    value: &Value,
    base: &str,
    owner: usize,
    pointer: &str,
    ids: &mut BTreeMap<String, (usize, String)>,
    supported: &BTreeSet<String>,
) -> Result<(), SchemaFailure> {
    let Some(object) = value.as_object() else {
        return Ok(());
    };
    if object
        .get("$schema")
        .and_then(Value::as_str)
        .is_some_and(|dialect| dialect != DIALECT)
    {
        return Err(fail(Failure::UnsupportedReader));
    }
    if let Some(vocabulary) = object.get("$vocabulary").and_then(Value::as_object) {
        for (uri, required) in vocabulary {
            if required == &Value::Bool(true)
                && (!VOCABULARIES.contains(&uri.as_str()) || !supported.contains(uri))
            {
                return Err(fail(Failure::UnsupportedVocabulary));
            }
        }
    }
    let next_base;
    let base = if let Some(id) = object.get("$id").and_then(Value::as_str) {
        let parsed =
            jsonschema::uri::from_str(base).map_err(|_| fail(Failure::SchemaClosureEscape))?;
        next_base = jsonschema::uri::resolve_against(&parsed.borrow(), id)
            .map_err(|_| fail(Failure::SchemaClosureEscape))?
            .to_string()
            .trim_end_matches('#')
            .to_string();
        let position = (owner, pointer.to_string());
        if ids
            .get(&next_base)
            .is_some_and(|previous| previous != &position)
        {
            return Err(fail(Failure::SchemaClosureEscape));
        }
        ids.insert(next_base.clone(), position);
        next_base.as_str()
    } else {
        base
    };
    for keyword in [
        "$defs",
        "definitions",
        "properties",
        "patternProperties",
        "dependentSchemas",
    ] {
        if let Some(fields) = object.get(keyword).and_then(Value::as_object) {
            for (key, child) in fields {
                schema_nodes(
                    child,
                    base,
                    owner,
                    &format!(
                        "{pointer}/{keyword}/{}",
                        key.replace('~', "~0").replace('/', "~1")
                    ),
                    ids,
                    supported,
                )?;
            }
        }
    }
    for keyword in [
        "additionalProperties",
        "unevaluatedProperties",
        "propertyNames",
        "items",
        "contains",
        "unevaluatedItems",
        "not",
        "if",
        "then",
        "else",
        "contentSchema",
    ] {
        if let Some(child) = object.get(keyword) {
            schema_nodes(
                child,
                base,
                owner,
                &format!("{pointer}/{keyword}"),
                ids,
                supported,
            )?;
        }
    }
    for keyword in ["allOf", "anyOf", "oneOf", "prefixItems"] {
        if let Some(children) = object.get(keyword).and_then(Value::as_array) {
            for (index, child) in children.iter().enumerate() {
                schema_nodes(
                    child,
                    base,
                    owner,
                    &format!("{pointer}/{keyword}/{index}"),
                    ids,
                    supported,
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use c::SchemaValidationAttestation;
    fn issue(_: SchemaFailure) -> PortError {
        PortError {
            code: c::ErrorCode::InvalidInput,
            diagnostics: vec![],
            retry: c::Retry::Never,
            phase: c::Phase::BeforeDispatch,
        }
    }
    fn fixed(kind: &str, value: Value) -> SchemaValidationBytes {
        let document = codec::canonical_json(
            &format!(
                "migra/{}/1/jcs-rfc8785-v1",
                kind.strip_prefix("migra.").unwrap()
            ),
            &value,
        )
        .unwrap();
        SchemaValidationBytes {
            reference: artifact(kind, &document),
            bytes: document.bytes,
        }
    }
    fn request(
        schema: Value,
        subject: Value,
    ) -> (
        BuiltinSchemaValidator<fn(SchemaFailure) -> PortError>,
        SchemaValidationRequest,
    ) {
        let validator = BuiltinSchemaValidator::new(issue as fn(SchemaFailure) -> PortError);
        let schema = fixed("migra.schema", schema);
        let schema_ref = c::SchemaRef {
            id: name("fixture.schema"),
            revision: StandardScalars.positive_int(1).unwrap(),
            digest: schema.reference.digest.clone(),
        };
        let request = SchemaValidationRequest {
            subject: fixed("migra.data", subject),
            schema: schema_ref.clone(),
            schemas: c::SchemaClosure {
                roots: vec![schema_ref],
                documents: vec![c::ArtifactEntry {
                    name: name("root"),
                    artifact: schema.reference.clone(),
                }],
                supported_vocabularies: VOCABULARIES.into_iter().map(String::from).collect(),
            },
            schema_documents: vec![schema],
            validator: validator.component.clone(),
            budget: c::ResourceBudget {
                limits: [
                    ("schema.bytes", 2_000_000),
                    ("schema.documents", 16),
                    ("schema.nodes", 4096),
                    ("schema.depth", 64),
                    ("schema.regex_backtracks", 1000),
                    ("schema.report_bytes", 8192),
                ]
                .into_iter()
                .map(|(key, value)| (name(key), value))
                .collect(),
            },
        };
        (validator, request)
    }
    #[test]
    fn actual_validation_issues_exact_private_claims_and_canonical_report() {
        let (validator, request) = request(
            serde_json::json!({"type":"integer","minimum":0.5}),
            serde_json::json!(1),
        );
        let subject = request.subject.reference.clone();
        let schema = request.schema.clone();
        let result = validator
            .check(request)
            .unwrap_or_else(|error| panic!("validation: {error:?}"));
        let claims = result.proof.claims();
        assert_eq!(claims.subject, &subject);
        assert_eq!(claims.schema, &schema);
        assert_eq!(claims.validator, validator.validator());
        assert_eq!(claims.report, &result.report.reference);
        let value: SchemaValidationReport = serde_json::from_slice(&result.report.bytes).unwrap();
        assert!(value.valid);
        assert_eq!(value.schema_documents.len(), 1);
        let registry = w::registry::BuiltinRegistry::load(|failure| w::commands::CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let protocol = w::protocol::ProtocolCodec::new(&registry);
        protocol
            .verify_artifact(
                &semantic_json::artifact_ref(&result.report.reference).unwrap(),
                &result.report.bytes,
                CodecLimits {
                    max_bytes: w::UInt64Decimal("8192".into()),
                    max_depth: 32,
                    max_items: w::UInt64Decimal("1000".into()),
                },
            )
            .unwrap();
    }
    #[test]
    fn mismatched_bytes_profile_closure_types_vocabularies_and_budgets_cannot_issue_proof() {
        let (validator, mut value) =
            request(serde_json::json!({"type":"integer"}), serde_json::json!(1));
        value.subject.bytes = b"2".to_vec();
        assert_eq!(
            validator.check(value).err().unwrap().kind,
            Failure::GeneratedBlobMismatch
        );
        let (validator, mut value) = request(serde_json::json!(true), serde_json::json!(1));
        value.validator.version = "999.0.0".into();
        assert_eq!(
            validator.check(value).err().unwrap().kind,
            Failure::UnsupportedReader
        );
        let (validator, mut value) = request(serde_json::json!(true), serde_json::json!(1));
        value.schema_documents.clear();
        assert_eq!(
            validator.check(value).err().unwrap().kind,
            Failure::SchemaClosureEscape
        );
        let (validator, value) = request(
            serde_json::json!({"type":"integer"}),
            serde_json::json!("wrong"),
        );
        assert_eq!(
            validator.check(value).err().unwrap().kind,
            Failure::TypeMismatch
        );
        let (validator, value) = request(
            serde_json::json!({"$vocabulary":{"https://unrecognized.test/required":true}}),
            serde_json::json!(1),
        );
        assert_eq!(
            validator.check(value).err().unwrap().kind,
            Failure::UnsupportedVocabulary
        );
        let (validator, mut value) = request(serde_json::json!(true), serde_json::json!(1));
        value.budget.limits.insert(name("schema.bytes"), 0);
        assert_eq!(
            validator.check(value).err().unwrap().kind,
            Failure::BudgetExceeded
        );
    }
    #[test]
    fn cross_schema_refs_use_only_the_exact_supplied_closure() {
        let (validator, mut value) = request(
            serde_json::json!({"$id":"https://schemas.migra.test/root.json","$ref":"shared.json"}),
            serde_json::json!(1),
        );
        let shared = fixed(
            "migra.schema",
            serde_json::json!({"$id":"https://schemas.migra.test/shared.json","type":"integer"}),
        );
        value.schemas.documents.push(c::ArtifactEntry {
            name: name("shared"),
            artifact: shared.reference.clone(),
        });
        value.schema_documents.push(shared);
        assert!(validator.check(value).is_ok());
        let (validator, value) = request(
            serde_json::json!({"$ref":"file:///missing/private/schema.json"}),
            serde_json::json!(1),
        );
        assert_eq!(
            validator.check(value).err().unwrap().kind,
            Failure::SchemaClosureEscape
        );
        let (validator, value) = request(
            serde_json::json!({"$ref":"https://unavailable.test/schema"}),
            serde_json::json!(1),
        );
        assert_eq!(
            validator.check(value).err().unwrap().kind,
            Failure::SchemaClosureEscape
        );
    }
    #[test]
    fn duplicate_schema_identifiers_are_rejected_but_literal_keywords_are_data() {
        let (validator, mut value) = request(
            serde_json::json!({"$id":"https://schemas.migra.test/same","type":"integer"}),
            serde_json::json!(1),
        );
        let duplicate = fixed(
            "migra.schema",
            serde_json::json!({"$id":"https://schemas.migra.test/same#","minimum":0}),
        );
        value.schemas.documents.push(c::ArtifactEntry {
            name: name("duplicate"),
            artifact: duplicate.reference.clone(),
        });
        value.schema_documents.push(duplicate);
        assert_eq!(
            validator.check(value).err().unwrap().kind,
            Failure::SchemaClosureEscape
        );
        let literal = serde_json::json!({"$vocabulary":{"https://not-a-schema.test/vocab":true},"$id":"this-is-data"});
        let (validator, value) = request(serde_json::json!({"const":literal}), literal);
        assert!(validator.check(value).is_ok());
    }
    #[test]
    fn builtin_descriptor_tracks_the_exact_reviewed_backend_dependency() {
        let manifest =
            crate::toml::parse(include_bytes!("../../../Cargo.toml"), Default::default()).unwrap();
        assert_eq!(
            manifest.value["workspace"]["dependencies"]["jsonschema"]["version"],
            "=0.60.2"
        );
    }
    #[test]
    fn regex_budget_exhaustion_is_not_a_type_mismatch_or_a_negated_success() {
        for schema in [
            serde_json::json!({"pattern":"(?<=ab)c"}),
            serde_json::json!({"oneOf":[{"pattern":"(?<=ab)c"},true]}),
        ] {
            let (validator, mut value) = request(schema, serde_json::json!("abc"));
            value
                .budget
                .limits
                .insert(name("schema.regex_backtracks"), 1);
            assert_eq!(
                validator.check(value).err().unwrap().kind,
                Failure::BudgetExceeded
            );
        }
    }
}
