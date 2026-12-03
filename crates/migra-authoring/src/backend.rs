//! Process-local fixed-byte backend for core semantics. Generated objects and
//! proof reports remain in memory until the application publishes/retains them.
#[cfg(test)]
mod tests;
use crate::{
    AuthoringBoundaryFailure as Failure, SchemaValidationBytes, SchemaValidationRequest,
    schema::{self, BuiltinSchemaValidator, SchemaFailure},
    values::TypedValues,
};
use migra_contracts::{
    self as w, codec,
    commands::{CodecError, ContractId},
    registry::BuiltinRegistry,
    semantic_json::{self, SemanticBridgeError},
};
use migra_core::{
    self as c, FixedDataValidator, ScalarSemantics, StandardScalars, ValueSchemaValidator,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

type MetadataRegistry = BuiltinRegistry<fn(codec::CodecFailure) -> CodecError>;
type TypeValidator = TypedValues<fn(SchemaFailure) -> c::DomainViolation>;
struct Objects {
    values: BTreeMap<c::ArtifactRef, Arc<Vec<u8>>>,
    bytes: u64,
}
pub struct FixedBackend<D> {
    objects: Mutex<Objects>,
    registry: MetadataRegistry,
    metadata_validators: Mutex<BTreeMap<(String, u32), Arc<jsonschema::Validator>>>,
    types: TypeValidator,
    schemas: c::SchemaClosure,
    schema_documents: Vec<SchemaValidationBytes>,
    validator: BuiltinSchemaValidator<()>,
    reader: c::ReaderProfile,
    budget: c::ResourceBudget,
    diagnostics: D,
}
impl<D> ValueSchemaValidator for &FixedBackend<D> {
    fn validate_value(
        &self,
        expected: &c::TypeRef,
        value: &c::ResolvedValue,
    ) -> Result<(), c::DomainViolation> {
        (**self).validate_value(expected, value)
    }
}
impl<D: Fn(&c::Diagnostics) -> Result<w::domain::Diagnostics, SemanticBridgeError>>
    FixedDataValidator for &FixedBackend<D>
{
    fn project(
        &self,
        value: c::FixedProjection<'_>,
    ) -> Result<(c::ArtifactRef, Vec<u8>), c::DomainViolation> {
        (**self).project(value)
    }
    fn digest_bytes(
        &self,
        domain: &c::Name,
        bytes: &[u8],
    ) -> Result<c::Digest, c::DomainViolation> {
        (**self).digest_bytes(domain, bytes)
    }
    fn attest(
        &self,
        expected: &c::SchemaRef,
        subject: &c::ArtifactRef,
    ) -> Result<c::ValidationProof, c::DomainViolation> {
        (**self).attest(expected, subject)
    }
    fn check_schema_closure(&self, closure: &c::SchemaClosure) -> Result<(), c::DomainViolation> {
        (**self).check_schema_closure(closure)
    }
    fn check_recipe_types(
        &self,
        recipe: &c::RecipeIr,
        lock: &c::LockSnapshot,
    ) -> Result<(), c::DomainViolation> {
        (**self).check_recipe_types(recipe, lock)
    }
}
fn violation(code: c::DomainViolationCode, message: &str) -> c::DomainViolation {
    c::DomainViolation {
        code,
        diagnostics: vec![c::Diagnostic {
            code: schema::name(match code {
                c::DomainViolationCode::DigestMismatch => "migra.storage.integrity_mismatch",
                c::DomainViolationCode::BudgetExceeded => "migra.input.budget_exceeded",
                c::DomainViolationCode::MissingFixedBytes => "migra.storage.bytes_missing",
                _ => "migra.input.invalid_value",
            }),
            severity: c::Severity::Error,
            message: message.into(),
            path: c::Location::None,
            related: vec![],
            redacted_details: BTreeMap::new(),
        }],
    }
}
fn schema_error(error: SchemaFailure) -> c::DomainViolation {
    let mut failure = violation(
        match error.kind {
            Failure::GeneratedBlobMismatch => c::DomainViolationCode::DigestMismatch,
            Failure::BudgetExceeded => c::DomainViolationCode::BudgetExceeded,
            Failure::SchemaClosureEscape | Failure::MissingPinnedBytes => {
                c::DomainViolationCode::MissingFixedBytes
            }
            Failure::UnsupportedVocabulary | Failure::UnsupportedReader => {
                c::DomainViolationCode::UnsupportedSemantics
            }
            _ => c::DomainViolationCode::TypeMismatch,
        },
        "Fixed schema validation did not succeed.",
    );
    let details = &mut failure.diagnostics[0].redacted_details;
    if let Some(expected) = error.expected_type {
        details.insert(
            schema::name("schema.id"),
            expected.schema.id.as_str().into(),
        );
        details.insert(
            schema::name("schema.revision"),
            expected.schema.revision.get().to_string(),
        );
        details.insert(
            schema::name("schema.pointer"),
            expected.pointer.as_str().into(),
        );
    }
    if let Some(reference) = error.reference {
        details.insert(
            schema::name("artifact.kind"),
            reference.kind.as_str().into(),
        );
        details.insert(
            schema::name("expected.digest"),
            semantic_json::artifact_ref(&reference)
                .expect("validated reference")
                .digest
                .0,
        );
        details.insert(
            schema::name("expected.byte_length"),
            reference.byte_length.to_string(),
        );
    }
    if let Some(observed) = error.observed_digest {
        details.insert(
            schema::name("observed.digest"),
            format!(
                "sha256:{}",
                observed
                    .bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ),
        );
    }
    if let Some(length) = error.observed_length {
        details.insert(schema::name("observed.byte_length"), length.to_string());
    }
    failure
}
fn bridge_error(_: SemanticBridgeError) -> c::DomainViolation {
    violation(
        c::DomainViolationCode::InvalidShape,
        "The semantic value has no lossless wire projection.",
    )
}
fn json(value: impl serde::Serialize) -> Result<Value, c::DomainViolation> {
    serde_json::to_value(value).map_err(|_| {
        violation(
            c::DomainViolationCode::InvalidShape,
            "A fixed projection cannot be encoded.",
        )
    })
}
fn root(schema: &c::SchemaRef) -> c::TypeRef {
    c::TypeRef {
        schema: schema.clone(),
        pointer: StandardScalars.pointer(String::new()).unwrap(),
    }
}
impl<D> FixedBackend<D> {
    /// Composition supplies only bytes already selected by an explicit closure.
    /// This constructor never performs dependency discovery, file or network I/O.
    pub fn new(
        reader: c::ReaderProfile,
        schemas: c::SchemaClosure,
        fixed: Vec<SchemaValidationBytes>,
        budget: c::ResourceBudget,
        diagnostics: D,
    ) -> Result<Self, c::DomainViolation> {
        let registry = BuiltinRegistry::load(
            (|failure: codec::CodecFailure| CodecError {
                code: failure.code,
                diagnostics: vec![],
            }) as fn(_) -> _,
        )
        .map_err(|_| {
            violation(
                c::DomainViolationCode::InvalidShape,
                "Builtin contract metadata is unavailable.",
            )
        })?;
        let schema_documents = schemas
            .documents
            .iter()
            .map(|entry| {
                let value = fixed
                    .iter()
                    .find(|value| value.reference == entry.artifact)
                    .ok_or_else(|| {
                        violation(
                            c::DomainViolationCode::MissingFixedBytes,
                            "A schema document is absent from the fixed bytes.",
                        )
                    })?;
                Ok(SchemaValidationBytes {
                    reference: value.reference.clone(),
                    bytes: value.bytes.clone(),
                })
            })
            .collect::<Result<Vec<_>, c::DomainViolation>>()?;
        let types = TypedValues::new(
            &schemas,
            &schema_documents,
            budget.clone(),
            schema_error as fn(_) -> _,
        )?;
        let result = Self {
            objects: Mutex::new(Objects {
                values: BTreeMap::new(),
                bytes: 0,
            }),
            registry,
            metadata_validators: Mutex::new(BTreeMap::new()),
            types,
            schemas,
            schema_documents,
            validator: BuiltinSchemaValidator::new(()),
            reader,
            budget,
            diagnostics,
        };
        for value in fixed {
            result.remember(value.reference, value.bytes)?;
        }
        let manifest = result.validator.manifest();
        result.remember(manifest.reference, manifest.bytes)?;
        Ok(result)
    }
    pub fn validator(&self) -> &c::PinnedComponent {
        self.validator.descriptor()
    }
    // Internal compiler documents use their own builtin format contracts.
    // These checks do not amend the project's locked authoring schema closure.
    pub fn compilation_schema(&self, kind: &str) -> Result<c::SchemaRef, c::DomainViolation> {
        let (schema, _) = self.compilation_metadata(kind)?;
        Ok(schema)
    }

    fn compilation_metadata(
        &self,
        kind: &str,
    ) -> Result<(c::SchemaRef, SchemaValidationBytes), c::DomainViolation> {
        let missing = || {
            violation(
                c::DomainViolationCode::UnsupportedSemantics,
                "The builtin compilation format contract is unavailable.",
            )
        };
        if !matches!(kind, "migra.lock" | "migra.ir" | "migra.candidate") {
            return Err(missing());
        }
        let reference = self
            .registry
            .contract(&ContractId {
                kind: kind.into(),
                revision: 1,
            })
            .map_err(|_| missing())?;
        let value = self
            .registry
            .schema_value(reference)
            .map_err(|_| missing())?;
        let doc = codec::canonical_json(schema::SCHEMA_DOMAIN, &value).map_err(|_| missing())?;
        let artifact = schema::artifact("migra.schema", &doc);
        Ok((
            c::SchemaRef {
                id: schema::name(kind),
                revision: StandardScalars
                    .positive_int(1)
                    .expect("fixed format revision"),
                digest: artifact.digest.clone(),
            },
            SchemaValidationBytes {
                reference: artifact,
                bytes: doc.bytes,
            },
        ))
    }
    /// Attest the exact operation envelope and check its available fixed
    /// template/types. Dynamic bindings still require resolved payload checks
    /// before dispatch. This schema proof grants no runtime/profile capability.
    pub fn attest_operation(
        &self,
        operation: &c::Operation,
    ) -> Result<(c::ArtifactRef, c::ValidationProof), c::DomainViolation>
    where
        D: Fn(&c::Diagnostics) -> Result<w::domain::Diagnostics, SemanticBridgeError>,
    {
        self.operation(operation)?;
        let (reference, _) = self.project(c::FixedProjection::Operation(operation))?;
        let proof = self.attest(&operation.schema, &reference)?;
        Ok((reference, proof))
    }
    /// Includes supplied objects as well as derived projections/reports. Reading
    /// this list does not attest that anything has been durably published.
    pub fn fixed_bytes(&self) -> Vec<SchemaValidationBytes> {
        self.objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values
            .iter()
            .map(|(reference, bytes)| SchemaValidationBytes {
                reference: reference.clone(),
                bytes: bytes.as_ref().clone(),
            })
            .collect()
    }
    pub(crate) fn read(
        &self,
        reference: &c::ArtifactRef,
    ) -> Result<Arc<Vec<u8>>, c::DomainViolation> {
        self.objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values
            .get(reference)
            .cloned()
            .ok_or_else(|| {
                violation(
                    c::DomainViolationCode::MissingFixedBytes,
                    "The exact artifact is not in the supplied fixed closure.",
                )
            })
    }
    fn parsed(
        &self,
        reference: &c::ArtifactRef,
        bytes: &[u8],
    ) -> Result<Value, c::DomainViolation> {
        let domain = format!(
            "migra/{}/{}/jcs-rfc8785-v1",
            reference
                .kind
                .as_str()
                .strip_prefix("migra.")
                .ok_or_else(|| violation(
                    c::DomainViolationCode::UnsupportedSemantics,
                    "An artifact kind has no registered digest domain."
                ))?,
            reference.format_revision.get()
        );
        if reference.digest.domain().as_str() != domain {
            return Err(violation(
                c::DomainViolationCode::DigestMismatch,
                "The artifact kind and digest domain differ.",
            ));
        }
        let value = schema::exact(
            reference,
            bytes,
            w::commands::CodecLimits {
                max_bytes: w::UInt64Decimal(
                    schema::limit(&self.budget, "compiler.bytes")
                        .min(67_108_864)
                        .to_string(),
                ),
                max_depth: 64,
                max_items: w::UInt64Decimal("65536".into()),
            },
        )
        .map_err(schema_error)?;
        let key = (
            reference.kind.as_str().to_string(),
            reference.format_revision.get(),
        );
        let cached = self
            .metadata_validators
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned();
        let validator = if let Some(value) = cached {
            value
        } else {
            // Native metadata helpers return structured native failures. They do
            // not publish invocation diagnostics through the registry callback.
            let schema = self
                .registry
                .contract(&ContractId {
                    kind: key.0.clone(),
                    revision: key.1,
                })
                .and_then(|reference| self.registry.schema_value(reference))
                .map_err(|_| {
                    violation(
                        c::DomainViolationCode::UnsupportedSemantics,
                        "The exact artifact contract is not registered.",
                    )
                })?;
            let validator = Arc::new(codec::offline_validator(&schema).map_err(|_| {
                violation(
                    c::DomainViolationCode::InvalidShape,
                    "The fixed artifact schema cannot be compiled.",
                )
            })?);
            self.metadata_validators
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key, validator.clone());
            validator
        };
        if !validator.is_valid(&value) {
            return Err(violation(
                c::DomainViolationCode::InvalidShape,
                "The fixed artifact does not satisfy its registered contract.",
            ));
        }
        if reference.kind.as_str() == "migra.schema"
            && !jsonschema::draft202012::meta::is_valid(&value)
        {
            return Err(violation(
                c::DomainViolationCode::InvalidShape,
                "The fixed schema does not satisfy Draft 2020-12.",
            ));
        }
        Ok(value)
    }
    fn remember(
        &self,
        reference: c::ArtifactRef,
        bytes: Vec<u8>,
    ) -> Result<(), c::DomainViolation> {
        self.parsed(&reference, &bytes)?;
        let mut objects = self
            .objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(original) = objects.values.get(&reference) {
            if original.as_slice() == bytes {
                return Ok(());
            }
            return Err(violation(
                c::DomainViolationCode::DigestMismatch,
                "One fixed reference cannot identify different bytes.",
            ));
        }
        let size = objects
            .bytes
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| {
                violation(
                    c::DomainViolationCode::BudgetExceeded,
                    "Fixed byte accounting overflowed.",
                )
            })?;
        if size > schema::limit(&self.budget, "compiler.bytes").min(67_108_864)
            || objects.values.len() as u64
                >= schema::limit(&self.budget, "compiler.objects").min(4096)
        {
            return Err(violation(
                c::DomainViolationCode::BudgetExceeded,
                "The fixed object closure exceeds its budget.",
            ));
        }
        objects.values.insert(reference, Arc::new(bytes));
        objects.bytes = size;
        Ok(())
    }
    pub(crate) fn encode(
        &self,
        kind: &str,
        value: Value,
    ) -> Result<(c::ArtifactRef, Vec<u8>), c::DomainViolation> {
        let document = codec::canonical_json(
            &format!(
                "migra/{}/1/jcs-rfc8785-v1",
                kind.strip_prefix("migra.").unwrap()
            ),
            &value,
        )
        .map_err(|_| {
            violation(
                c::DomainViolationCode::InvalidShape,
                "A semantic projection cannot be canonicalized.",
            )
        })?;
        let reference = schema::artifact(kind, &document);
        self.remember(reference.clone(), document.bytes.clone())?;
        Ok((reference, document.bytes))
    }
    fn payload(&self, payload: &c::SchemaBoundPayload) -> Result<(), c::DomainViolation> {
        self.types.validate_type(&root(&payload.schema))?;
        let bytes = self.read(&payload.template)?;
        let mut value = self.parsed(&payload.template, &bytes)?;
        let mut dynamic = false;
        for (pointer, expression) in &payload.bindings {
            let slot = value.pointer_mut(pointer.as_str()).ok_or_else(|| {
                violation(
                    c::DomainViolationCode::UnresolvedReference,
                    "A declared payload binding does not name a template value.",
                )
            })?;
            match expression {
                c::ValueExpr::Literal { value } => *slot = semantic_json::public_value(value),
                c::ValueExpr::Null => *slot = Value::Null,
                _ => dynamic = true,
            }
        }
        // Dynamic inputs are checked when resolved, and the complete bound
        // payload must be schema-validated before dispatch. No placeholder value
        // is claimed as validation of an unresolved runtime value.
        if !dynamic {
            self.types.validate_json(&root(&payload.schema), &value)?;
        }
        Ok(())
    }
    fn selector(&self, selector: &c::ObjectSelector) -> Result<(), c::DomainViolation> {
        let bytes = self.read(&selector.value)?;
        let value = self.parsed(&selector.value, &bytes)?;
        self.types.validate_json(&root(&selector.schema), &value)
    }
    fn recovery(&self, recovery: &c::RecoveryContract) -> Result<(), c::DomainViolation> {
        match recovery {
            c::RecoveryContract::None => Ok(()),
            c::RecoveryContract::TransactionReceipt { receipt_schema } => {
                self.types.validate_type(&root(receipt_schema))
            }
            c::RecoveryContract::ProviderIdempotency { lookup, .. } => self.payload(lookup),
            c::RecoveryContract::EffectProbe { probe, coverage } => {
                self.payload(probe)?;
                self.selector(&coverage.selection)
            }
            c::RecoveryContract::ResumableExecutor {
                checkpoint_schema,
                protocol,
            } => {
                self.types.validate_type(&root(checkpoint_schema))?;
                self.payload(protocol)
            }
        }
    }
    fn operation(&self, operation: &c::Operation) -> Result<(), c::DomainViolation> {
        self.types.validate_type(&root(&operation.schema))?;
        self.payload(&operation.payload)?;
        self.recovery(&operation.recovery)?;
        if let Some(output) = &operation.output {
            self.types.validate_type(&output.r#type)?;
        }
        for effect in &operation.effects {
            self.selector(match &effect.selection {
                c::EffectSelection::Precise { selector } => selector,
                c::EffectSelection::Opaque { upper_bound, .. } => upper_bound,
            })?;
        }
        Ok(())
    }
}
impl<D> ValueSchemaValidator for FixedBackend<D> {
    fn validate_value(
        &self,
        expected: &c::TypeRef,
        value: &c::ResolvedValue,
    ) -> Result<(), c::DomainViolation> {
        self.types.validate_value(expected, value)
    }
}
impl<D: Fn(&c::Diagnostics) -> Result<w::domain::Diagnostics, SemanticBridgeError>>
    FixedDataValidator for FixedBackend<D>
{
    fn project(
        &self,
        value: c::FixedProjection<'_>,
    ) -> Result<(c::ArtifactRef, Vec<u8>), c::DomainViolation> {
        match value {
            c::FixedProjection::SourceClosure(value) => self.encode(
                "migra.source_closure",
                json(semantic_json::source_closure(value).map_err(bridge_error)?)?,
            ),
            c::FixedProjection::Source(value) => {
                let mut value = semantic_json::source(value).map_err(bridge_error)?;
                value.files.sort_by(|a, b| a.path.0.cmp(&b.path.0));
                self.encode("migra.source", json(value)?)
            }
            c::FixedProjection::Compilation(value) => self.encode(
                "migra.compilation",
                json(semantic_json::compilation(value).map_err(bridge_error)?)?,
            ),
            c::FixedProjection::Recipe(value) => self.encode(
                "migra.ir",
                json(semantic_json::recipe(value).map_err(bridge_error)?)?,
            ),
            c::FixedProjection::Operation(value) => self.encode(
                "migra.operation",
                json(semantic_json::operation(value).map_err(bridge_error)?)?,
            ),
            c::FixedProjection::Candidate(value) => self.encode(
                "migra.candidate",
                json(semantic_json::candidate_manifest(value).map_err(bridge_error)?)?,
            ),
            c::FixedProjection::Metadata(value) => self.encode(
                "migra.metadata_input",
                json(semantic_json::metadata_input(value).map_err(bridge_error)?)?,
            ),
            c::FixedProjection::Lock(value) => {
                if value.project_config != self.reader.project_config
                    || value.document_profiles != self.reader.documents
                {
                    return Err(violation(
                        c::DomainViolationCode::UnsupportedSemantics,
                        "The lock does not select the exact configured reader/default profiles.",
                    ));
                }
                if self.read(&value.artifact)?.as_slice() != value.bytes {
                    return Err(violation(
                        c::DomainViolationCode::DigestMismatch,
                        "The lock snapshot bytes differ from the fixed artifact.",
                    ));
                }
                let projected = self.encode(
                    "migra.lock",
                    json(semantic_json::lock(value).map_err(bridge_error)?)?,
                )?;
                if projected.0 != value.artifact {
                    return Err(violation(
                        c::DomainViolationCode::DigestMismatch,
                        "The lock's semantic fields differ from its fixed artifact.",
                    ));
                }
                Ok(projected)
            }
            c::FixedProjection::Plan(value) => {
                let bytes = self.read(&value.plan)?;
                let manifest = self.parsed(&value.plan, &bytes)?;
                if value.plan.kind.as_str() != "migra.plan" {
                    return Err(violation(
                        c::DomainViolationCode::InvalidShape,
                        "A bound plan must identify a plan artifact.",
                    ));
                }
                let projected = json(
                    semantic_json::bound_plan(value, &self.diagnostics).map_err(bridge_error)?,
                )?;
                for key in [
                    "candidate",
                    "intent",
                    "bindings",
                    "plan_inputs",
                    "semantic_secrets",
                    "guard_contracts",
                    "policy",
                    "execution",
                    "obligations",
                    "recovery_link",
                    "retention",
                ] {
                    if projected.get(key) != manifest.get(key) {
                        return Err(violation(
                            c::DomainViolationCode::DigestMismatch,
                            "The bound plan differs from its immutable manifest.",
                        ));
                    }
                }
                let observations = manifest["observations"]
                    .as_array()
                    .ok_or_else(|| {
                        violation(
                            c::DomainViolationCode::InvalidShape,
                            "The plan observations are not an array.",
                        )
                    })?
                    .iter()
                    .map(|item| serde_json::json!({"id":item["id"], "condition":item["condition"]}))
                    .collect::<Vec<_>>();
                if projected["conditions"] != Value::Array(observations) {
                    return Err(violation(
                        c::DomainViolationCode::DigestMismatch,
                        "The plan conditions differ from its actual observations.",
                    ));
                }
                let candidate_bytes = self.read(&value.candidate)?;
                let candidate = self.parsed(&value.candidate, &candidate_bytes)?;
                if manifest["project_id"] != candidate["context"]["project_id"] {
                    return Err(violation(
                        c::DomainViolationCode::IdentityMismatch,
                        "The plan and candidate belong to different projects.",
                    ));
                }
                Ok((value.plan.clone(), bytes.as_ref().clone()))
            }
        }
    }
    fn digest_bytes(
        &self,
        domain: &c::Name,
        bytes: &[u8],
    ) -> Result<c::Digest, c::DomainViolation> {
        let value = if domain.as_str() == "migra/blob/1/raw-sha256" {
            codec::sha256(bytes)
        } else {
            codec::domain_digest(domain.as_str(), bytes).map_err(|_| {
                violation(
                    c::DomainViolationCode::UnsupportedSemantics,
                    "The digest domain is invalid.",
                )
            })?
        };
        Ok(schema::digest(&value, domain.as_str()))
    }
    fn attest(
        &self,
        expected: &c::SchemaRef,
        subject: &c::ArtifactRef,
    ) -> Result<c::ValidationProof, c::DomainViolation> {
        let bytes = self.read(subject)?;
        let (schemas, schema_documents) = if self.schemas.roots.contains(expected) {
            (
                self.schemas.clone(),
                self.schema_documents
                    .iter()
                    .map(|value| SchemaValidationBytes {
                        reference: value.reference.clone(),
                        bytes: value.bytes.clone(),
                    })
                    .collect(),
            )
        } else {
            let (builtin, document) = self.compilation_metadata(subject.kind.as_str())?;
            if &builtin != expected || subject.format_revision.get() != 1 {
                return Err(violation(
                    c::DomainViolationCode::MissingFixedBytes,
                    "The requested proof schema differs from the builtin format contract.",
                ));
            }
            // The policy schema describes this compiler's own metadata. Keep
            // its proof closure separate from the selected project's schemas.
            self.remember(document.reference.clone(), document.bytes.clone())?;
            (
                c::SchemaClosure {
                    roots: vec![builtin],
                    documents: vec![c::ArtifactEntry {
                        name: schema::name("compiler.metadata"),
                        artifact: document.reference.clone(),
                    }],
                    supported_vocabularies: self.schemas.supported_vocabularies.clone(),
                },
                vec![document],
            )
        };
        let result = self
            .validator
            .check(SchemaValidationRequest {
                subject: SchemaValidationBytes {
                    reference: subject.clone(),
                    bytes: bytes.as_ref().clone(),
                },
                schema: expected.clone(),
                schemas,
                schema_documents,
                validator: self.validator.descriptor().clone(),
                budget: self.budget.clone(),
            })
            .map_err(schema_error)?;
        self.remember(result.report.reference, result.report.bytes)?;
        Ok(Box::new(result.proof))
    }
    fn check_schema_closure(&self, closure: &c::SchemaClosure) -> Result<(), c::DomainViolation> {
        if closure != &self.schemas {
            return Err(violation(
                c::DomainViolationCode::IdentityMismatch,
                "The semantic request changed the fixed schema closure.",
            ));
        }
        Ok(())
    }
    fn check_recipe_types(
        &self,
        recipe: &c::RecipeIr,
        lock: &c::LockSnapshot,
    ) -> Result<(), c::DomainViolation> {
        self.check_schema_closure(&lock.schemas)?;
        for input in &recipe.inputs {
            self.types.validate_type(&input.r#type)?;
            if let Some(value) = &input.default {
                match value {
                    c::ValueExpr::Literal { value } => self.types.validate_value(
                        &input.r#type,
                        &c::ResolvedValue::Public {
                            r#type: input.r#type.clone(),
                            value: value.clone(),
                        },
                    )?,
                    c::ValueExpr::Null => self.types.validate_value(
                        &input.r#type,
                        &c::ResolvedValue::Null {
                            r#type: input.r#type.clone(),
                        },
                    )?,
                    _ => {}
                }
            }
        }
        for secret in &recipe.secrets {
            self.types.validate_type(&secret.r#type)?;
        }
        for step in c::check_recipe_structure(recipe)? {
            match step.step {
                c::Step::Invoke(value) => self.operation(&value.operation)?,
                c::Step::Assert(value) => {
                    self.operation(&value.probe)?;
                    self.selector(&value.coverage.selection)?;
                    if let c::Expectation::Typed { r#type, predicate } = &value.expect {
                        self.types.validate_type(r#type)?;
                        self.payload(predicate)?;
                    }
                }
                c::Step::Atomic(value) => {
                    for output in value.outputs.values() {
                        self.types.validate_type(&output.contract.r#type)?;
                    }
                }
                c::Step::Batch(value) => {
                    self.payload(&value.iterator)?;
                    self.types.validate_type(&value.identity.key_type)?;
                    self.payload(&value.identity.source_set_policy)?;
                    self.types.validate_type(&root(&value.checkpoint.codec))?;
                    self.recovery(&value.checkpoint.recovery)?;
                    self.payload(&value.termination.predicate)?;
                    self.selector(&value.termination.required_coverage.selection)?;
                    if let Some(output) = &value.output {
                        self.types.validate_type(&output.r#type)?;
                    }
                }
            }
        }
        for obligation in &recipe.obligations {
            self.selector(&obligation.coverage.selection)?;
            self.types
                .validate_type(&root(&obligation.required_evidence_schema))?;
        }
        for reverse in &recipe.reverse {
            self.read(&reverse.recipe)?;
            for asset in &reverse.retained_assets {
                self.read(asset)?;
            }
            for prerequisite in &reverse.prerequisites {
                self.payload(prerequisite)?;
            }
        }
        Ok(())
    }
}
