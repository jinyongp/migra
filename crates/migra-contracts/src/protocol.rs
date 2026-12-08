//! Exact contract selection before typed decoding. All schemas are embedded.
use crate::{cli::*, codec::*, commands::*, registry::BuiltinRegistry, *};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

pub struct ProtocolCodec<'a, E> {
    registry: &'a BuiltinRegistry<E>,
    cache: ProtocolCache,
}

/// Exact schema/hash/canonical byte admission only. Business semantics,
/// authority, publication and live retention remain separate obligations.
pub struct FrozenProtocolArtifact {
    artifact: ArtifactRef,
    bytes: Vec<u8>,
    schema: SchemaRef,
}
impl FrozenProtocolArtifact {
    pub fn artifact(&self) -> &ArtifactRef {
        &self.artifact
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn schema(&self) -> &SchemaRef {
        &self.schema
    }
}
type Validators = BTreeMap<(String, u32, String), Arc<jsonschema::Validator>>;
/// Bounded by the fixed registry's supported schema IDs. No values, decisions,
/// diagnostics, authority facts or credentials are cached across invocations.
#[derive(Clone, Default)]
pub struct ProtocolCache {
    validators: Arc<Mutex<Validators>>,
}

fn id(reference: &SchemaRef) -> ContractId {
    ContractId {
        kind: reference.id.clone(),
        revision: reference.revision,
    }
}
fn domain(id: &ContractId) -> String {
    format!(
        "migra/{}/{}/jcs-rfc8785-v1",
        id.kind.strip_prefix("migra.").unwrap_or(&id.kind),
        id.revision
    )
}

fn declared_field(schema_path: &str, missing: Option<&str>) -> Option<String> {
    let mut fields = vec![];
    let mut segments = schema_path.split('/');
    while let Some(segment) = segments.next() {
        if segment == "properties"
            && let Some(field) = segments.next()
        {
            fields.push(field.to_owned());
        }
    }
    if let Some(field) = missing {
        fields.push(field.replace('~', "~0").replace('/', "~1"));
    }
    let field = format!("/{}", fields.join("/"));
    (!fields.is_empty()
        && field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_~-".contains(&b)))
    .then_some(field)
}

macro_rules! typed_commands {
    ($($name:ident [$($path:literal),+] $input:ty => $data:ty;)*) => {
        fn decode_cli(path:&[String],value:Value) -> Result<CommandInput,CodecErrorCode> {
            $(if path.iter().map(String::as_str).eq([$($path),+]) {
                return serde_json::from_value::<CliRequest<$input>>(value).map(|v|CommandInput::$name(Box::new(v))).map_err(|_|CodecErrorCode::InvalidType);
            })*
            Err(CodecErrorCode::UnsupportedContract)
        }
        fn request_json(value:&CommandInput) -> Result<(Vec<String>,Value),CodecErrorCode> {
            match value { $(CommandInput::$name(v)=>Ok((vec![$($path.into()),+],serde_json::to_value(v).map_err(|_|CodecErrorCode::InvalidType)?)),)* }
        }
        fn data_json(value:&CommandData) -> Result<(Vec<String>,Value),CodecErrorCode> {
            match value { $(CommandData::$name(v)=>Ok((vec![$($path.into()),+],serde_json::to_value(v).map_err(|_|CodecErrorCode::InvalidType)?)),)* }
        }
    };
}
crate::for_each_cli_command!(typed_commands);

fn envelope_json(value: &ResultEnvelope<CommandData>) -> Result<Value, CodecErrorCode> {
    let data = match &value.data {
        Nullable::Null => Nullable::Null,
        Nullable::Value(data) => {
            let (path, data) = data_json(data)?;
            if path != value.command {
                return Err(CodecErrorCode::InvalidType);
            }
            Nullable::Value(data)
        }
    };
    serde_json::to_value(ResultEnvelope {
        api_version: value.api_version,
        command: value.command.clone(),
        invocation_id: value.invocation_id.clone(),
        request_id: value.request_id.clone(),
        outcome: value.outcome,
        effect_status: value.effect_status,
        condition_status: value.condition_status,
        data,
        diagnostics: value.diagnostics.clone(),
        next_actions: value.next_actions.clone(),
    })
    .map_err(|_| CodecErrorCode::InvalidType)
}

macro_rules! artifacts {
    ($($variant:ident,$kind:literal,$ty:ty;)*) => {
        fn decode_artifact_body(contract:&str,value:Value) -> Result<ArtifactDocument,CodecErrorCode> {
            match contract { $($kind=>serde_json::from_value::<$ty>(value).map(|v|ArtifactDocument::$variant(Box::new(v))).map_err(|_|CodecErrorCode::InvalidType),)*
                _=>Err(CodecErrorCode::UnsupportedContract) }
        }
        fn artifact_kind(value:&ArtifactDocument) -> &'static str { match value { $(ArtifactDocument::$variant(_)=>$kind,)* } }
    };
}
artifacts! {
    SourceClosure,"migra.source_closure",crate::domain::SourceClosureProjection;
    CompiledSource,"migra.source",crate::domain::SourceSnapshot;
    Compilation,"migra.compilation",crate::domain::CompilationProjection;
    MetadataInput,"migra.metadata_input",crate::domain::MetadataCandidateInput;
    Provenance,"migra.provenance",crate::domain::CompilationProvenance;
    Schema,"migra.schema",JsonSchemaValue;
    ValidationReport,"migra.validation_report",SchemaValidationReport;
    Data,"migra.data",crate::domain::PublicValue;
    NamedArtifactRef,"migra.artifact_ref",crate::storage::NamedArtifactRefRecord;
    ArtifactIndex,"migra.artifact_index",crate::storage::ArtifactIndexRecord;
    RecoveryResult,"migra.recovery_result",crate::cli::RecoveryResultRecord;
    EnvironmentName,"migra.environment_name",crate::storage::EnvironmentNameIndexRecord;
    TargetName,"migra.target_name",crate::storage::TargetNameIndexRecord;
    BindingName,"migra.binding_name",crate::storage::BindingNameIndexRecord;
    WorktreeContext,"migra.worktree_context",crate::storage::ContextForWorktreeIndexRecord;
    SourceSnapshot,"migra.source_snapshot",crate::storage::SourceSnapshotManifest;
    ProjectRequest,"migra.project_request",crate::domain::ProjectRequestRecord;
    ManagementResult,"migra.management_result",crate::management_result::ManagementResultRecord;
    StorageEvidence,"migra.storage_evidence",crate::storage::StorageEvidence;
    ProjectCatalog,"migra.project_catalog",crate::storage::ProjectCatalogDescriptor;
    ProjectCreation,"migra.project_creation",crate::storage::ProjectCreationReceipt;
    Operation,"migra.operation",crate::domain::Operation;
    Ir,"migra.ir",crate::domain::RecipeIr;
    Candidate,"migra.candidate",crate::domain::CandidateManifest;
    AuthorityBootstrap,"migra.authority_bootstrap",crate::execution::AuthorityBootstrapManifest;
    AdoptionEvidence,"migra.adoption_evidence",crate::execution::AdoptionEvidence;
    ExternalHistoryEvidence,"migra.external_history_evidence",crate::execution::ExternalHistoryEvidence;
    Plan,"migra.plan",crate::domain::BoundPlanManifest;
    PlanRecord,"migra.plan_record",crate::cli::PlanRecord;
    ExecutionManifest,"migra.execution",crate::execution::ExecutionManifest;
    ExecutionRuntimeClosure,"migra.runtime_closure",crate::execution::ExecutionRuntimeClosure;
    PostgresPlanObservation,"migra.postgres_plan_observation",crate::execution::PostgresPlanObservation;
    SqlitePlanObservation,"migra.sqlite_plan_observation",crate::execution::SqlitePlanObservation;
    RetainedRun,"migra.retained_run",crate::execution::RetainedRun;
    PlanRunReceipt,"migra.plan_run_receipt",crate::execution::PlanRunReceipt;
    PlanSet,"migra.plan_set",crate::domain::PlanSetIndex;
    Lock,"migra.lock",LockDocument;
    Adapter,"migra.adapter",crate::execution::AdapterDescriptor;
    StdioAdapterPackage,"migra.stdio_adapter_package",crate::execution::StdioAdapterPackage;
    Squash,"migra.squash",crate::domain::SquashManifest;
    SquashRecord,"migra.squash_record",crate::cli::SquashPackageRecord;
    Release,"migra.release",crate::release::ReleaseManifest;
    InstallBundle,"migra.install_bundle",crate::release::InstallBundle;
    ExportBundle,"migra.export_bundle",crate::cli::ExportBundle;
    EnvironmentRecord,"migra.environment_record",crate::cli::EnvironmentRecord;
    DraftRecord,"migra.draft",crate::domain::DraftRecord;
    BuildInput,"migra.build_input",crate::domain::BuildInputSnapshot;
    CompileAttempt,"migra.compile_attempt",crate::domain::CompileAttemptRecord;
    RuntimePinIntent,"migra.runtime_pin_intent",crate::release::RuntimePinIntent;
    DocumentEditIntent,"migra.document_edit_intent",crate::storage::DocumentEditIntent;
    StaticBuildResult,"migra.static_build_result",crate::domain::StaticBuildResult;
    TargetRecord,"migra.target_record",crate::cli::TargetRecord;
    BindingRecord,"migra.binding_record",crate::cli::BindingRecord;
    ContextRecord,"migra.context_record",crate::cli::ContextRecord;
}

impl<'a, E: Fn(CodecFailure) -> CodecError> ProtocolCodec<'a, E> {
    /// Required reference positions come from the fixed schema, including the
    /// selected union variant; arbitrary inline user JSON is never guessed.
    pub fn verify_artifact_closure(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        closure: &crate::storage::StoredClosure,
        limits: CodecLimits,
    ) -> Result<Decoded<ArtifactDocument>, CodecError> {
        let decoded = self.verify_artifact(artifact, bytes, limits.clone())?;
        let references = self.references_for(&decoded.contract, bytes, &limits)?;
        for reference in references {
            let present = match reference {
                crate::storage::ResourceSubject::Artifact { artifact } => {
                    closure.artifacts.contains(&artifact)
                        || closure.protected_dependencies.contains(&artifact)
                }
                crate::storage::ResourceSubject::Blob { blob } => closure.blobs.contains(&blob),
                crate::storage::ResourceSubject::RuntimeBytes { requirement } => {
                    closure.runtimes.contains(&requirement)
                }
                _ => false,
            };
            if !present {
                return Err(self.reject(CodecErrorCode::InvalidValue));
            }
        }
        Ok(decoded)
    }
    /// Exact canonical/schema admission precedes reference introspection. This
    /// returns declared metadata dependencies, not a retention/authority proof.
    pub fn artifact_references(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        limits: CodecLimits,
    ) -> Result<Vec<crate::storage::ResourceSubject>, CodecError> {
        let decoded = self.verify_artifact(artifact, bytes, limits.clone())?;
        self.references_for(&decoded.contract, bytes, &limits)
    }
    fn references_for(
        &self,
        contract: &SchemaRef,
        bytes: &[u8],
        limits: &CodecLimits,
    ) -> Result<Vec<crate::storage::ResourceSubject>, CodecError> {
        let schema = self
            .registry
            .schema_value(contract)
            .map_err(|error| self.reject(error.code))?;
        let value = parse_json(bytes, limits).map_err(|error| self.reject(error.code))?;
        crate::references::collect(
            &schema,
            &value,
            limits
                .max_items
                .0
                .parse()
                .map_err(|_| self.reject(CodecErrorCode::ResourceLimit))?,
            limits.max_depth,
        )
        .map_err(|error| self.reject(error.code))
    }
    /// Admit exact immutable artifact bytes: the semantic digest, format, byte
    /// length and canonical serialization all belong to the requested reference.
    /// A raw blob checksum alone does not establish this artifact identity.
    pub fn verify_artifact(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        limits: CodecLimits,
    ) -> Result<Decoded<ArtifactDocument>, CodecError> {
        if artifact.byte_length.0 != bytes.len().to_string() {
            return Err(self.reject(CodecErrorCode::InvalidValue));
        }
        let request = DecodeRequest {
            contract: ContractId {
                kind: artifact.kind.clone(),
                revision: artifact.format_revision,
            },
            bytes,
            limits,
        };
        let (contract, value, canonical) = self.admitted(&request)?;
        if canonical.bytes != bytes || canonical.digest != artifact.digest {
            return Err(self.reject(CodecErrorCode::NoncanonicalValue));
        }
        let value =
            decode_artifact_body(&artifact.kind, value).map_err(|code| self.reject(code))?;
        Ok(Decoded {
            value,
            contract,
            canonical_digest: canonical.digest,
        })
    }
    /// Bound and verify borrowed bytes before retaining an owned publication
    /// payload. This does not turn a schema-valid record into a business proof.
    pub fn freeze_artifact(
        &self,
        artifact: &ArtifactRef,
        bytes: &[u8],
        limits: CodecLimits,
    ) -> Result<FrozenProtocolArtifact, CodecError> {
        let max = limits
            .max_bytes
            .0
            .parse::<u64>()
            .ok()
            .filter(|max| (1..=16_777_216).contains(max))
            .ok_or_else(|| self.reject(CodecErrorCode::ResourceLimit))?;
        if bytes.len() as u64 > max
            || artifact.kind.len() > 4096
            || artifact.digest.0.len() != 71
            || artifact.byte_length.0.len() > 20
            || !(1..=64).contains(&limits.max_depth)
            || limits
                .max_items
                .0
                .parse::<u64>()
                .ok()
                .is_none_or(|items| items == 0 || items > 65_536)
        {
            return Err(self.reject(CodecErrorCode::ResourceLimit));
        }
        let admitted = self.verify_artifact(artifact, bytes, limits)?;
        Ok(FrozenProtocolArtifact {
            artifact: artifact.clone(),
            bytes: bytes.to_vec(),
            schema: admitted.contract,
        })
    }
    pub fn new(registry: &'a BuiltinRegistry<E>) -> Self {
        Self::with_cache(registry, ProtocolCache::default())
    }
    pub fn with_cache(registry: &'a BuiltinRegistry<E>, cache: ProtocolCache) -> Self {
        Self { registry, cache }
    }
    /// One actual authority event for run/events JSONL. A final result envelope
    /// or synthetic stream-completion event is never substituted for this type.
    pub fn encode_run_event(&self, event: &RunEvent) -> Result<Vec<u8>, CodecError> {
        let spec = self.registry.lookup(
            &CommandKey {
                executable: Program::Migra,
                path: vec!["run".into(), "events".into()],
            },
            1,
        )?;
        let reference = spec
            .event
            .as_ref()
            .ok_or_else(|| self.reject(CodecErrorCode::UnsupportedContract))?;
        let value =
            serde_json::to_value(event).map_err(|_| self.reject(CodecErrorCode::InvalidType))?;
        self.validate(reference, &value)?;
        Ok(canonical_json(&domain(&id(reference)), &value)
            .map_err(|error| self.reject(error.code))?
            .bytes)
    }
    fn reject(&self, code: CodecErrorCode) -> CodecError {
        self.registry.rejection(code)
    }
    fn checked_result(
        &self,
        command: &CommandKey,
        value: &ResultEnvelope<CommandData>,
    ) -> Result<Value, CodecError> {
        let spec = self.registry.lookup(command, 1)?;
        if value.command != command.path {
            return Err(self.reject(CodecErrorCode::InvalidValue));
        }
        let document = envelope_json(value).map_err(|code| self.reject(code))?;
        self.validate(&spec.output, &document)?;
        Ok(document)
    }

    fn validate(&self, reference: &SchemaRef, value: &Value) -> Result<(), CodecError> {
        if reference.id == "migra.schema" {
            if value
                .get("$schema")
                .and_then(Value::as_str)
                .is_some_and(|dialect| dialect != "https://json-schema.org/draft/2020-12/schema")
            {
                return Err(self.reject(CodecErrorCode::UnsupportedContract));
            }
            if !jsonschema::draft202012::meta::is_valid(value) {
                return Err(self.reject(CodecErrorCode::InvalidType));
            }
        }
        let key = (
            reference.id.clone(),
            reference.revision,
            reference.digest.0.clone(),
        );
        let cached = self
            .cache
            .validators
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned();
        let validator = match cached {
            Some(validator) => validator,
            None => {
                let schema = self
                    .registry
                    .schema_value(reference)
                    .map_err(|e| self.reject(e.code))?;
                let validator =
                    Arc::new(offline_validator(&schema).map_err(|e| self.reject(e.code))?);
                self.cache
                    .validators
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(key, validator.clone());
                validator
            }
        };
        if let Some(error) = validator.iter_errors(value).next() {
            use jsonschema::error::ValidationErrorKind;
            let mut code = match error.kind() {
                ValidationErrorKind::AdditionalProperties { .. } => CodecErrorCode::UnknownField,
                ValidationErrorKind::Required { .. } => CodecErrorCode::MissingField,
                ValidationErrorKind::Type { .. } => CodecErrorCode::InvalidType,
                _ => CodecErrorCode::InvalidValue,
            };
            let missing = match error.kind() {
                ValidationErrorKind::Required { property } => property.as_str(),
                _ => None,
            };
            let field = declared_field(&error.schema_path().to_string(), missing);
            if code == CodecErrorCode::InvalidValue && field.is_none() {
                code = CodecErrorCode::InvalidType;
            }
            return Err(self.registry.rejection_detail(CodecFailure {
                code,
                field,
                schema: Some(Box::new(reference.clone())),
                line: 0,
                column: 0,
            }));
        }
        Ok(())
    }
    fn admitted(
        &self,
        request: &DecodeRequest<'_>,
    ) -> Result<(SchemaRef, Value, CanonicalDocument), CodecError> {
        let reference = self
            .registry
            .contract(&request.contract)
            .map_err(|e| self.reject(e.code))?
            .clone();
        let value = parse_json(request.bytes, &request.limits)
            .map_err(|e| self.registry.rejection_detail(e.into()))?;
        self.validate(&reference, &value)?;
        let canonical =
            canonical_json(&domain(&request.contract), &value).map_err(|e| self.reject(e.code))?;
        Ok((reference, value, canonical))
    }
}

impl<E: Fn(CodecFailure) -> CodecError> ContractCodec for ProtocolCodec<'_, E> {
    fn decode_request(
        &self,
        request: DecodeRequest<'_>,
    ) -> Result<Decoded<CommandInput>, CodecError> {
        let spec = self
            .registry
            .index()
            .iter()
            .find(|s| {
                s.input.id == request.contract.kind && s.input.revision == request.contract.revision
            })
            .ok_or_else(|| self.reject(CodecErrorCode::UnsupportedContract))?;
        let (contract, value, canonical) = self.admitted(&request)?;
        let value = decode_cli(&spec.key.path, value).map_err(|e| self.reject(e))?;
        Ok(Decoded {
            value,
            contract,
            canonical_digest: canonical.digest,
        })
    }
    fn decode_artifact(
        &self,
        request: DecodeRequest<'_>,
    ) -> Result<Decoded<ArtifactDocument>, CodecError> {
        let (contract, value, canonical) = self.admitted(&request)?;
        let value =
            decode_artifact_body(&request.contract.kind, value).map_err(|e| self.reject(e))?;
        Ok(Decoded {
            value,
            contract,
            canonical_digest: canonical.digest,
        })
    }
    fn decode_installer(
        &self,
        request: DecodeRequest<'_>,
    ) -> Result<Decoded<crate::installer::InstallerRequest>, CodecError> {
        if request.contract.kind != "migra.installer.request" {
            return Err(self.reject(CodecErrorCode::UnsupportedContract));
        }
        let (contract, value, canonical) = self.admitted(&request)?;
        let value =
            serde_json::from_value(value).map_err(|_| self.reject(CodecErrorCode::InvalidType))?;
        Ok(Decoded {
            value,
            contract,
            canonical_digest: canonical.digest,
        })
    }
    fn encode_result(
        &self,
        command: &CommandKey,
        value: &ResultEnvelope<CommandData>,
    ) -> Result<Vec<u8>, CodecError> {
        let document = self.checked_result(command, value)?;
        serde_json::to_vec(&document).map_err(|_| self.reject(CodecErrorCode::NoncanonicalValue))
    }
    fn validate_result(
        &self,
        command: &CommandKey,
        value: &ResultEnvelope<CommandData>,
    ) -> Result<(), CodecError> {
        self.checked_result(command, value).map(|_| ())
    }
    fn encode_unselected_result(
        &self,
        value: &ResultEnvelope<CommandData>,
    ) -> Result<Vec<u8>, CodecError> {
        if value.api_version != 1
            || !value.command.is_empty()
            || !matches!(value.request_id, Nullable::Null)
            || !matches!(value.data, Nullable::Null)
            || !matches!(
                value.outcome,
                CommandOutcome::Rejected | CommandOutcome::Failed
            )
            || value.effect_status != EffectStatus::None
            || value.condition_status != ConditionStatus::NotChecked
            || value.diagnostics.is_empty()
        {
            return Err(self.reject(CodecErrorCode::InvalidValue));
        }
        static CATALOG: std::sync::OnceLock<
            Result<diagnostics::DiagnosticCatalog, diagnostics::DiagnosticPublicationError>,
        > = std::sync::OnceLock::new();
        let catalog = CATALOG
            .get_or_init(diagnostics::DiagnosticCatalog::builtin)
            .as_ref()
            .map_err(|_| self.reject(CodecErrorCode::UnresolvedSchema))?;
        for diagnostic in &value.diagnostics {
            catalog
                .validate(diagnostic, diagnostics::ObservationContext::OwnedContract)
                .map_err(|_| self.reject(CodecErrorCode::InvalidValue))?;
            let Some(facts) = diagnostic.facts.as_ref() else {
                return Err(self.reject(CodecErrorCode::InvalidValue));
            };
            if diagnostic.scope != DiagnosticScope::Invocation
                || facts.dispatch != DispatchKnowledge::NotApplicable
                || facts.effect != EffectKnowledge::None
                || facts.condition != ConditionKnowledge::NotChecked
                || facts.request.is_some()
                || facts.authority_scope.is_some()
                || !facts.evidence_refs.is_empty()
                || !matches!(facts.context_slots.get(&catalog::ContextSlot::Invocation),
                    Some(ContextSlotValue::Observed { value: observed }) if matches!(observed.as_ref(),
                        ContextObservedValue::Identity { namespace: catalog::ContextSlot::Invocation, value: id } if id == &value.invocation_id))
                || !matches!(facts.context_slots.get(&catalog::ContextSlot::Command),
                    Some(ContextSlotValue::Observed { value: observed }) if matches!(observed.as_ref(),
                        ContextObservedValue::Command { program: Program::Migra, path } if path.is_empty()))
                || !matches!(facts.context_slots.get(&catalog::ContextSlot::Phase),
                    Some(ContextSlotValue::Observed { value: observed }) if matches!(observed.as_ref(),
                        ContextObservedValue::Phase { value: Phase::BeforeDispatch }))
            {
                return Err(self.reject(CodecErrorCode::InvalidValue));
            }
        }
        static VALIDATOR: std::sync::OnceLock<Result<jsonschema::Validator, CodecErrorCode>> =
            std::sync::OnceLock::new();
        let validator = VALIDATOR
            .get_or_init(|| {
                let document =
                    serde_json::from_str(include_str!("../schemas/result-envelope-v1.schema.json"))
                        .map_err(|_| CodecErrorCode::UnresolvedSchema)?;
                offline_validator(&document).map_err(|error| error.code)
            })
            .as_ref()
            .map_err(|code| self.reject(*code))?;
        let document = envelope_json(value).map_err(|code| self.reject(code))?;
        if !validator.is_valid(&document) {
            return Err(self.reject(CodecErrorCode::InvalidValue));
        }
        serde_json::to_vec(&document).map_err(|_| self.reject(CodecErrorCode::NoncanonicalValue))
    }
    fn encode_installer(
        &self,
        value: &ResultEnvelope<crate::installer::InstallerData>,
    ) -> Result<Vec<u8>, CodecError> {
        let contract = ContractId {
            kind: "migra.installer.result".into(),
            revision: 1,
        };
        let reference = self
            .registry
            .contract(&contract)
            .map_err(|e| self.reject(e.code))?;
        let document =
            serde_json::to_value(value).map_err(|_| self.reject(CodecErrorCode::InvalidType))?;
        self.validate(reference, &document)?;
        serde_json::to_vec(&document).map_err(|_| self.reject(CodecErrorCode::NoncanonicalValue))
    }
    fn canonicalize(
        &self,
        contract: &ContractId,
        value: &TypedDocument,
    ) -> Result<CanonicalDocument, CodecError> {
        let (expected, document) = match value {
            TypedDocument::CliRequest(v) => {
                let (path, document) = request_json(v).map_err(|e| self.reject(e))?;
                let spec = self.registry.lookup(
                    &CommandKey {
                        executable: Program::Migra,
                        path,
                    },
                    1,
                )?;
                (id(&spec.input), document)
            }
            TypedDocument::CliResult(v) => {
                let spec = self.registry.lookup(
                    &CommandKey {
                        executable: Program::Migra,
                        path: v.command.clone(),
                    },
                    1,
                )?;
                (
                    id(&spec.output),
                    envelope_json(v).map_err(|e| self.reject(e))?,
                )
            }
            TypedDocument::Artifact(v) => (
                ContractId {
                    kind: artifact_kind(v).into(),
                    revision: 1,
                },
                serde_json::to_value(v).map_err(|_| self.reject(CodecErrorCode::InvalidType))?,
            ),
            TypedDocument::InstallerRequest(v) => (
                ContractId {
                    kind: "migra.installer.request".into(),
                    revision: 1,
                },
                serde_json::to_value(v).map_err(|_| self.reject(CodecErrorCode::InvalidType))?,
            ),
            TypedDocument::InstallerResult(v) => (
                ContractId {
                    kind: "migra.installer.result".into(),
                    revision: 1,
                },
                serde_json::to_value(v).map_err(|_| self.reject(CodecErrorCode::InvalidType))?,
            ),
            TypedDocument::Authored(v) => {
                use crate::documents::AuthoredDocument;
                let kind = match v.as_ref() {
                    AuthoredDocument::Project(_) => "migra.project",
                    AuthoredDocument::Fragment(_) => "migra.fragment",
                    AuthoredDocument::Change(_) => "migra.change",
                    AuthoredDocument::TestSuite(_) => "migra.test_suite",
                    AuthoredDocument::Values(_) => "migra.values",
                    AuthoredDocument::Targets(_) => "migra.targets",
                };
                (
                    ContractId {
                        kind: kind.into(),
                        revision: 1,
                    },
                    serde_json::to_value(v)
                        .map_err(|_| self.reject(CodecErrorCode::InvalidType))?,
                )
            }
        };
        if expected != *contract {
            return Err(self.reject(CodecErrorCode::UnsupportedContract));
        }
        let reference = self
            .registry
            .contract(contract)
            .map_err(|e| self.reject(e.code))?;
        self.validate(reference, &document)?;
        canonical_json(&domain(contract), &document).map_err(|e| self.reject(e.code))
    }
    fn schema(&self, schema: &SchemaRef) -> Result<SchemaDocument, CodecError> {
        self.registry
            .schema_document(schema)
            .map_err(|e| self.reject(e.code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn composition_cache_shares_schemas_without_sharing_invocation_diagnostics() {
        let publisher = |invocation: &'static str| {
            move |cause: CodecFailure| {
                let catalog = diagnostics::DiagnosticCatalog::builtin().unwrap();
                catalog
                    .codec_error(
                        cause,
                        diagnostics::CodecDiagnosticSubject::UserRequest,
                        Phase::BeforeDispatch,
                        catalog.input_facts(
                            OpaqueId(invocation.into()),
                            Program::Migra,
                            vec!["version".into()],
                        ),
                    )
                    .unwrap()
            }
        };
        let registry = BuiltinRegistry::load(publisher("first")).unwrap();
        let rebound = registry.with_errors(publisher("second"));
        assert!(std::ptr::eq(
            registry.index().as_ptr(),
            rebound.index().as_ptr()
        ));
        let cache = ProtocolCache::default();
        let first = ProtocolCodec::with_cache(&registry, cache.clone());
        let second = ProtocolCodec::with_cache(&rebound, cache.clone());
        let reference = registry
            .index()
            .iter()
            .find(|s| s.key.path == ["version"])
            .unwrap()
            .input
            .clone();
        let invalid = br#"{"api_version":1,"command":["version"],"body":{"unexpected":true}}"#;
        let request = |bytes| DecodeRequest {
            contract: id(&reference),
            bytes,
            limits: limits(),
        };
        let a = first.decode_request(request(invalid)).unwrap_err();
        assert!(
            second
                .decode_request(request(
                    br#"{"api_version":1,"command":["version"],"body":{}}"#
                ))
                .is_ok()
        );
        let b = second.decode_request(request(invalid)).unwrap_err();
        assert_eq!(b.code, a.code);
        let a = serde_json::to_value(a.diagnostics).unwrap();
        let b = serde_json::to_value(b.diagnostics).unwrap();
        assert!(a.to_string().contains("first"));
        assert!(!a.to_string().contains("second"));
        assert!(b.to_string().contains("second"));
        assert!(!b.to_string().contains("first"));
        assert_eq!(cache.validators.lock().unwrap().len(), 1);
    }
    #[test]
    fn unselected_results_validate_real_invocation_diagnostics_without_echoing_a_command() {
        let registry = BuiltinRegistry::load(|cause| CodecError {
            code: cause.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        let catalog = diagnostics::DiagnosticCatalog::builtin().unwrap();
        let invocation_id = OpaqueId("invocation-original".into());
        let diagnostic = catalog
            .issue(diagnostics::DiagnosticEmission {
                code: DiagnosticCode("migra.input.invalid_command".into()),
                parameters: BTreeMap::new(),
                severity: Severity::Error,
                phase: Phase::BeforeDispatch,
                retry: Retry::AfterInput,
                facts: catalog.input_facts(invocation_id.clone(), Program::Migra, vec![]),
                path: Location::None,
                related: vec![],
                observation: diagnostics::ObservationContext::OwnedContract,
            })
            .unwrap();
        let result = ResultEnvelope {
            api_version: 1,
            command: vec![],
            invocation_id,
            request_id: Nullable::Null,
            outcome: CommandOutcome::Rejected,
            effect_status: EffectStatus::None,
            condition_status: ConditionStatus::NotChecked,
            data: Nullable::Null,
            diagnostics: vec![diagnostic],
            next_actions: vec![],
        };
        let bytes = codec.encode_unselected_result(&result).unwrap();
        let actual: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(actual["command"], serde_json::json!([]));
        assert_eq!(actual["invocation_id"], "invocation-original");
        assert!(actual["request_id"].is_null() && actual["data"].is_null());
        for field in 0..10 {
            let mut invalid = result.clone();
            match field {
                0 => {
                    invalid.command = vec!["unrecognized-sensitive-argv-must-not-be-echoed".into()]
                }
                1 => invalid.request_id = Nullable::Value(OpaqueId("not-admitted".into())),
                2 => invalid.outcome = CommandOutcome::Succeeded,
                3 => invalid.effect_status = EffectStatus::Partial,
                4 => invalid.condition_status = ConditionStatus::Satisfied,
                5 => invalid.diagnostics.clear(),
                6 => invalid.invocation_id = OpaqueId("other-invocation".into()),
                7 => invalid.diagnostics[0].message = "unreviewed source excerpt".into(),
                8 => invalid.api_version = 2,
                _ => {
                    invalid.data = Nullable::Value(CommandData::Help(Box::new(HelpData {
                        path: vec![],
                        specs: vec![],
                        text: "not admitted".into(),
                    })))
                }
            }
            assert!(
                codec.encode_unselected_result(&invalid).is_err(),
                "accepted invalid field {field}"
            );
        }
        // A selected-command result is never a back door into this envelope.
        let key = CommandKey {
            executable: Program::Migra,
            path: vec!["--help".into()],
        };
        assert!(codec.encode_result(&key, &result).is_err());
    }
    #[test]
    fn schema_artifacts_require_the_actual_meta_schema_without_fetching_refs() {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        for (value, accepted) in [
            (serde_json::json!({"type":"integer","minimum":0.5}), true),
            (serde_json::json!(false), true),
            (serde_json::json!(null), false),
            (serde_json::json!({"type":"invalid-type"}), false),
            (
                serde_json::json!({"$schema":"http://json-schema.org/draft-07/schema#"}),
                false,
            ),
        ] {
            let document = canonical_json("migra/schema/1/jcs-rfc8785-v1", &value).unwrap();
            let reference = ArtifactRef {
                kind: "migra.schema".into(),
                format_revision: 1,
                digest: document.digest,
                byte_length: UInt64Decimal(document.bytes.len().to_string()),
            };
            assert_eq!(
                codec
                    .verify_artifact(&reference, &document.bytes, limits())
                    .is_ok(),
                accepted
            );
        }
    }
    #[test]
    fn explicitly_selected_data_is_canonical_bounded_and_not_an_inferred_manifest() {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        // These are ordinary user fields, not typed retention references.
        let value = serde_json::json!({"kind":"migra.plan","format_revision":1,"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","byte_length":"1","literal":"${never_eval}"});
        let canonical = canonical_json("migra/data/1/jcs-rfc8785-v1", &value).unwrap();
        let reference = ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: canonical.digest,
            byte_length: UInt64Decimal(canonical.bytes.len().to_string()),
        };
        let decoded = codec
            .verify_artifact(&reference, &canonical.bytes, limits())
            .unwrap();
        assert!(matches!(decoded.value, ArtifactDocument::Data(_)));
        let closure = crate::storage::StoredClosure {
            root: reference.clone(),
            artifacts: vec![],
            blobs: vec![],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: sha256(b"closure"),
        };
        codec
            .verify_artifact_closure(&reference, &canonical.bytes, &closure, limits())
            .unwrap();
        assert!(
            codec
                .artifact_references(&reference, &canonical.bytes, limits())
                .unwrap()
                .is_empty()
        );
        let mut wrong = reference.clone();
        wrong.digest = sha256(b"wrong");
        assert!(
            codec
                .artifact_references(&wrong, &canonical.bytes, limits())
                .is_err()
        );
        let mut bounded = limits();
        bounded.max_items = UInt64Decimal("0".into());
        assert!(
            codec
                .artifact_references(&reference, &canonical.bytes, bounded)
                .is_err()
        );
        for rejected in [serde_json::json!(null), serde_json::json!(1.5)] {
            let canonical = canonical_json("migra/data/1/jcs-rfc8785-v1", &rejected).unwrap();
            let reference = ArtifactRef {
                kind: "migra.data".into(),
                format_revision: 1,
                digest: canonical.digest,
                byte_length: UInt64Decimal(canonical.bytes.len().to_string()),
            };
            assert!(
                codec
                    .verify_artifact(&reference, &canonical.bytes, limits())
                    .is_err()
            );
        }
    }
    #[test]
    fn project_indexes_are_registered_artifacts_with_closed_arbitrary_names() {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        let bodies = [
            serde_json::json!({"kind":"migra.environment_name","format_version":1,"name":"検証/임의 환경 🌍","environment_id":"env-47","state":{"kind":"bound"}}),
            serde_json::json!({"kind":"migra.target_name","format_version":1,"name":"database:blue","target_id":"target-81","state":{"kind":"bound"}}),
            serde_json::json!({"kind":"migra.binding_name","format_version":1,"environment_id":"env-47","resource":"orders.eu","binding_id":"binding-5","state":{"kind":"bound"}}),
            serde_json::json!({"kind":"migra.worktree_context","format_version":1,"worktree_id":"worktree-3","context_id":"context-5","state":{"kind":"released","operation_id":"release"}}),
        ];
        for body in bodies {
            let kind = body["kind"].as_str().unwrap();
            let domain = format!(
                "migra/{}/1/jcs-rfc8785-v1",
                kind.strip_prefix("migra.").unwrap()
            );
            let canonical = canonical_json(&domain, &body).unwrap();
            let reference = ArtifactRef {
                kind: kind.into(),
                format_revision: 1,
                digest: canonical.digest,
                byte_length: UInt64Decimal(canonical.bytes.len().to_string()),
            };
            assert!(
                codec
                    .verify_artifact(
                        &reference,
                        &canonical.bytes,
                        CodecLimits {
                            max_bytes: UInt64Decimal("4096".into()),
                            max_depth: 32,
                            max_items: UInt64Decimal("128".into())
                        }
                    )
                    .is_ok()
            );
            let mut extra = body;
            extra["environment_class"] = serde_json::json!("production");
            assert!(crate::storage_codec::validate_name_index(&extra, &reference.kind).is_err());
        }
    }
    #[test]
    fn bootstrap_artifact_is_metadata_only_and_retains_its_management_scope() {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        let scope = ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: sha256(b"management scope"),
            byte_length: UInt64Decimal("16".into()),
        };
        let body = serde_json::json!({
            "kind": "migra.authority_bootstrap",
            "bootstrap_version": 1,
            "authority_namespace": "_migra",
            "authority_format": {"id": "migra.postgres.authority", "revision": 1, "digest": sha256(b"authority schema")},
            "intended_incarnation": "intended-incarnation",
            "context": {"project_id": "project", "scope_id": "scope"},
            "management_scope": scope,
            "metadata_only": true
        });
        let canonical = |value: &serde_json::Value| {
            let document =
                canonical_json("migra/authority_bootstrap/1/jcs-rfc8785-v1", value).unwrap();
            let reference = ArtifactRef {
                kind: "migra.authority_bootstrap".into(),
                format_revision: 1,
                digest: document.digest,
                byte_length: UInt64Decimal(document.bytes.len().to_string()),
            };
            (reference, document.bytes)
        };
        let (reference, bytes) = canonical(&body);
        assert!(matches!(
            codec
                .verify_artifact(&reference, &bytes, limits())
                .unwrap()
                .value,
            ArtifactDocument::AuthorityBootstrap(_)
        ));
        assert_eq!(
            codec
                .artifact_references(&reference, &bytes, limits())
                .unwrap(),
            [crate::storage::ResourceSubject::Artifact { artifact: scope }]
        );
        let mut changed = body;
        changed["metadata_only"] = false.into();
        let (reference, bytes) = canonical(&changed);
        assert!(codec.verify_artifact(&reference, &bytes, limits()).is_err());
    }

    #[test]
    fn storage_observations_are_closed_artifacts_without_retaining_observed_targets() {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        let original = serde_json::json!({
            "kind":"migra.storage_evidence","format_version":1,
            "observation":{"kind":"removal","subject_digest":sha256(b"subject"),
                "materialization_generation":"original-generation","operation_id":"original-removal",
                "marker_digest":sha256(b"marker"),"observation":{"kind":"unknown"}}
        });
        for observation in [
            serde_json::json!({"kind":"unknown"}),
            serde_json::json!({"kind":"deleted","fs_profile":"actual-profile"}),
            serde_json::json!({"kind":"missing","fs_profile":"actual-profile"}),
        ] {
            let mut value = original.clone();
            value["observation"]["observation"] = observation;
            let document =
                canonical_json("migra/storage_evidence/1/jcs-rfc8785-v1", &value).unwrap();
            let reference = ArtifactRef {
                kind: "migra.storage_evidence".into(),
                format_revision: 1,
                digest: document.digest,
                byte_length: UInt64Decimal(document.bytes.len().to_string()),
            };
            assert!(matches!(
                codec
                    .verify_artifact(&reference, &document.bytes, limits())
                    .unwrap()
                    .value,
                ArtifactDocument::StorageEvidence(_)
            ));
            assert!(
                codec
                    .artifact_references(&reference, &document.bytes, limits())
                    .unwrap()
                    .is_empty()
            );
        }
        for mutation in [
            "promoted_unknown",
            "extra_field",
            "missing_profile",
            "future_version",
        ] {
            let mut value = original.clone();
            match mutation {
                "promoted_unknown" => {
                    value["observation"]["observation"]["committed"] = true.into()
                }
                "extra_field" => value["authority_granted"] = true.into(),
                "missing_profile" => {
                    value["observation"]["observation"] = serde_json::json!({"kind":"deleted"})
                }
                _ => value["format_version"] = 2.into(),
            }
            let document =
                canonical_json("migra/storage_evidence/1/jcs-rfc8785-v1", &value).unwrap();
            let reference = ArtifactRef {
                kind: "migra.storage_evidence".into(),
                format_revision: 1,
                digest: document.digest,
                byte_length: UInt64Decimal(document.bytes.len().to_string()),
            };
            assert!(
                codec
                    .verify_artifact(&reference, &document.bytes, limits())
                    .is_err(),
                "{mutation}"
            );
        }
    }
    #[test]
    fn operation_artifacts_bind_their_template_without_guessing_inline_data_references() {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        let schema =
            serde_json::json!({"id":"fixture.schema","revision":1,"digest":sha256(b"schema")});
        let template = ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: sha256(b"template"),
            byte_length: UInt64Decimal("8".into()),
        };
        let literal = ArtifactRef {
            digest: sha256(b"ordinary-literal"),
            ..template.clone()
        };
        let value = serde_json::json!({"type":"fixture.sql.bound","version":1,"schema":schema,"resource":"arbitrary-resource",
            "payload":{"schema":schema,"template":template,"bindings":{"/value":{"kind":"literal","value":literal}}},
            "effects":[],"transaction":"required","completion":"effect_receipt","recovery":{"kind":"none"},"required_capabilities":[]});
        let document = canonical_json(migra_core::OPERATION_DIGEST_DOMAIN, &value).unwrap();
        let reference = ArtifactRef {
            kind: "migra.operation".into(),
            format_revision: 1,
            digest: document.digest,
            byte_length: UInt64Decimal(document.bytes.len().to_string()),
        };
        assert!(matches!(
            codec
                .verify_artifact(&reference, &document.bytes, limits())
                .unwrap()
                .value,
            ArtifactDocument::Operation(_)
        ));
        assert_eq!(
            codec
                .artifact_references(&reference, &document.bytes, limits())
                .unwrap(),
            vec![crate::storage::ResourceSubject::Artifact {
                artifact: template.clone()
            }]
        );
        let mut closure = crate::storage::StoredClosure {
            root: reference.clone(),
            artifacts: vec![],
            blobs: vec![],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: sha256(b"closure"),
        };
        assert!(
            codec
                .verify_artifact_closure(&reference, &document.bytes, &closure, limits())
                .is_err()
        );
        closure.artifacts.push(template);
        assert!(
            codec
                .verify_artifact_closure(&reference, &document.bytes, &closure, limits())
                .is_ok()
        );
    }
    #[test]
    fn artifact_closure_cannot_omit_a_typed_required_reference() {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        let dependency = ArtifactRef {
            kind: "migra.connection".into(),
            format_revision: 1,
            digest: sha256(b"connection"),
            byte_length: UInt64Decimal("10".into()),
        };
        let value = serde_json::json!({"kind":"migra.target_record","format_revision":1,"id":"target",
            "state":{"type":"active","name":"independent/db","adapter_id":"postgresql","connection_ref":"connection",
                "connection_snapshot":dependency,"connection_revision":"revision","scope_snapshots":[]}});
        let document = canonical_json("migra/target_record/1/jcs-rfc8785-v1", &value).unwrap();
        let reference = ArtifactRef {
            kind: "migra.target_record".into(),
            format_revision: 1,
            digest: document.digest,
            byte_length: UInt64Decimal(document.bytes.len().to_string()),
        };
        let mut closure = crate::storage::StoredClosure {
            root: reference.clone(),
            artifacts: vec![],
            blobs: vec![],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: sha256(b"closure"),
        };
        assert_eq!(
            codec
                .verify_artifact_closure(&reference, &document.bytes, &closure, limits())
                .unwrap_err()
                .code,
            CodecErrorCode::InvalidValue
        );
        assert_eq!(
            codec
                .artifact_references(&reference, &document.bytes, limits())
                .unwrap(),
            vec![crate::storage::ResourceSubject::Artifact {
                artifact: dependency.clone()
            }]
        );
        closure.artifacts.push(dependency);
        assert!(
            codec
                .verify_artifact_closure(&reference, &document.bytes, &closure, limits())
                .is_ok()
        );
    }
    #[test]
    fn artifact_admission_binds_canonical_bytes_length_kind_and_semantic_hash() {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        let value =
            serde_json::from_str(include_str!("../fixtures/lock-document-v1.json")).unwrap();
        let canonical = canonical_json("migra/lock/1/jcs-rfc8785-v1", &value).unwrap();
        let reference = ArtifactRef {
            kind: "migra.lock".into(),
            format_revision: 1,
            digest: canonical.digest,
            byte_length: UInt64Decimal(canonical.bytes.len().to_string()),
        };
        assert!(matches!(
            codec
                .verify_artifact(&reference, &canonical.bytes, limits())
                .unwrap()
                .value,
            ArtifactDocument::Lock(_)
        ));
        let mut incorrect = reference.clone();
        incorrect.digest = sha256(&canonical.bytes);
        assert_eq!(
            codec
                .verify_artifact(&incorrect, &canonical.bytes, limits())
                .unwrap_err()
                .code,
            CodecErrorCode::NoncanonicalValue
        );
        let mut whitespace = canonical.bytes.clone();
        whitespace.push(b'\n');
        incorrect = reference.clone();
        incorrect.byte_length = UInt64Decimal(whitespace.len().to_string());
        assert_eq!(
            codec
                .verify_artifact(&incorrect, &whitespace, limits())
                .unwrap_err()
                .code,
            CodecErrorCode::NoncanonicalValue
        );
        incorrect = reference.clone();
        incorrect.byte_length = UInt64Decimal("0".into());
        assert_eq!(
            codec
                .verify_artifact(&incorrect, &canonical.bytes, limits())
                .unwrap_err()
                .code,
            CodecErrorCode::InvalidValue
        );
        incorrect = reference;
        incorrect.format_revision = 2;
        assert_eq!(
            codec
                .verify_artifact(&incorrect, &canonical.bytes, limits())
                .unwrap_err()
                .code,
            CodecErrorCode::UnsupportedContract
        );
    }
    fn limits() -> CodecLimits {
        CodecLimits {
            max_bytes: UInt64Decimal("1048576".into()),
            max_depth: 64,
            max_items: UInt64Decimal("10000".into()),
        }
    }
    #[test]
    fn diagnostic_field_comes_from_declared_schema_not_input_keys() {
        assert_eq!(
            declared_field(
                "/$defs/Request_Version/allOf/0/properties/body/required",
                Some("source")
            ),
            Some("/body/source".into())
        );
        assert_eq!(
            declared_field("/$defs/Object/additionalProperties/type", None),
            None
        );
        assert_eq!(
            declared_field("/properties/body/properties/field/pattern", None),
            Some("/body/field".into())
        );
    }
    #[test]
    fn path_and_body_are_selected_before_typed_decode() {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        let reference = registry
            .index()
            .iter()
            .find(|s| s.key.path == ["version"])
            .unwrap()
            .input
            .clone();
        let valid = br#"{"api_version":1,"command":["version"],"body":{}}"#;
        let decoded = codec
            .decode_request(DecodeRequest {
                contract: id(&reference),
                bytes: valid,
                limits: limits(),
            })
            .unwrap();
        assert!(matches!(decoded.value, CommandInput::Version(_)));
        for invalid in [
            br#"{"api_version":1,"command":["--help"],"body":{}}"#.as_slice(),
            br#"{"api_version":1,"command":["version"],"body":{"unexpected":true}}"#.as_slice(),
            br#"{"api_version":1,"command":["version"]}"#.as_slice(),
        ] {
            assert!(
                codec
                    .decode_request(DecodeRequest {
                        contract: id(&reference),
                        bytes: invalid,
                        limits: limits()
                    })
                    .is_err()
            );
        }
    }

    #[test]
    fn frozen_publication_bytes_require_exact_schema_hash_length_and_canonical_form() {
        let registry = BuiltinRegistry::load(|failure: CodecFailure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        let document = canonical_json(
            "migra/data/1/jcs-rfc8785-v1",
            &serde_json::json!({"source":"actual fixed bytes"}),
        )
        .unwrap();
        let reference = ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: document.digest,
            byte_length: UInt64Decimal(document.bytes.len().to_string()),
        };
        let frozen = codec
            .freeze_artifact(&reference, &document.bytes, limits())
            .unwrap();
        assert_eq!(frozen.bytes(), document.bytes);
        assert_eq!(frozen.artifact(), &reference);
        assert_eq!(frozen.schema().id, "migra.data");
        let mut wrong = reference.clone();
        wrong.digest = sha256(b"other bytes");
        assert!(
            codec
                .freeze_artifact(&wrong, &document.bytes, limits())
                .is_err()
        );
        let mut pretty = document.bytes.clone();
        pretty.push(b'\n');
        wrong = reference.clone();
        wrong.byte_length = UInt64Decimal(pretty.len().to_string());
        assert!(codec.freeze_artifact(&wrong, &pretty, limits()).is_err());
        let mut tiny = limits();
        tiny.max_bytes = UInt64Decimal("1".into());
        assert_eq!(
            codec
                .freeze_artifact(&reference, &document.bytes, tiny)
                .err()
                .unwrap()
                .code,
            CodecErrorCode::ResourceLimit
        );
        let mut wrong = reference;
        wrong.format_revision = 2;
        assert!(
            codec
                .freeze_artifact(&wrong, &document.bytes, limits())
                .is_err()
        );
    }
}
