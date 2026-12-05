//! Authoring over an already frozen, explicitly supplied closure. Compilation
//! accepts change entries; every supported TOML document can be parsed/checked.
//! This stage performs no publication, target inspection or writer process I/O.
use crate::{
    AssemblyInput, AuthoringBoundaryFailure as Failure, CandidateAssembler, NormalizationInput,
    NormalizationOutcome, SchemaValidationBytes, TomlFrontend, assembly::BuiltinAssembler,
    backend::FixedBackend, lowering::FixedInputs, schema,
};
use migra_app::{
    authoring::{CheckReport, CheckRequest, CompileOutcome, CompileRequest},
    foundation::PortError,
};
use migra_contracts::{
    self as w, codec,
    documents::AuthoredDocument,
    semantic_json::{self, SemanticBridgeError},
};
use migra_core::{
    self as c, DomainSemantics, FixedDataValidator, ScalarSemantics, StandardScalars,
};

#[derive(Clone, Debug)]
pub struct CompileFailure {
    pub kind: Failure,
    pub source: c::VirtualPath,
    pub domain: Option<c::DomainViolation>,
}
/// Host composition publishes/retains these exact descriptor bytes in the lock.
pub fn builtin_descriptor() -> (c::PinnedComponent, SchemaValidationBytes) {
    builtin_descriptor_for(env!("CARGO_PKG_VERSION"))
}

/// The version identifies the recorded descriptor. Semantic changes must
/// alter the compiler profile so an incompatible lock cannot match it.
pub fn builtin_descriptor_for(version: &str) -> (c::PinnedComponent, SchemaValidationBytes) {
    let document = codec::canonical_json(
        "migra/data/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "implementation":"migra/builtin-compiler", "package_version":version,
            "profile":"fixed-change-ir-v1", "lowering":"explicit-locked-bindings-v1",
            "source":"raw-preserved", "validation":"private-offline-attestations-v1",
            "publication":"application-owned"
        }),
    )
    .expect("fixed builtin descriptor");
    let reference = schema::artifact("migra.data", &document);
    (
        c::PinnedComponent {
            id: schema::name("migra/builtin-compiler"),
            version: version.into(),
            manifest: reference.clone(),
            assets: vec![],
        },
        SchemaValidationBytes {
            reference,
            bytes: document.bytes,
        },
    )
}
/// The v1 transformer preserves current-profile document meaning and bytes.
/// Other reader versions require a separately implemented, pinned transformer.
pub fn builtin_upgrade_descriptor() -> (c::PinnedComponent, SchemaValidationBytes) {
    let document = codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &serde_json::json!({
        "implementation":"migra/builtin-upgrade", "package_version":env!("CARGO_PKG_VERSION"),
        "profile":"current-reader-identity-v1", "source_bytes":"preserve", "destination":"explicit-closure-prefix",
        "reader_change":"unsupported", "lock_change":"none"
    })).expect("fixed transformer descriptor");
    let reference = schema::artifact("migra.data", &document);
    (
        c::PinnedComponent {
            id: schema::name("migra/builtin-upgrade"),
            version: env!("CARGO_PKG_VERSION").into(),
            manifest: reference.clone(),
            assets: vec![],
        },
        SchemaValidationBytes {
            reference,
            bytes: document.bytes,
        },
    )
}
pub struct ChangeCompiler<'a, F, D, E> {
    frontend: &'a F,
    backend: &'a FixedBackend<D>,
    lowering: &'a FixedInputs,
    policy: &'a c::ValidationPolicy,
    errors: E,
}
impl<'a, F, D, E> ChangeCompiler<'a, F, D, E> {
    /// Lowering associations are selected by trusted composition from the same
    /// frozen source, locked schemas and operation registrations; never discovery.
    pub fn new(
        frontend: &'a F,
        backend: &'a FixedBackend<D>,
        lowering: &'a FixedInputs,
        policy: &'a c::ValidationPolicy,
        errors: E,
    ) -> Self {
        Self {
            frontend,
            backend,
            lowering,
            policy,
            errors,
        }
    }
}
impl<F, D, E> ChangeCompiler<'_, F, D, E>
where
    F: TomlFrontend,
    D: Fn(&c::Diagnostics) -> Result<w::domain::Diagnostics, SemanticBridgeError> + Send + Sync,
    E: Fn(CompileFailure) -> PortError + Send + Sync,
{
    fn source_budget(&self, budget: &c::ResourceBudget) -> c::ResourceBudget {
        c::ResourceBudget {
            limits: ["source.files", "source.bytes", "source.file_bytes"]
                .into_iter()
                .map(|key| {
                    let name = schema::name(key);
                    let limit = budget.limits.get(&name).copied().unwrap_or(0).min(
                        self.policy
                            .source_budget
                            .limits
                            .get(&name)
                            .copied()
                            .unwrap_or(0),
                    );
                    (name, limit)
                })
                .collect(),
        }
    }
    pub fn parse(
        &self,
        request: migra_app::authoring::ParseRequest,
    ) -> Result<c::ParsedDocument, PortError> {
        let path = request.source.path.clone();
        let mut budget = request.context.budget;
        for (key, value) in self.source_budget(&budget).limits {
            budget.limits.insert(key, value);
        }
        match self.frontend.normalize(NormalizationInput {
            source: request.source,
            kind: request.expected_kind,
            reader: request.reader,
            schemas: request.schemas,
            budget,
        }) {
            NormalizationOutcome::Normalized { document } => Ok(*document),
            NormalizationOutcome::Rejected { error } => Err(error),
            NormalizationOutcome::Duplicate { diagnostics, .. } => {
                Err((self.errors)(CompileFailure {
                    kind: Failure::DuplicateDefinition,
                    source: path,
                    domain: Some(c::DomainViolation {
                        code: c::DomainViolationCode::DuplicateIdentity,
                        diagnostics,
                    }),
                }))
            }
            NormalizationOutcome::ProfileRejected { diagnostics, .. } => {
                Err((self.errors)(CompileFailure {
                    kind: Failure::UnsupportedTomlValue,
                    source: path,
                    domain: Some(c::DomainViolation {
                        code: c::DomainViolationCode::UnsupportedSemantics,
                        diagnostics,
                    }),
                }))
            }
        }
    }
    pub fn upgrade(
        &self,
        request: migra_app::authoring::UpgradeRequest,
    ) -> Result<migra_app::authoring::UpgradeReport, PortError> {
        let path = request.snapshot.entry.clone();
        let fail = |kind, domain| {
            (self.errors)(CompileFailure {
                kind,
                source: path.clone(),
                domain,
            })
        };
        let profile = match &request.reader {
            c::ReaderSelection::Locked { profile, .. }
            | c::ReaderSelection::BuiltinBaseline { profile, .. } => profile,
        };
        if &request.target != profile || request.transformer != builtin_upgrade_descriptor().0 {
            return Err(fail(Failure::UnsupportedUpgrade, None));
        }
        let policy = c::ValidationPolicy {
            validator: self.policy.validator.clone(),
            lock_schema: self.policy.lock_schema.clone(),
            recipe_schema: self.policy.recipe_schema.clone(),
            candidate_schema: self.policy.candidate_schema.clone(),
            source_budget: self.policy.source_budget.clone(),
        };
        let semantics = c::StandardDomainSemantics::new(self.backend, policy)
            .map_err(|error| fail(Failure::MissingPinnedBytes, Some(error)))?;
        let source = semantics
            .validate_source(
                request.snapshot,
                self.source_budget(&request.context.budget),
            )
            .map_err(|error| {
                fail(
                    match error.code {
                        c::DomainViolationCode::BudgetExceeded => Failure::BudgetExceeded,
                        c::DomainViolationCode::DigestMismatch => Failure::GeneratedBlobMismatch,
                        _ => Failure::InvalidVirtualPath,
                    },
                    Some(error),
                )
            })?
            .into_inner();
        if !source
            .files
            .iter()
            .any(|file| file.path == source.entry && file.role == c::SourceRole::Document)
        {
            return Err(fail(Failure::UnknownDocumentKind, None));
        }
        let original_snapshot = source.source_digest;
        let mut sources = Vec::new();
        let mut differences = Vec::new();
        for file in source.files {
            let destination = StandardScalars
                .virtual_path(format!(
                    "{}/{}",
                    request.destination_root.as_str(),
                    file.path.as_str()
                ))
                .map_err(|error| fail(Failure::InvalidVirtualPath, Some(error)))?;
            let mut replacement = file.clone();
            replacement.path = destination.clone();
            if file.role == c::SourceRole::Document {
                let kind = self.frontend.identify(&file, &request.context.budget)?;
                let before = self.parse(migra_app::authoring::ParseRequest {
                    context: request.context.clone(),
                    source: file.clone(),
                    expected_kind: kind,
                    reader: request.reader.clone(),
                    schemas: request.schemas.clone(),
                })?;
                let after = self.parse(migra_app::authoring::ParseRequest {
                    context: request.context.clone(),
                    source: replacement.clone(),
                    expected_kind: kind,
                    reader: request.reader.clone(),
                    schemas: request.schemas.clone(),
                })?;
                if before.normalized != after.normalized
                    || before.normalized_digest != after.normalized_digest
                {
                    return Err(fail(Failure::LossyUpgrade, None));
                }
            }
            differences.push(migra_app::authoring::DocumentDiff {
                source: file.path,
                destination,
                before: file.digest.clone(),
                after: replacement.digest.clone(),
                semantic_change: false,
                diagnostics: vec![],
            });
            sources.push(replacement);
        }
        Ok(migra_app::authoring::UpgradeReport {
            sources,
            differences,
            issues: vec![],
            proposed_lock: None,
            requires_new_candidate: true,
            original_snapshot,
            target: request.target,
            diagnostics: vec![],
        })
    }
    /// Check a supported document using only its supplied frozen closure. Unlocked
    /// syntax/schema checks do not pretend to prove locked operation semantics;
    /// no writer, native runtime or live target is contacted by this method.
    pub fn check(&self, request: CheckRequest) -> Result<CheckReport, PortError> {
        let path = request.entry.clone();
        let fail = |kind, domain| {
            (self.errors)(CompileFailure {
                kind,
                source: path.clone(),
                domain,
            })
        };
        let domain = |error: c::DomainViolation| {
            fail(
                match error.code {
                    c::DomainViolationCode::DigestMismatch => Failure::GeneratedBlobMismatch,
                    c::DomainViolationCode::MissingFixedBytes => Failure::MissingPinnedBytes,
                    c::DomainViolationCode::BudgetExceeded => Failure::BudgetExceeded,
                    c::DomainViolationCode::DependencyCycle => Failure::DependencyCycle,
                    c::DomainViolationCode::PhaseMismatch => Failure::PhaseMismatch,
                    c::DomainViolationCode::ScopeViolation => Failure::ContainerScopeEscape,
                    c::DomainViolationCode::UnsupportedSemantics => Failure::UnsupportedCapability,
                    _ => Failure::TypeMismatch,
                },
                Some(error),
            )
        };
        if request.entry != request.snapshot.entry {
            return Err(fail(Failure::InvalidVirtualPath, None));
        }
        if request.graph_id.is_some() && request.lock.is_none() {
            return Err(fail(Failure::MissingPinnedBytes, None));
        }
        let policy = c::ValidationPolicy {
            validator: self.policy.validator.clone(),
            lock_schema: self.policy.lock_schema.clone(),
            recipe_schema: self.policy.recipe_schema.clone(),
            candidate_schema: self.policy.candidate_schema.clone(),
            source_budget: self.policy.source_budget.clone(),
        };
        let semantics = c::StandardDomainSemantics::new(self.backend, policy).map_err(&domain)?;
        let source_budget = self.source_budget(&request.context.budget);
        let source = semantics
            .validate_source(request.snapshot, source_budget)
            .map_err(&domain)?
            .into_inner();
        let locked = match (&request.reader, &request.lock) {
            (c::ReaderSelection::BuiltinBaseline { .. }, None) => false,
            (c::ReaderSelection::Locked { profile, lock }, Some(snapshot))
                if lock == &snapshot.artifact
                    && profile.project_config == snapshot.project_config
                    && profile.documents == snapshot.document_profiles
                    && request.schemas == snapshot.schemas =>
            {
                let proof = self
                    .backend
                    .attest(&self.policy.lock_schema, &snapshot.artifact)
                    .map_err(&domain)?;
                semantics
                    .validate_lock_projection(snapshot.clone(), vec![proof])
                    .map_err(&domain)?;
                true
            }
            _ => return Err(fail(Failure::LockProjectionMismatch, None)),
        };
        let entry = source
            .files
            .iter()
            .find(|file| file.path == path && file.role == c::SourceRole::Document)
            .ok_or_else(|| fail(Failure::MissingPinnedBytes, None))?;
        let kind = self.frontend.identify(entry, &request.context.budget)?;
        if kind != c::DocumentKind::Change
            && (request.graph_id.is_some() || !request.build_inputs.is_empty())
        {
            return Err(fail(Failure::UnsupportedOperation, None));
        }
        let parsed = match self.frontend.normalize(NormalizationInput {
            source: entry.clone(),
            kind,
            reader: request.reader.clone(),
            schemas: request.schemas,
            budget: request.context.budget.clone(),
        }) {
            NormalizationOutcome::Normalized { document } => document,
            NormalizationOutcome::Rejected { error } => return Err(error),
            NormalizationOutcome::Duplicate { diagnostics, .. } => {
                return Err(fail(
                    Failure::DuplicateDefinition,
                    Some(c::DomainViolation {
                        code: c::DomainViolationCode::DuplicateIdentity,
                        diagnostics,
                    }),
                ));
            }
            NormalizationOutcome::ProfileRejected { diagnostics, .. } => {
                return Err(fail(
                    Failure::UnsupportedTomlValue,
                    Some(c::DomainViolation {
                        code: c::DomainViolationCode::UnsupportedSemantics,
                        diagnostics,
                    }),
                ));
            }
        };
        let checked_snapshot = source.source_digest.clone();
        let mut diagnostics = parsed.diagnostics.clone();
        let mut compiled = false;
        if let (Some(lock), Some(graph_id)) = (request.lock, request.graph_id) {
            let mut snapshot = c::CompilationSnapshot {
                project_id: lock.project_id.clone(),
                lock,
                graph_id,
                source,
                build_inputs: request.build_inputs,
                base_candidate: None,
                snapshot_digest: checked_snapshot.clone(),
            };
            // The fixed compilation projection excludes its own digest. Use its
            // actual canonical descriptor instead of retagging the source hash.
            snapshot.snapshot_digest = self
                .backend
                .project(c::FixedProjection::Compilation(&snapshot))
                .map_err(&domain)?
                .0
                .digest;
            match self.compile(CompileRequest {
                context: request.context,
                snapshot,
                writer: c::WriterInput::StaticOnly,
            }) {
                CompileOutcome::Compiled {
                    diagnostics: reported,
                    ..
                } => {
                    compiled = true;
                    diagnostics.extend(reported);
                }
                CompileOutcome::Rejected { error } => return Err(error),
                CompileOutcome::WriterRequired {
                    diagnostics: reported,
                    ..
                } => diagnostics.extend(reported),
            }
        } else if !request.build_inputs.is_empty() {
            // Ignoring supplied build values would claim a check of other input.
            return Err(fail(Failure::MissingPinnedBytes, None));
        }
        let layers = [
            c::CheckLayer::TomlSyntax,
            c::CheckLayer::TomlProfile,
            c::CheckLayer::DocumentSchema,
            c::CheckLayer::StaticSemantics,
            c::CheckLayer::OperationPayload,
            c::CheckLayer::NativeRuntime,
            c::CheckLayer::LiveTarget,
            c::CheckLayer::ExternalWriter,
        ]
        .into_iter()
        .map(|layer| {
            let passed = matches!(
                layer,
                c::CheckLayer::TomlSyntax
                    | c::CheckLayer::TomlProfile
                    | c::CheckLayer::DocumentSchema
            ) || (compiled
                && matches!(
                    layer,
                    c::CheckLayer::StaticSemantics | c::CheckLayer::OperationPayload
                ));
            c::LayerResult {
                layer,
                status: if passed {
                    c::LayerStatus::Passed
                } else {
                    c::LayerStatus::NotChecked
                },
                diagnostics: vec![],
            }
        })
        .collect();
        Ok(CheckReport {
            documents: vec![*parsed],
            layers,
            locked,
            reader: request.reader,
            checked_snapshot,
            diagnostics,
        })
    }
    fn checked(&self, request: CompileRequest) -> Result<c::CandidateBundle, PortError> {
        let snapshot = request.snapshot;
        let source_path = snapshot.source.entry.clone();
        let failure = |kind| {
            (self.errors)(CompileFailure {
                kind,
                source: source_path.clone(),
                domain: None,
            })
        };
        let domain = |error: c::DomainViolation| {
            (self.errors)(CompileFailure {
                kind: match error.code {
                    c::DomainViolationCode::DigestMismatch => Failure::GeneratedBlobMismatch,
                    c::DomainViolationCode::MissingFixedBytes => Failure::MissingPinnedBytes,
                    c::DomainViolationCode::BudgetExceeded => Failure::BudgetExceeded,
                    c::DomainViolationCode::DependencyCycle => Failure::DependencyCycle,
                    c::DomainViolationCode::PhaseMismatch => Failure::PhaseMismatch,
                    c::DomainViolationCode::ScopeViolation => Failure::ContainerScopeEscape,
                    c::DomainViolationCode::UnsupportedSemantics => Failure::UnsupportedCapability,
                    _ => Failure::TypeMismatch,
                },
                source: source_path.clone(),
                domain: Some(error),
            })
        };
        let (compiler, _) = builtin_descriptor_for(&snapshot.lock.compiler.version);
        if snapshot.lock.compiler != compiler {
            return Err(failure(Failure::UnsupportedReader));
        }
        self.backend.read(&compiler.manifest).map_err(&domain)?;
        let policy = c::ValidationPolicy {
            validator: self.policy.validator.clone(),
            lock_schema: self.policy.lock_schema.clone(),
            recipe_schema: self.policy.recipe_schema.clone(),
            candidate_schema: self.policy.candidate_schema.clone(),
            source_budget: self.policy.source_budget.clone(),
        };
        let semantics = c::StandardDomainSemantics::new(self.backend, policy).map_err(&domain)?;
        semantics
            .validate_source(
                snapshot.source.clone(),
                self.source_budget(&request.context.budget),
            )
            .map_err(&domain)?;
        let projected = self
            .backend
            .project(c::FixedProjection::Compilation(&snapshot))
            .map_err(&domain)?;
        if projected.0.digest != snapshot.snapshot_digest {
            return Err(failure(Failure::LockProjectionMismatch));
        }
        let lock_proof = self
            .backend
            .attest(&self.policy.lock_schema, &snapshot.lock.artifact)
            .map_err(&domain)?;
        let lock = semantics
            .validate_lock_projection(snapshot.lock.clone(), vec![lock_proof])
            .map_err(&domain)?;
        let source = snapshot
            .source
            .files
            .iter()
            .find(|file| file.path == source_path && file.role == c::SourceRole::Document)
            .ok_or_else(|| failure(Failure::MissingPinnedBytes))?;
        let parsed = match self.frontend.normalize(NormalizationInput {
            source: source.clone(),
            kind: c::DocumentKind::Change,
            reader: c::ReaderSelection::Locked {
                profile: c::ReaderProfile {
                    project_config: snapshot.lock.project_config.clone(),
                    documents: snapshot.lock.document_profiles.clone(),
                },
                lock: snapshot.lock.artifact.clone(),
            },
            schemas: snapshot.lock.schemas.clone(),
            budget: request.context.budget.clone(),
        }) {
            NormalizationOutcome::Normalized { document } => document,
            NormalizationOutcome::Rejected { error } => return Err(error),
            NormalizationOutcome::Duplicate { diagnostics, .. } => {
                return Err((self.errors)(CompileFailure {
                    kind: Failure::DuplicateDefinition,
                    source: source_path.clone(),
                    domain: Some(c::DomainViolation {
                        code: c::DomainViolationCode::DuplicateIdentity,
                        diagnostics,
                    }),
                }));
            }
            NormalizationOutcome::ProfileRejected { diagnostics, .. } => {
                return Err((self.errors)(CompileFailure {
                    kind: Failure::UnsupportedTomlValue,
                    source: source_path.clone(),
                    domain: Some(c::DomainViolation {
                        code: c::DomainViolationCode::UnsupportedSemantics,
                        diagnostics,
                    }),
                }));
            }
        };
        let authored: AuthoredDocument =
            serde_json::from_value(semantic_json::public_value(&parsed.normalized))
                .map_err(|_| failure(Failure::TypeMismatch))?;
        let AuthoredDocument::Change(document) = authored else {
            return Err(failure(Failure::UnknownDocumentKind));
        };
        let max_steps = request
            .context
            .budget
            .limits
            .get(&schema::name("authoring.steps"))
            .copied()
            .unwrap_or(0)
            .min(65_536) as usize;
        let mut recipe = self
            .lowering
            .lower_change(
                &document,
                c::CandidateContext::Graph {
                    project_id: snapshot.project_id.clone(),
                    graph_id: snapshot.graph_id.clone(),
                },
                max_steps,
            )
            .map_err(|error| {
                (self.errors)(CompileFailure {
                    kind: error.kind,
                    source: source_path.clone(),
                    domain: error.domain,
                })
            })?;
        for input in &snapshot.build_inputs {
            if let Some(declaration) = recipe.inputs.iter_mut().find(|declaration| {
                declaration.name == input.name
                    && declaration.phase == c::InputPhase::Build
                    && declaration.r#type == input.r#type
            }) {
                declaration.default = Some(input.value.clone());
            }
        }
        let (reference, _) = self
            .backend
            .project(c::FixedProjection::Recipe(&recipe))
            .map_err(&domain)?;
        let proof = self
            .backend
            .attest(&self.policy.recipe_schema, &reference)
            .map_err(&domain)?;
        let recipe = semantics
            .validate_recipe(recipe, &lock, vec![proof])
            .map_err(&domain)?;
        let mut source_map = vec![c::ProvenanceEntry {
            output_pointer: StandardScalars.pointer(String::new()).unwrap(),
            source_path: source_path.clone(),
            source_pointer: Some(StandardScalars.pointer(String::new()).unwrap()),
            byte_range: Some(c::ByteRange {
                start: 0,
                end: source.bytes.len() as u64,
            }),
        }];
        for index in 0..document.steps.len() {
            let pointer = StandardScalars.pointer(format!("/steps/{index}")).unwrap();
            let range = parsed
                .source_map
                .iter()
                .find(|entry| entry.pointer == pointer)
                .map(|entry| c::ByteRange {
                    start: entry.primary.raw_start,
                    end: entry.primary.raw_end,
                });
            source_map.push(c::ProvenanceEntry {
                output_pointer: pointer.clone(),
                source_path: source_path.clone(),
                source_pointer: Some(pointer),
                byte_range: range,
            });
        }
        let lowering = c::LoweredOperations {
            recipe: recipe.get().clone(),
            assets: vec![],
            source_map,
            determinism: c::Determinism::Deterministic {
                inputs: vec![snapshot.lock.artifact.clone(), reference],
            },
            generated_blobs: vec![],
        };
        let mut lowerings = vec![lowering];
        let writer_attempt = match request.writer {
            c::WriterInput::StaticOnly => None,
            c::WriterInput::ExternalOutput { attempt, output } => {
                if attempt.snapshot != snapshot.snapshot_digest
                    || attempt.writer.kind != c::WriterKind::External
                    || !snapshot.lock.writers.contains(&attempt.writer)
                    || attempt.evidence.is_empty()
                    || output.recipe != *recipe.get()
                    || output
                        .assets
                        .iter()
                        .any(|asset| asset.sensitivity != c::Sensitivity::Public)
                {
                    return Err(failure(Failure::WriterAttemptMismatch));
                }
                let bytes = self.backend.read(&attempt.output).map_err(&domain)?;
                let limits = w::commands::CodecLimits {
                    max_bytes: w::UInt64Decimal("1048576".into()),
                    max_depth: 64,
                    max_items: w::UInt64Decimal("10000".into()),
                };
                let wire = codec::parse_json(&bytes, &limits)
                    .map_err(|_| failure(Failure::WriterAttemptMismatch))?;
                let wire: w::domain::LoweredOperations = serde_json::from_value(wire)
                    .map_err(|_| failure(Failure::WriterAttemptMismatch))?;
                let mut budget = w::raw_core::ValueBudget {
                    nodes: 10_000,
                    max_depth: 64,
                    string_bytes: 1_048_576,
                };
                if w::raw_core::writer_lowering(&wire, &mut budget)
                    .map_err(|_| failure(Failure::WriterAttemptMismatch))?
                    != *output
                {
                    return Err(failure(Failure::WriterAttemptMismatch));
                }
                self.backend
                    .attest(&attempt.writer.output_schema, &attempt.output)
                    .map_err(&domain)?;
                for evidence in &attempt.evidence {
                    self.backend.read(evidence).map_err(&domain)?;
                }
                lowerings.push(*output);
                Some(*attempt)
            }
        };
        BuiltinAssembler::new(self.backend, self.policy, domain).assemble(AssemblyInput {
            snapshot,
            recipe,
            lowerings,
            writer_attempt,
            budget: request.context.budget,
        })
    }
    pub fn compile(&self, request: CompileRequest) -> CompileOutcome {
        match self.checked(request) {
            Ok(bundle) => CompileOutcome::Compiled {
                bundle: Box::new(bundle),
                diagnostics: vec![],
            },
            Err(error) => CompileOutcome::Rejected { error },
        }
    }
}

impl<F, D, E> migra_app::authoring::AuthoringPort for ChangeCompiler<'_, F, D, E>
where
    F: TomlFrontend + crate::FormatProvider,
    D: Fn(&c::Diagnostics) -> Result<w::domain::Diagnostics, SemanticBridgeError> + Send + Sync,
    E: Fn(CompileFailure) -> PortError + Send + Sync,
{
    fn parse(
        &self,
        request: migra_app::authoring::ParseRequest,
    ) -> Result<c::ParsedDocument, PortError> {
        ChangeCompiler::parse(self, request)
    }
    fn check(&self, request: CheckRequest) -> Result<CheckReport, PortError> {
        ChangeCompiler::check(self, request)
    }
    fn compile(&self, request: CompileRequest) -> CompileOutcome {
        ChangeCompiler::compile(self, request)
    }
    fn format(
        &self,
        request: migra_app::authoring::FormatRequest,
    ) -> Result<migra_app::authoring::FormatReport, PortError> {
        self.frontend.format(request)
    }
    fn upgrade(
        &self,
        request: migra_app::authoring::UpgradeRequest,
    ) -> Result<migra_app::authoring::UpgradeReport, PortError> {
        ChangeCompiler::upgrade(self, request)
    }
}
