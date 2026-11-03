//! Compile a change entry over an already frozen, explicitly supplied closure.
//! This stage performs no publication, target inspection or writer process I/O.
use crate::{
    AssemblyInput, AuthoringBoundaryFailure as Failure, CandidateAssembler, NormalizationInput,
    NormalizationOutcome, SchemaValidationBytes, TomlFrontend, assembly::BuiltinAssembler,
    backend::FixedBackend, lowering::FixedInputs, schema,
};
use migra_app::{
    authoring::{CompileOutcome, CompileRequest},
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
    let document = codec::canonical_json(
        "migra/data/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "implementation":"migra/builtin-compiler", "package_version":env!("CARGO_PKG_VERSION"),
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
        let (compiler, _) = builtin_descriptor();
        if snapshot.lock.compiler != compiler {
            return Err(failure(Failure::UnsupportedReader));
        }
        self.backend.read(&compiler.manifest).map_err(&domain)?;
        if !matches!(request.writer, c::WriterInput::StaticOnly) {
            return Err(failure(Failure::WriterAttemptMismatch));
        }
        let policy = c::ValidationPolicy {
            validator: self.policy.validator.clone(),
            lock_schema: self.policy.lock_schema.clone(),
            recipe_schema: self.policy.recipe_schema.clone(),
            candidate_schema: self.policy.candidate_schema.clone(),
            source_budget: self.policy.source_budget.clone(),
        };
        let semantics = c::StandardDomainSemantics::new(self.backend, policy).map_err(&domain)?;
        semantics
            .validate_source(snapshot.source.clone(), self.policy.source_budget.clone())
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
        let recipe = self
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
        BuiltinAssembler::new(self.backend, self.policy, domain).assemble(AssemblyInput {
            snapshot,
            recipe,
            lowerings: vec![lowering],
            writer_attempt: None,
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
