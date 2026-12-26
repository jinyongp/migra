//! Explicit init dispatch. Native owners are constructed only after admission;
//! every error after root creation is assessed as an application outcome.
use crate::{
    ParsedInvocation, diagnostics::InvocationDiagnostics, pipeline, session::RuntimeFailure, text,
};
use migra_app::{
    foundation::{CallContext, PortError},
    management::{AllocatedIdentity, IdentityPurpose, IdentitySourcePort},
};
use migra_contracts::{
    self as w,
    cli::*,
    codec::CodecFailure,
    commands::{CodecError, CodecErrorCode, CommandKey, CommandRegistry, ContractCodec},
    diagnostic_archive::DiagnosticArchive,
    diagnostics::{DiagnosticCatalog, DiagnosticEmission, ObservationContext},
    registry::BuiltinRegistry,
    text::TextPresentationContext,
    *,
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_platform::{NativePath, input::ExplicitInputs, paths::native_path};
use migra_store::{
    coordinator::StoreCoordinator,
    diagnostics::{PublishedStoreDiagnostics, StoreDiagnosticOrigin, StoreDiagnosticRequest},
    initialization::{InitializationJournal, InitializationReservationObservation},
};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone)]
pub(crate) struct Publications {
    pub(crate) catalog: Arc<DiagnosticCatalog>,
    pub(crate) archive: Arc<DiagnosticArchive>,
    pub(crate) facts: DiagnosticFactsDto,
    pub(crate) fallback: PortError,
    pub(crate) fallback_wire: Vec<CommandDiagnostic>,
    pub(crate) failed: Arc<AtomicBool>,
    pub(crate) error_phase: Phase,
}
type StoreFacts = Box<dyn Fn(&StoreDiagnosticRequest) -> DiagnosticFactsDto + Send + Sync>;

fn initialization_failure(
    publisher: &Publications,
    failure: &crate::local_initialization::workflow::InitializationStop,
) -> PortError {
    use crate::local_initialization::{
        assets::InitialAssetFailure as Assets, completion::InitialFinishFailure as Completion,
        project::LocalProjectFailure as Project, workflow::InitializationStop as Stop,
    };
    use c::ErrorCode as Code;
    use migra_store::initialization::{
        completion::InitialCompletionFailure, result::InitialResultFailure,
    };
    let (code, label) = match failure {
        Stop::Completion(Completion::Completion(
            InitialCompletionFailure::Port(error)
            | InitialCompletionFailure::Result(InitialResultFailure::Port(error)),
        )) => return error.clone(),
        Stop::Project(Project::Catalog(error)) => (
            crate::local_errors::catalog(&error.code),
            "local.project-catalog",
        ),
        Stop::Project(Project::Host(error)) | Stop::Host(error) => (
            crate::local_errors::host(error),
            "local.initialization-host",
        ),
        Stop::Project(Project::TemplateMismatch) => {
            (Code::IntegrityFailed, "local.project-template")
        }
        Stop::Template(_) | Stop::Project(Project::Template(_)) => {
            (Code::IntegrityFailed, "local.initialization-template")
        }
        Stop::Reservation(_) | Stop::ReservationUnconfirmed => {
            (Code::Unavailable, "local.initialization-reservation")
        }
        Stop::Project(_) => (Code::Unavailable, "local.initialization-project"),
        Stop::Assets(Assets::Port(error)) => return error.clone(),
        Stop::Assets(Assets::ReservationUnconfirmed(_)) => (
            Code::Unavailable,
            "local.initialization-original-reservation",
        ),
        Stop::Assets(Assets::RecipeUnconfirmed(_)) => {
            (Code::Unavailable, "local.initialization-source-recipe")
        }
        Stop::Assets(Assets::SelectionMismatch) => {
            (Code::Unavailable, "local.initialization-asset-selection")
        }
        Stop::Assets(Assets::PinnedBytesUnavailable { .. }) => {
            (Code::Unavailable, "local.initialization-pinned-bytes")
        }
        Stop::Assets(_) | Stop::ArtifactStore(_) | Stop::PublicationUnconfirmed => {
            (Code::Unavailable, "local.initialization-assets")
        }
        Stop::Protection(_) | Stop::ProtectionUnconfirmed => {
            (Code::Unavailable, "local.initialization-lock")
        }
        Stop::Sources(_) | Stop::SourcesUnconfirmed => {
            (Code::Unavailable, "local.initialization-sources")
        }
        Stop::Receipt(_) | Stop::ReceiptUnconfirmed => {
            (Code::Unavailable, "local.initialization-receipt")
        }
        Stop::Adoption(_) | Stop::AdoptionUnconfirmed => {
            (Code::Unavailable, "local.initialization-adoption")
        }
        Stop::References(_) | Stop::ReferencesUnconfirmed => {
            (Code::Unavailable, "local.initialization-references")
        }
        Stop::Completion(_) | Stop::CompletionUnconfirmed => {
            (Code::Unavailable, "local.initialization-completion")
        }
        Stop::Restore(_) => (Code::IntegrityFailed, "local.initialization-restore"),
    };
    publisher.error(code, label)
}

pub(crate) struct InvocationStoreDiagnostics {
    publisher: PublishedStoreDiagnostics<StoreFacts>,
    failed: Arc<AtomicBool>,
}
impl migra_store::diagnostics::StoreDiagnostics for InvocationStoreDiagnostics {
    fn issue(&self, request: StoreDiagnosticRequest) -> PortError {
        let error = migra_store::diagnostics::StoreDiagnostics::issue(&self.publisher, request);
        if self.publisher.publication_failed() {
            self.failed.store(true, Ordering::Release);
        }
        error
    }
    fn export(
        &self,
        error: &PortError,
        call: &CallContext,
    ) -> Result<w::foundation::PortErrorDto, PortError> {
        let result =
            migra_store::diagnostics::StoreDiagnostics::export(&self.publisher, error, call);
        if self.publisher.publication_failed() {
            self.failed.store(true, Ordering::Release);
        }
        result
    }
}
/// Every return path carries the store publisher's failure latch into the
/// invocation assessment, including an early `?` while observing an original.
pub(crate) struct StoreReporting<
    'a,
    F: Fn(&StoreDiagnosticRequest) -> DiagnosticFactsDto + Send + Sync,
> {
    pub(crate) publisher: &'a PublishedStoreDiagnostics<F>,
    pub(crate) failed: &'a AtomicBool,
}
impl<F: Fn(&StoreDiagnosticRequest) -> DiagnosticFactsDto + Send + Sync> Drop
    for StoreReporting<'_, F>
{
    fn drop(&mut self) {
        if self.publisher.publication_failed() {
            self.failed.store(true, Ordering::Release);
        }
    }
}
fn phase(facts: &mut DiagnosticFactsDto, phase: Phase) {
    facts.context_slots.insert(
        w::catalog::ContextSlot::Phase,
        ContextSlotValue::Observed {
            value: Box::new(ContextObservedValue::Phase { value: phase }),
        },
    );
}
fn issued(
    catalog: &DiagnosticCatalog,
    archive: &DiagnosticArchive,
    mut facts: DiagnosticFactsDto,
    code: &str,
    parameters: BTreeMap<String, DiagnosticParameterValue>,
    native_code: c::ErrorCode,
    selected_phase: Phase,
) -> Result<PortError, ()> {
    phase(&mut facts, selected_phase);
    let diagnostic = catalog
        .issue(DiagnosticEmission {
            code: DiagnosticCode(code.into()),
            parameters,
            severity: Severity::Error,
            phase: selected_phase,
            retry: Retry::Never,
            facts,
            path: Location::None,
            related: vec![],
            observation: ObservationContext::OwnedContract,
        })
        .map_err(|_| ())?;
    Ok(PortError {
        code: native_code,
        diagnostics: archive.import(&[diagnostic]).map_err(|_| ())?,
        retry: c::Retry::Never,
        phase: match selected_phase {
            Phase::BeforeDispatch => c::Phase::BeforeDispatch,
            Phase::Observation => c::Phase::Observation,
            Phase::Materialization => c::Phase::Materialization,
            Phase::Reporting => c::Phase::Reporting,
        },
    })
}
impl Publications {
    pub(crate) fn new(
        catalog: Arc<DiagnosticCatalog>,
        archive: Arc<DiagnosticArchive>,
        facts: DiagnosticFactsDto,
    ) -> Result<Self, ()> {
        let fallback = issued(
            &catalog,
            &archive,
            facts.clone(),
            "migra.reporting.failed",
            BTreeMap::new(),
            c::ErrorCode::Internal,
            Phase::Reporting,
        )?;
        let fallback_wire = archive.export(&fallback.diagnostics).map_err(|_| ())?;
        Ok(Self {
            catalog,
            archive,
            facts,
            fallback,
            fallback_wire,
            failed: Arc::new(AtomicBool::new(false)),
            error_phase: Phase::Materialization,
        })
    }
    pub(crate) fn error(&self, code: c::ErrorCode, label: &'static str) -> PortError {
        let (diagnostic, parameter) = match code {
            c::ErrorCode::Denied => ("migra.authority.denied", "action"),
            c::ErrorCode::Conflict => ("migra.storage.transition_conflict", "reason"),
            c::ErrorCode::InvalidInput => ("migra.storage.request_invalid", "request"),
            c::ErrorCode::Unsupported => ("migra.platform.unsupported_guarantee", "guarantee"),
            c::ErrorCode::Internal => ("migra.internal.unexpected", "boundary"),
            c::ErrorCode::IntegrityFailed => ("migra.storage.record_inconsistent", "record"),
            c::ErrorCode::BudgetExceeded => ("migra.storage.budget_exceeded", "budget"),
            c::ErrorCode::NotFound => ("migra.observation.unavailable", "subject"),
            _ => ("migra.dependency.unavailable", "dependency"),
        };
        self.issue_text(diagnostic, code, &[(parameter, label)])
    }
    /// An external history input value breaks a document rule. `input` is
    /// the JSON pointer of the value inside the request.
    pub(crate) fn history_input(&self, input: &str, rule: &'static str) -> PortError {
        self.issue_text(
            "migra.adoption.history_input_invalid",
            c::ErrorCode::InvalidInput,
            &[("input", input), ("rule", rule)],
        )
    }
    /// A history source holds an entry the operator must resolve first.
    /// Entries are named by position: source contents never enter diagnostics.
    pub(crate) fn history_incomplete(&self, source: &str, entry: &str, state: &str) -> PortError {
        self.issue_text(
            "migra.adoption.history_incomplete",
            c::ErrorCode::Conflict,
            &[("source", source), ("entry", entry), ("state", state)],
        )
    }
    /// Issue a cataloged diagnostic whose parameters are all text.
    pub(crate) fn issue_text(
        &self,
        diagnostic: &str,
        code: c::ErrorCode,
        parameters: &[(&str, &str)],
    ) -> PortError {
        issued(
            &self.catalog,
            &self.archive,
            self.facts.clone(),
            diagnostic,
            parameters
                .iter()
                .map(|(name, value)| {
                    (
                        (*name).into(),
                        DiagnosticParameterValue::TextSafe {
                            value: (*value).into(),
                        },
                    )
                })
                .collect(),
            code,
            self.error_phase,
        )
        .unwrap_or_else(|_| {
            self.failed.store(true, Ordering::Release);
            PortError {
                code,
                ..self.fallback.clone()
            }
        })
    }
    pub(crate) fn wire(&self, error: &PortError) -> Vec<CommandDiagnostic> {
        self.archive.export(&error.diagnostics).unwrap_or_else(|_| {
            self.failed.store(true, Ordering::Release);
            self.fallback_wire.clone()
        })
    }
    pub(crate) fn run_outcome(&self, status: w::cli::RunStatus) -> Vec<CommandDiagnostic> {
        use w::cli::RunStatus;
        let (diagnostic, code) = match status {
            RunStatus::Failed => ("migra.execution.operation_failed", c::ErrorCode::Conflict),
            RunStatus::Cancelled => ("migra.wait.cancelled", c::ErrorCode::CancelledBeforeStart),
            RunStatus::Unknown => ("migra.execution.outcome_unknown", c::ErrorCode::Unavailable),
            RunStatus::CancelRequested => (
                "migra.execution.cancellation_unconfirmed",
                c::ErrorCode::Unavailable,
            ),
            RunStatus::Accepted | RunStatus::Running | RunStatus::Paused => {
                ("migra.wait.deadline_exceeded", c::ErrorCode::Unavailable)
            }
            RunStatus::Succeeded => return vec![],
        };
        let error = issued(
            &self.catalog,
            &self.archive,
            self.facts.clone(),
            diagnostic,
            BTreeMap::new(),
            code,
            Phase::Observation,
        )
        .unwrap_or_else(|_| self.error(code, "run.original-outcome"));
        self.wire(&error)
    }
    pub(crate) fn store(
        &self,
        authority: &c::ArtifactRef,
        call: &CallContext,
    ) -> Result<Arc<InvocationStoreDiagnostics>, PortError> {
        let authority = w::semantic_json::artifact_ref(authority)
            .map_err(|_| self.error(c::ErrorCode::Internal, "store.authority-reference"))?;
        let mut facts = self.facts.clone();
        facts.responsibility = DiagnosticScope::Store {
            authority: authority.clone(),
        };
        facts.context_slots.insert(
            w::catalog::ContextSlot::ResponsibilityScope,
            ContextSlotValue::Observed {
                value: Box::new(ContextObservedValue::Scope {
                    value: facts.responsibility.clone(),
                }),
            },
        );
        let fallback = Self::new(self.catalog.clone(), self.archive.clone(), facts.clone())
            .map_err(|_| {
                self.failed.store(true, Ordering::Release);
                self.fallback.clone()
            })?;
        let memory: StoreFacts = Box::new(move |request| {
            let mut current = facts.clone();
            if let Some(operation) = &request.operation_id {
                if let Some(link) = &mut current.request {
                    link.operation_id = Some(OpaqueId(operation.as_str().into()));
                }
                current.context_slots.insert(
                    w::catalog::ContextSlot::Operation,
                    ContextSlotValue::Observed {
                        value: Box::new(ContextObservedValue::Identity {
                            namespace: w::catalog::ContextSlot::Operation,
                            value: OpaqueId(operation.as_str().into()),
                        }),
                    },
                );
            }
            current
        });
        let publisher = PublishedStoreDiagnostics::new(
            self.catalog.clone(),
            self.archive.clone(),
            StoreDiagnosticOrigin {
                invocation: call.correlation_id.clone(),
                command: self
                    .facts
                    .context_slots
                    .get(&w::catalog::ContextSlot::Command)
                    .and_then(|slot| match slot {
                        ContextSlotValue::Observed { value } => match value.as_ref() {
                            ContextObservedValue::Command { path, .. } => Some(path.clone()),
                            _ => None,
                        },
                        _ => None,
                    })
                    .ok_or_else(|| self.fallback.clone())?,
                authority,
            },
            memory,
            fallback.fallback,
            128,
        )
        .map_err(|_| {
            self.failed.store(true, Ordering::Release);
            self.fallback.clone()
        })?;
        Ok(Arc::new(InvocationStoreDiagnostics {
            publisher,
            failed: self.failed.clone(),
        }))
    }
}
/// Resolve dot components without following links or resolving `..` across a
/// link. Native registration subsequently rejects all symlink components.
pub(crate) fn absolute(path: PathBuf) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            #[cfg(windows)]
            Component::Prefix(prefix)
                if matches!(
                    prefix.kind(),
                    std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
                ) =>
            {
                result.push(component)
            }
            Component::RootDir | Component::Normal(_) => result.push(component),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(result)
}

pub(crate) fn home() -> Option<PathBuf> {
    #[cfg(unix)]
    let configured = std::env::var_os("HOME").map(PathBuf::from);
    #[cfg(windows)]
    let configured = std::env::home_dir();
    configured.and_then(absolute)
}

pub(crate) fn native(path: &Path) -> NativePath {
    native_path(path.as_os_str())
}
/// The files of the largest migration history an adoption captures, and the
/// documents that describe it.
const SOURCE_ENTRIES: u64 = crate::history_input::MAX_FILES as u64 + 128;

/// How long local work of one command may take.
const LOCAL_WORK: std::time::Duration = std::time::Duration::from_secs(60);

/// The same call with its time counted from now. What a long run did must be
/// recorded even when the run used up the command's own time.
pub(crate) fn renewed(call: &CallContext) -> CallContext {
    CallContext {
        deadline: Some(std::time::Instant::now() + LOCAL_WORK),
        ..call.clone()
    }
}

pub(crate) fn call(invocation: &OpaqueId) -> Result<CallContext, CodecFailure> {
    Ok(CallContext {
        correlation_id: w::raw_core::identity(invocation)?,
        deadline: Some(std::time::Instant::now() + LOCAL_WORK),
        budget: c::Budget {
            limits: [
                ("catalog.bytes", 16 * 1024 * 1024),
                // Recording such a capture takes several for each of its files.
                ("catalog.records", 8192),
                ("catalog.operations", 16_384),
                ("source.path_segments", 128),
                ("host.identity_bytes", 32),
                ("store.read_bytes", 16 * 1024 * 1024),
                ("store.write_bytes", 16 * 1024 * 1024),
                ("store.entries", 4096),
                ("store.chunks", 128),
                ("store.artifact_bytes", 1024 * 1024),
                ("store.document_items", 16_384),
                ("store.document_depth", 64),
                // One capture holds the files of a whole migration history, at
                // most 16 MiB. Each is read twice, and storing it counts as
                // 64 KiB on top of its size.
                ("source.entries", SOURCE_ENTRIES),
                ("source.manifest_bytes", 1024 * 1024),
                ("source.read_bytes", 32 * 1024 * 1024),
                (
                    "source.write_bytes",
                    16 * 1024 * 1024 + SOURCE_ENTRIES * 64 * 1024,
                ),
                ("release.asset_bytes", 512 * 1024 * 1024),
                ("release.asset_count", 128),
                ("output.read_bytes", 16 * 1024 * 1024),
                ("output.write_bytes", 16 * 1024 * 1024),
                ("output.path_segments", 32),
            ]
            .into_iter()
            .map(|(key, value)| {
                (
                    StandardScalars.name(key.into()).expect("fixed budget name"),
                    value,
                )
            })
            .collect(),
        },
    })
}

pub async fn execute<E: Fn(CodecFailure) -> CodecError, R: Read + Send>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    inputs: &ExplicitInputs<R>,
    mut invocation: ParsedInvocation,
    invocation_id: OpaqueId,
    catalog: Arc<DiagnosticCatalog>,
    presentation: &TextPresentationContext,
) -> Result<pipeline::StaticResult, RuntimeFailure> {
    let engine = match w::classifier::AssessmentEngine::builtin() {
        Ok(engine) => engine,
        Err(error) => {
            return Err(RuntimeFailure::Admission {
                invocation: Box::new(invocation),
                failure: Box::new(error.into()),
            });
        }
    };
    let admission = |code: CodecErrorCode| {
        let spec = registry.lookup(
            &CommandKey {
                executable: Program::Migra,
                path: vec!["init".into()],
            },
            1,
        )?;
        let issuer = InvocationDiagnostics::new(catalog.clone(), invocation_id.clone(), Some(spec))
            .map_err(|_| registry.rejection(CodecErrorCode::InvalidValue))?;
        issuer
            .codec(
                code.into(),
                crate::diagnostics::AdmissionBoundary::Arguments,
            )
            .map_err(|_| registry.rejection(code))
    };
    // These observations precede any native state construction. Keep the
    // original invocation unchanged if admission cannot produce a runtime.
    let prepare = || -> Result<_, CodecError> {
        if invocation.options.project.is_some() || invocation.options.config.is_some() {
            return Err(registry.rejection(CodecErrorCode::InvalidValue));
        }
        let CommandInput::Init(request) = &invocation.request else {
            return Err(registry.rejection(CodecErrorCode::InvalidValue));
        };
        let replacement = match (&request.body.replace_request_id, &request.body.if_revision) {
            (None, None) => None,
            (Some(previous), Some(revision)) => {
                if request.request_id.is_none() {
                    return Err(registry.rejection(CodecErrorCode::MissingField));
                }
                if request.request_id.as_ref() == Some(previous) {
                    return Err(registry.rejection(CodecErrorCode::InvalidValue));
                }
                Some(
                    migra_store::initialization::reservation::InitializationReplacement {
                        request_id: w::raw_core::identity(previous)
                            .map_err(|cause| registry.rejection(cause.code))?,
                        revision: w::raw_core::revision(revision)
                            .map_err(|cause| registry.rejection(cause.code))?,
                    },
                )
            }
            _ => return Err(registry.rejection(CodecErrorCode::MissingField)),
        };
        let directory = inputs
            .path(Path::new(
                request
                    .body
                    .directory
                    .as_ref()
                    .map_or(".", |path| path.0.as_str()),
            ))
            .ok()
            .and_then(absolute)
            .ok_or_else(|| registry.rejection(CodecErrorCode::InvalidValue))?;
        // One private leaf under the existing home avoids recursive ambient
        // mkdir/chmod. The authoritative state is outside the checkout.
        let home = home().ok_or_else(|| registry.rejection(CodecErrorCode::InvalidValue))?;
        let state = home.join(".migra");
        if directory.to_str().is_none()
            || state.starts_with(&directory)
            || directory.starts_with(&state)
        {
            return Err(registry.rejection(CodecErrorCode::InvalidValue));
        }
        let call = call(&invocation_id).map_err(|cause| registry.rejection(cause.code))?;
        let requested = request
            .body
            .project_id
            .as_ref()
            .map(w::raw_core::identity)
            .transpose()
            .map_err(|cause| registry.rejection(cause.code))?;
        let name = request
            .body
            .name
            .as_ref()
            .map(|name| StandardScalars.name(name.clone()))
            .transpose()
            .map_err(|_| registry.rejection(CodecErrorCode::InvalidValue))?;
        let mut facts =
            catalog.input_facts(invocation_id.clone(), Program::Migra, vec!["init".into()]);
        facts.origin = DiagnosticOrigin::Builtin {
            component: "migra-cli.initialization".into(),
        };
        facts.dispatch = DispatchKnowledge::MayHaveSent {
            evidence_refs: vec![],
        };
        facts.effect = EffectKnowledge::Unknown {
            evidence_refs: vec![],
        };
        let publications = Publications::new(
            catalog.clone(),
            Arc::new(DiagnosticArchive::new(4096, 8 * 1024 * 1024)),
            facts,
        )
        .map_err(|_| registry.rejection(CodecErrorCode::InvalidValue))?;
        Ok((
            directory,
            state,
            call,
            requested,
            name,
            publications,
            replacement,
        ))
    };
    let (directory, state, call, requested, name, publications, replacement) = match prepare() {
        Ok(value) => value,
        Err(error) => {
            let failure = admission(error.code).unwrap_or_else(|error| error);
            return Err(RuntimeFailure::Admission {
                invocation: Box::new(invocation),
                failure: Box::new(failure.into()),
            });
        }
    };
    let mut stage = Stage::default();
    let mut checkout = false;
    let execution = async {
        let CommandInput::Init(request) = &mut invocation.request else {
            unreachable!("selected init")
        };
        let folder = Folder {
            directory: &directory,
            state: &state,
            call: &call,
            publications: &publications,
        };
        if replacement.is_none() {
            // Nothing has changed until the project of the folder is known.
            stage.no_effects = true;
            let mut looking = publications.clone();
            looking.facts.effect = EffectKnowledge::None {};
            let looking = Folder {
                publications: &looking,
                ..folder
            };
            let found = crate::checkout::find(registry, inputs, &looking, &request.body).await?;
            if let Some(found) = found {
                checkout = true;
                return found
                    .connect(registry, &folder, request.request_id.as_ref(), &mut stage)
                    .await;
            }
            stage.no_effects = false;
        }
        let wanted = Wanted {
            project_id: requested,
            name,
            replacement,
        };
        let project = &create(&folder, wanted, &mut request.request_id, &mut stage).await?;
        let replay = stage.replay;
        let mut files = Vec::new();
        let mut config_revision = None;
        let mut lock_revision = Nullable::Null;
        for file in &project.files {
            let relative = file
                .path
                .segments
                .iter()
                .map(|name| name.as_str())
                .collect::<Vec<_>>()
                .join("/");
            let path = directory
                .join(&relative)
                .into_os_string()
                .into_string()
                .map_err(|_| {
                    publications.error(c::ErrorCode::Unsupported, "output.path-encoding")
                })?;
            match relative.as_str() {
                "migra.toml" => config_revision = Some(Revision(file.revision.as_str().into())),
                "migra.lock.json" => {
                    lock_revision = Nullable::Value(Revision(file.revision.as_str().into()))
                }
                _ => {}
            }
            files.push(FileResult {
                path: AbsolutePath(path),
                blob: {
                    w::semantic_json::blob_ref(&file.blob).map_err(|_| {
                        publications.error(c::ErrorCode::Internal, "output.initial-blob")
                    })?
                },
                kind: if relative == "migra.toml" {
                    "configuration"
                } else {
                    "lock"
                }
                .into(),
                created: !replay,
                source_ref: Nullable::Value(
                    w::semantic_json::artifact_ref(&project.creation_receipt).map_err(|_| {
                        publications.error(c::ErrorCode::Internal, "output.creation-reference")
                    })?,
                ),
            });
        }
        let data = InitData {
            project_id: OpaqueId(project.project_id.as_str().into()),
            files,
            config_revision: config_revision.ok_or_else(|| {
                publications.error(c::ErrorCode::IntegrityFailed, "output.initial-config")
            })?,
            lock_revision,
            execution_eligible: project.execution_eligible,
            missing_pins: project
                .missing_pins
                .iter()
                .map(|name| name.as_str().into())
                .collect(),
        };
        Ok(data)
    }
    .await;
    let failure_code = execution.as_ref().err().map(|error| error.code);
    let Stage {
        no_effects,
        completed,
        replay,
        receipt,
    } = stage;
    let (data, diagnostics, success) = match execution {
        Ok(data) => (Some(CommandData::Init(Box::new(data))), vec![], true),
        Err(error) => (None, publications.wire(&error), false),
    };
    let reporting_failed = publications.failed.load(Ordering::Acquire) || (completed && !success);
    let diagnostics = if reporting_failed && diagnostics.is_empty() {
        publications.fallback_wire.clone()
    } else {
        diagnostics
    };
    use crate::initialization_outcome::InitializationKnowledge as Knowledge;
    let knowledge = if completed {
        Knowledge::Completed {
            original_replay: replay,
        }
    } else if no_effects {
        Knowledge::StoppedBeforeEffects {
            cause: failure_code.unwrap_or(c::ErrorCode::Internal),
        }
    } else {
        Knowledge::Unresolved
    };
    let facts = knowledge.facts(reporting_failed);
    let messages = text::diagnostic_messages(&diagnostics);
    let mut consequences: Vec<text::Detail> = Vec::new();
    if let Some(CommandData::Init(data)) = &data {
        consequences.push(match (checkout, replay) {
            (false, true) => "Original initialization result restored.".into(),
            (false, false) => "migra.toml and migra.lock.json were created.".into(),
            (true, _) => text::Detail::exact("Project", data.project_id.0.clone()),
        });
        if checkout && data.files.iter().any(|file| file.created) {
            consequences.push("migra.lock.json was created.".into());
        }
        if !data.missing_pins.is_empty() {
            consequences
                .push("Live execution requires a verified release pin in migra.lock.json.".into());
        }
    }
    let outcome = migra_app::UseCaseResult::assess(&engine, facts, data, diagnostics, vec![])
        .expect("fixed initialization assessment facts");
    let assessed = outcome.assessment();
    // Connecting a checkout keeps no record to read: running it again finishes it.
    let action = if !checkout
        && matches!(
            assessed.effect_status,
            EffectStatus::Partial | EffectStatus::Unknown
        ) {
        invocation.request.header().request_id.map(|id| {
            crate::views::advice(
                &invocation.options,
                &["request", "show"],
                &id.0,
                "Read the original initialization request before retrying.",
            )
        })
    } else {
        None
    };
    let transcript = text::summary(
        &text::Summary {
            profile: w::text::TextProfile::Summary,
            status: text::status(assessed.outcome, assessed.effect_status),
            headline: if success {
                match (checkout, replay) {
                    (false, true) => "Project already initialized",
                    (false, false) => "Project initialized",
                    (true, true) => "Checkout already connected",
                    (true, false) => "Checkout connected to its project",
                }
            } else if assessed.effect_status == EffectStatus::Unknown {
                "Initialization outcome unknown"
            } else {
                "Project initialization failed"
            },
            context: None,
            consequences: &consequences,
            diagnostics: &messages,
            action: action.as_ref(),
        },
        &invocation.options,
        presentation,
    );
    pipeline::prepare_application(
        registry,
        codec,
        &invocation,
        outcome,
        pipeline::ApplicationPresentation {
            transcript: Some(transcript),
            result_receipt: receipt,
        },
        pipeline::Presentation {
            invocation_id,
            context: presentation,
        },
        &engine,
    )
    .map_err(RuntimeFailure::Reporting)
}

/// The folder that `init` runs in.
pub(crate) struct Folder<'a> {
    pub directory: &'a Path,
    pub state: &'a Path,
    pub call: &'a CallContext,
    pub publications: &'a Publications,
}

/// How far an `init` came.
#[derive(Default)]
pub(crate) struct Stage {
    /// It stopped before it changed anything.
    pub no_effects: bool,
    pub completed: bool,
    /// An earlier `init` had already done everything.
    pub replay: bool,
    pub receipt: Option<ArtifactRef>,
}

pub(crate) struct Wanted {
    pub project_id: Option<c::ProjectId>,
    pub name: Option<c::Name>,
    pub replacement: Option<migra_store::initialization::reservation::InitializationReplacement>,
}

/// Creates a project with new files in `folder`, or finishes the creation that
/// stopped there.
pub(crate) async fn create(
    folder: &Folder<'_>,
    wanted: Wanted,
    request_id: &mut Option<OpaqueId>,
    stage: &mut Stage,
) -> Result<migra_app::management::InitializedProject, PortError> {
    let Folder {
        directory,
        state,
        call,
        publications,
    } = *folder;
    let source_publications = publications.clone();
    let policy_publications = publications.clone();
    let host = crate::local_initialization::LocalInitializationHost::open(
        native(directory),
        native(state),
        call.clone(),
        None,
        move |fault: LocalAuthorizationFault, _: &CallContext| {
            source_publications.error(crate::local_errors::policy(&fault), "local.owner-policy")
        },
        move |cause: AuthorizationFault, _: &CallContext| {
            policy_publications.error(cause.code, "local.initialization-policy")
        },
    )
    .await
    .map_err(|failure| {
        stage.no_effects = !failure.state_creation_attempted;
        let code = crate::local_errors::host(&failure);
        let mut publisher = publications.clone();
        if stage.no_effects {
            publisher.facts.effect = EffectKnowledge::None {};
        }
        publisher.error(code, "local.initialization-host")
    })?;
    let context = host.authorize().await.map_err(|failure| {
        publications.error(crate::local_errors::host(&failure), "local.initialization")
    })?;
    let authority = w::semantic_json::artifact_ref(&context.actor.policy)
        .map_err(|_| publications.error(c::ErrorCode::Internal, "local.policy-reference"))?;
    let mut store_facts = publications.facts.clone();
    store_facts.responsibility = DiagnosticScope::Store {
        authority: authority.clone(),
    };
    store_facts.context_slots.insert(
        w::catalog::ContextSlot::ResponsibilityScope,
        ContextSlotValue::Observed {
            value: Box::new(ContextObservedValue::Scope {
                value: store_facts.responsibility.clone(),
            }),
        },
    );
    let store_publications = Publications::new(
        publications.catalog.clone(),
        publications.archive.clone(),
        store_facts.clone(),
    )
    .map_err(|_| publications.fallback.clone())?;
    let diagnostic_facts = move |request: &StoreDiagnosticRequest| {
        let mut facts = store_facts.clone();
        if let Some(operation) = &request.operation_id {
            facts.context_slots.insert(
                w::catalog::ContextSlot::Operation,
                ContextSlotValue::Observed {
                    value: Box::new(ContextObservedValue::Identity {
                        namespace: w::catalog::ContextSlot::Operation,
                        value: OpaqueId(operation.as_str().into()),
                    }),
                },
            );
        }
        facts
    };
    let diagnostics = Arc::new(
        PublishedStoreDiagnostics::new(
            publications.catalog.clone(),
            publications.archive.clone(),
            StoreDiagnosticOrigin {
                invocation: call.correlation_id.clone(),
                command: vec!["init".into()],
                authority,
            },
            diagnostic_facts,
            store_publications.fallback.clone(),
            128,
        )
        .map_err(|_| publications.fallback.clone())?,
    );
    let _reporting = StoreReporting {
        publisher: diagnostics.as_ref(),
        failed: publications.failed.as_ref(),
    };
    let identity_publications = publications.clone();
    let identities = migra_host::identities::RandomIdentities {
        diagnostics: move |fault: migra_platform::PlatformError, _: &CallContext| {
            identity_publications.error(crate::local_errors::native(&fault.code), "local.identity")
        },
    };
    if request_id.is_none() {
        let coordinator = Arc::new(StoreCoordinator::new(
            host.runtime().session().clone(),
            diagnostics.clone(),
            context.actor.policy.clone(),
        ));
        let journal = InitializationJournal::new(
            coordinator,
            OpaqueId(host.roots().source_id().as_str().into()),
        )
        .map_err(|_| {
            publications.error(c::ErrorCode::Unavailable, "local.initialization-journal")
        })?;
        let project = (wanted.project_id.as_ref()).map(|id| OpaqueId(id.as_str().into()));
        let name = (wanted.name.as_ref()).map(|name| name.as_str());
        *request_id = Some(match journal.observe(call)? {
            InitializationReservationObservation::Reserved { original, .. }
                if original.requested_project_id == project && original.name.as_deref() == name =>
            {
                original.request_id
            }
            InitializationReservationObservation::NotRecorded => {
                match identities.allocate(call, IdentityPurpose::Request)? {
                    AllocatedIdentity::Request(id) => OpaqueId(id.as_str().into()),
                    _ => {
                        return Err(
                            publications.error(c::ErrorCode::Internal, "local.request-identity")
                        );
                    }
                }
            }
            _ => {
                return Err(
                    publications.error(c::ErrorCode::Conflict, "local.initialization-original")
                );
            }
        });
    }
    let request_id = w::raw_core::identity(request_id.as_ref().expect("selected request"))
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "local.request-identity"))?;
    let artifact_publications = store_publications.clone();
    let registry_publications = store_publications.clone();
    let admission = migra_store::admission::ContextualArtifactAdmission {
        registry: BuiltinRegistry::load(move |cause: CodecFailure| {
            let error =
                registry_publications.error(c::ErrorCode::IntegrityFailed, "fixed.artifact-schema");
            CodecError {
                code: cause.code,
                diagnostics: registry_publications.wire(&error),
            }
        })
        .map_err(|_| publications.error(c::ErrorCode::Unavailable, "fixed.artifact-registry"))?,
        cache: Default::default(),
        errors: move |_: CodecFailure, _: &c::ArtifactRef, _: &CallContext| {
            artifact_publications.error(c::ErrorCode::IntegrityFailed, "fixed.artifact-admission")
        },
    };
    let intent = crate::local_initialization::reservation::LocalProjectIntent {
        request_id,
        requested_project_id: wanted.project_id,
        name: wanted.name,
    };
    let completed = match wanted.replacement {
        Some(expected) => {
            host.initialize_replacing(
                intent,
                expected,
                "local",
                diagnostics.clone(),
                &identities,
                admission,
            )
            .await
        }
        None => {
            host.initialize(intent, "local", diagnostics.clone(), &identities, admission)
                .await
        }
    }
    .map_err(|stopped| {
        use migra_app::foundation::MutationOutcome;
        use migra_store::initialization::{
            InitializationReservationObservation as Q, InitializationReservationOutcome as O,
        };
        if diagnostics.publication_failed() {
            publications.failed.store(true, Ordering::Release);
        }
        let mut publisher = publications.clone();
        let reserved = (stopped.progress.reservation.as_ref()).map(|value| value.original());
        let selected = match reserved {
            Some(
                O::Original(Q::Reserved { original, revision })
                | O::Conflict { original, revision },
            ) => Some((original.as_ref(), revision)),
            Some(O::Submitted(
                MutationOutcome::Committed { value, revision }
                | MutationOutcome::Unchanged { value, revision },
            )) => Some((value, revision)),
            _ => None,
        };
        if let Some((original, revision)) = selected {
            let revision = Revision(revision.as_str().into());
            publisher.facts.request = Some(RequestLink {
                request_id: original.request_id.clone(),
                operation_id: Some(original.operation_id.clone()),
                run_id: None,
                effect_ids: vec![],
                attempt_id: None,
                session_generation: None,
                expected_revision: None,
                observed_revision: Some(revision.clone()),
            });
            for (slot, id) in [
                (w::catalog::ContextSlot::Request, &original.request_id),
                (w::catalog::ContextSlot::Operation, &original.operation_id),
            ] {
                publisher.facts.context_slots.insert(
                    slot,
                    ContextSlotValue::Observed {
                        value: Box::new(ContextObservedValue::Identity {
                            namespace: slot,
                            value: id.clone(),
                        }),
                    },
                );
            }
            publisher.facts.context_slots.insert(
                w::catalog::ContextSlot::ObservedRevision,
                ContextSlotValue::Observed {
                    value: Box::new(ContextObservedValue::Revision { value: revision }),
                },
            );
        }
        if matches!(reserved, Some(O::Conflict { .. })) {
            return publisher.error(c::ErrorCode::Conflict, "local.initialization-reservation");
        }
        initialization_failure(&publisher, &stopped.cause)
    })?;
    stage.completed = true;
    stage.replay = completed.progress.references.is_none();
    if let Some(
        migra_store::initialization::completion::InitialCompletionObservation::Completed {
            receipt,
            ..
        },
    ) = &completed.progress.observed
    {
        stage.receipt = Some(receipt.artifact().clone());
    }
    if diagnostics.publication_failed() {
        publications.failed.store(true, Ordering::Release);
    }
    Ok(completed.project)
}
