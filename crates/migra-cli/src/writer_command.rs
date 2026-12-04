//! A writer may run only for an explicit build and its exact retained input.
use crate::{
    build_artifacts as objects, build_command, environment_outcome::Progress,
    initialization_command::Publications, local_initialization::native,
    local_project::LocalProjectOwner,
};
use migra_app::{
    execution::{AuthorizationDecision, AuthorizationPort, AuthorizationQuery},
    foundation::{CallContext, PortError},
    storage::{ProjectRecordRead, ProjectRecordWrite},
};
use migra_authoring::{
    SchemaValidationBytes, frontend::BuiltinTomlFrontend, static_compile::StaticCandidate,
};
use migra_contracts::{
    self as w, ArtifactRef, EffectStatus, OpaqueId,
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d,
    native_writer::{Input, NativeWriter, Reply},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{ProjectRecord, ProjectRecordKey},
};
use migra_core::{self as c, ErrorCode};
use migra_host::{
    authorization::{AuthorizationFault, PolicyAuthorization},
    local_authorization::LocalAuthorizationFault,
    trusted_program::{
        LocalProgramJournal, ProgramAuthorization, ProgramLaunch, ProgramOutcome, ProgramRole,
        RegisteredProgram,
    },
};
use migra_platform::{
    FsMutation, NativeDurability, NativePath, RelativePath, RootMode, StageEntry, StageKind,
    WaitResult, unix::Directory,
};
use migra_store::management::LocalManagementStore;
use std::{collections::BTreeSet, sync::Arc};

pub(crate) struct WriterAttempt<'a> {
    pub writer_id: &'a str,
    pub request: &'a OpaqueId,
    pub meaning: &'a w::Digest,
    pub attempt_id: &'a OpaqueId,
    pub operation: &'a c::OperationId,
}

pub(crate) async fn run<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    host: &LocalProjectOwner<S, P>,
    candidate: StaticCandidate,
    attempt: WriterAttempt<'_>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<StaticCandidate, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let WriterAttempt {
        writer_id,
        request,
        meaning,
        attempt_id,
        operation,
    } = attempt;
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    use d::CompileAttemptState as State;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "writer.original-attempt");
    let compilation =
        w::semantic_json::artifact_ref(&candidate.compilation).map_err(|_| invalid())?;
    let writer = lock_writer(&candidate, writer_id, publications)?;
    let key = ProjectRecordKey::CompileAttempt {
        id: attempt_id.clone(),
    };
    let original = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: key.clone(),
            ctx: call.clone(),
        })
        .await?;
    let mut record = d::CompileAttemptRecord {
        kind: d::CompileAttemptKind::MigraCompileAttempt,
        format_version: 1,
        attempt_id: attempt_id.clone(),
        request_id: request.clone(),
        meaning_digest: meaning.clone(),
        snapshot: compilation.clone(),
        writer,
        state: State::Prepared {},
    };
    if let Some(original) = original {
        let ArtifactDocument::CompileAttempt(saved) =
            objects::document(stores, registry, &original.payload, call, publications).await?
        else {
            return Err(invalid());
        };
        if saved.attempt_id != record.attempt_id
            || saved.request_id != record.request_id
            || saved.meaning_digest != record.meaning_digest
            || saved.snapshot != record.snapshot
            || saved.writer != record.writer
        {
            return Err(publications.error(ErrorCode::Conflict, "writer.original-attempt"));
        }
        return match &saved.state {
            State::OutputReady { output, evidence } => {
                let [evidence] = evidence.as_slice() else {
                    return Err(invalid());
                };
                complete(
                    stores,
                    candidate,
                    &saved,
                    output,
                    &evidence.artifact,
                    call,
                    publications,
                )
                .await
            }
            State::FailedConfirmed { diagnostics, .. } => {
                let mut error =
                    publications.error(ErrorCode::InvalidInput, "writer.confirmed-failure");
                error.diagnostics = publications
                    .archive
                    .import(diagnostics)
                    .map_err(|_| invalid())?;
                Err(error)
            }
            _ => Err(unknown(publications, progress)),
        };
    }
    let ArtifactDocument::Data(manifest) = objects::document(
        stores,
        registry,
        &record.writer.component.manifest,
        call,
        publications,
    )
    .await?
    else {
        return Err(invalid());
    };
    let manifest: NativeWriter =
        serde_json::from_value(serde_json::to_value(manifest).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    let source =
        w::semantic_json::artifact_ref(&candidate.bundle.manifest.source).map_err(|_| invalid())?;
    if manifest.version != 1
        || manifest.program.cwd_snapshot != source
        || !record
            .writer
            .component
            .assets
            .iter()
            .any(|entry| entry.artifact == manifest.program.executable)
        || !record
            .writer
            .component
            .assets
            .iter()
            .any(|entry| entry.artifact == manifest.program.runtime)
    {
        return Err(publications.error(ErrorCode::Conflict, "writer.program-closure"));
    }
    let program = w::raw_core::trusted_program(&manifest.program).map_err(|_| invalid())?;
    let registered = Arc::new(
        RegisteredProgram::load(host.roots().state(), &program, ProgramRole::Writer, call)
            .map_err(|code| publications.error(code, "writer.host-registration"))?,
    );
    let errors = |code, _: &CallContext| publications.error(code, "writer.host-program");
    let authority = Arc::new(
        ProgramAuthorization::writer(
            host.shared_policy_source(),
            registered.clone(),
            call.clone(),
            errors,
        )
        .map_err(|code| publications.error(code, "writer.host-policy"))?,
    );
    let policy = PolicyAuthorization::new(
        authority,
        c::AuthorizationLimits {
            max_rules: 8,
            max_actions: 2,
            max_evidence: 8,
        },
        |fault: AuthorizationFault, _: &CallContext| {
            publications.error(fault.code, "writer.host-policy")
        },
    );
    let identity = policy.authenticate_current(call).await?;
    let AuthorizationDecision::Allowed {
        handle, snapshot, ..
    } = policy
        .authorize(AuthorizationQuery {
            ctx: call,
            identity: &identity,
            scope: c::AuthorizationScope::Program { program },
            actions: vec![c::AuthorizationAction::CompileWriter],
        })
        .await?
    else {
        return Err(publications.error(ErrorCode::Denied, "writer.host-policy"));
    };
    let message = Input {
        attempt: attempt_id.clone(),
        request: request.clone(),
        compilation: compilation.clone(),
        snapshot: w::semantic_json::compilation(&candidate.snapshot).map_err(|_| invalid())?,
        input_ir: w::semantic_json::recipe(&candidate.bundle.ir).map_err(|_| invalid())?,
    };
    let schema = w::raw_core::schema(&record.writer.input_schema).map_err(|_| invalid())?;
    let input = candidate
        .writer_input(
            &schema,
            serde_json::to_value(message).map_err(|_| invalid())?,
        )
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "writer.input-schema"))?;
    let input_ref = w::semantic_json::artifact_ref(&input.reference).map_err(|_| invalid())?;
    let input_document = freeze_bytes(registry, &input_ref, &input.bytes, publications)?;
    objects::publish_fixed(
        stores,
        registry,
        operation,
        &candidate.objects,
        vec![candidate.compilation.clone()],
        progress.reporting(call, publications),
    )
    .await?;
    objects::publish(
        stores,
        registry,
        operation,
        &input_document,
        call,
        publications,
        progress,
    )
    .await?;
    let cwd = materialize(host.roots(), &candidate.snapshot.source, call, publications)?;
    record.state = State::Running { locator: input_ref };
    let started = put(
        registry,
        stores,
        operation,
        key.clone(),
        &record,
        c::ExpectedRevision::Absent,
        progress.reporting(call, publications),
    )
    .await?;
    let launch = objects::address(operation, "external-writer", &record.attempt_id.0);
    let journal = LocalProgramJournal::new(host.roots().state().clone(), errors);
    let outcome = registered
        .launch(
            ProgramLaunch {
                call,
                operation: &launch,
                actor: &snapshot.actor,
                authorization: &policy,
                auth: &handle,
                journal: &journal,
                working_directory: cwd,
                message: &input.bytes,
            },
            &errors,
        )
        .await;
    let (output, evidence) = match outcome {
        ProgramOutcome::Exited {
            status: WaitResult::Exited { code: 0 },
            stdout,
            observation,
            stderr_bytes,
        } => {
            let reply = w::codec::parse_json(&stdout, &objects::limits())
                .ok()
                .and_then(|value| serde_json::from_value::<Reply>(value).ok())
                .filter(|reply| {
                    reply.attempt == *attempt_id && reply.snapshot == compilation.digest
                });
            let Some(reply) = reply else {
                return confirmed_failure(
                    registry,
                    stores,
                    operation,
                    StartedAttempt {
                        key,
                        record,
                        started,
                    },
                    progress.reporting(call, publications),
                    publications.error(ErrorCode::InvalidInput, "writer.output-envelope"),
                )
                .await;
            };
            let output = objects::freeze(
                registry,
                "migra.data",
                serde_json::to_value(reply.output).map_err(|_| invalid())?,
                publications,
            )?;
            let evidence = objects::freeze(
                registry,
                "migra.data",
                serde_json::json!({
                    "kind":"migra.native_writer_observation","attempt":attempt_id,"output":output.artifact(),
                    "profile":record.writer.component.manifest,"process_identity":observation.process_identity,
                    "image":crate::lock_command::digest(&observation.executable_sha256),
                    "stderr_bytes":stderr_bytes.to_string(),
                }),
                publications,
            )?;
            (output, evidence)
        }
        ProgramOutcome::Rejected { error } => {
            return confirmed_failure(
                registry,
                stores,
                operation,
                StartedAttempt {
                    key,
                    record,
                    started,
                },
                progress.reporting(call, publications),
                error,
            )
            .await;
        }
        ProgramOutcome::Exited {
            status: WaitResult::Exited { .. } | WaitResult::Signaled { .. },
            ..
        } => {
            return confirmed_failure(
                registry,
                stores,
                operation,
                StartedAttempt {
                    key,
                    record,
                    started,
                },
                progress.reporting(call, publications),
                publications.error(ErrorCode::InvalidInput, "writer.native-exit"),
            )
            .await;
        }
        _ => return Err(unknown(publications, progress)),
    };
    for document in [&output, &evidence] {
        objects::publish(
            stores,
            registry,
            operation,
            document,
            call,
            publications,
            progress,
        )
        .await
        .map_err(|_| unknown(publications, progress))?;
    }
    let applied = complete(
        stores,
        candidate,
        &record,
        output.artifact(),
        evidence.artifact(),
        call,
        publications,
    )
    .await;
    let candidate = match applied {
        Ok(candidate) => candidate,
        Err(error)
            if error.retry == c::Retry::ReconcileFirst
                || matches!(error.code, ErrorCode::Unavailable | ErrorCode::NotFound) =>
        {
            return Err(unknown(publications, progress));
        }
        Err(error) => {
            return confirmed_failure(
                registry,
                stores,
                operation,
                StartedAttempt {
                    key,
                    record,
                    started,
                },
                progress.reporting(call, publications),
                error,
            )
            .await;
        }
    };
    record.state = State::OutputReady {
        output: output.artifact().clone(),
        evidence: vec![w::EvidenceRef {
            artifact: evidence.artifact().clone(),
            subject: attempt_id.0.clone(),
            coverage_digest: output.artifact().digest.clone(),
        }],
    };
    put(
        registry,
        stores,
        operation,
        key,
        &record,
        revision(&started, publications)?,
        progress.reporting(call, publications),
    )
    .await
    .map_err(|_| unknown(publications, progress))?;
    Ok(candidate)
}

fn lock_writer(
    candidate: &StaticCandidate,
    writer_id: &str,
    publications: &Publications,
) -> Result<d::WriterBinding, PortError> {
    let lock: w::commands::LockDocument = serde_json::from_slice(&candidate.snapshot.lock.bytes)
        .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "writer.lock"))?;
    let selected = lock
        .writers
        .iter()
        .find(|binding| binding.id.0 == writer_id && binding.kind == d::WriterKind::External)
        .cloned()
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "writer.locked-binding"))?;
    Ok(selected)
}

async fn complete(
    stores: &LocalManagementStore,
    candidate: StaticCandidate,
    attempt: &d::CompileAttemptRecord,
    output: &ArtifactRef,
    evidence: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<StaticCandidate, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "writer.retained-output");
    let bytes = objects::read(stores, output, call, publications).await?;
    let evidence_bytes = objects::read(stores, evidence, call, publications).await?;
    let value = w::codec::parse_json(&bytes, &objects::limits()).map_err(|_| invalid())?;
    let native: d::LoweredOperations = serde_json::from_value(value).map_err(|_| invalid())?;
    let lowered = w::raw_core::writer_lowering(
        &native,
        &mut w::raw_core::ValueBudget {
            nodes: 10_000,
            max_depth: 64,
            string_bytes: 1_048_576,
        },
    )
    .map_err(|_| invalid())?;
    let writer = w::raw_core::writer_attempt(&d::WriterAttemptRef {
        attempt_id: attempt.attempt_id.clone(),
        request_id: attempt.request_id.clone(),
        snapshot: attempt.snapshot.digest.clone(),
        writer: attempt.writer.clone(),
        output: output.clone(),
        evidence: vec![evidence.clone()],
    })
    .map_err(|_| invalid())?;
    let fixed = [
        SchemaValidationBytes {
            reference: writer.output.clone(),
            bytes,
        },
        SchemaValidationBytes {
            reference: w::raw_core::artifact(evidence).map_err(|_| invalid())?,
            bytes: evidence_bytes,
        },
    ]
    .into();
    let frontend = BuiltinTomlFrontend::new(|_| invalid()).map_err(|_| invalid())?;
    candidate.complete_external(
        &frontend,
        fixed,
        c::WriterInput::ExternalOutput {
            attempt: Box::new(writer),
            output: Box::new(lowered),
        },
        |_| Ok(vec![]),
        |_| publications.error(ErrorCode::InvalidInput, "writer.output-schema-and-scope"),
        |_| invalid(),
    )
}

fn freeze_bytes<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    reference: &ArtifactRef,
    bytes: &[u8],
    publications: &Publications,
) -> Result<w::protocol::FrozenProtocolArtifact, PortError> {
    ProtocolCodec::new(registry)
        .freeze_artifact(reference, bytes, objects::limits())
        .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "writer.fixed-input"))
}

async fn put<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    operation: &c::OperationId,
    key: ProjectRecordKey,
    record: &d::CompileAttemptRecord,
    expected: c::ExpectedRevision,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<ProjectRecord, PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "writer.attempt-publication");
    let artifact = objects::freeze(
        registry,
        "migra.compile_attempt",
        serde_json::to_value(record).map_err(|_| invalid())?,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        operation,
        &artifact,
        call,
        publications,
        progress,
    )
    .await?;
    let pin = build_command::retain(
        stores,
        operation,
        artifact.artifact(),
        call,
        publications,
        progress,
    )
    .await?;
    let references = ProtocolCodec::new(registry)
        .artifact_references(artifact.artifact(), artifact.bytes(), objects::limits())
        .map_err(|_| invalid())?;
    build_command::effect(
        stores
            .projects
            .compare_put(ProjectRecordWrite {
                operation_id: objects::address(
                    operation,
                    "writer-attempt",
                    &artifact.artifact().digest.0,
                ),
                project_id: stores.project_id().clone(),
                key,
                schema: w::raw_core::schema(artifact.schema()).map_err(|_| invalid())?,
                payload: w::raw_core::artifact(artifact.artifact()).map_err(|_| invalid())?,
                references,
                expected,
                runtime_pin_ids: vec![pin],
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )
}

struct StartedAttempt {
    pub key: ProjectRecordKey,
    pub record: d::CompileAttemptRecord,
    pub started: ProjectRecord,
}

async fn confirmed_failure<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    operation: &c::OperationId,
    attempt: StartedAttempt,
    reporting: crate::environment_outcome::OperationContext<'_>,
    error: PortError,
) -> Result<StaticCandidate, PortError> {
    let StartedAttempt {
        key,
        mut record,
        started,
    } = attempt;
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    record.state = d::CompileAttemptState::FailedConfirmed {
        diagnostics: publications.wire(&error),
        evidence: vec![],
    };
    put(
        registry,
        stores,
        operation,
        key,
        &record,
        revision(&started, publications)?,
        progress.reporting(call, publications),
    )
    .await
    .map_err(|_| unknown(publications, progress))?;
    Err(error)
}

fn revision(
    row: &ProjectRecord,
    publications: &Publications,
) -> Result<c::ExpectedRevision, PortError> {
    let revision = w::raw_core::revision(&row.revision)
        .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "writer.attempt-revision"))?;
    Ok(c::ExpectedRevision::Exact { revision })
}

fn unknown(publications: &Publications, progress: &mut Progress) -> PortError {
    progress.effect = Some(EffectStatus::Unknown);
    let mut error = publications.error(ErrorCode::Unavailable, "writer.original-output");
    error.retry = c::Retry::ReconcileFirst;
    error
}

fn materialize(
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    snapshot: &c::SourceSnapshot,
    call: &CallContext,
    publications: &Publications,
) -> Result<Directory, PortError> {
    let error = |failure: migra_platform::PlatformError| {
        publications.error(
            crate::local_errors::native(&failure.code),
            "writer.native-input",
        )
    };
    let root = roots
        .state()
        .open_private_child(
            "writer-work",
            RootMode::CreatePrivateIfAbsent,
            &native(call),
        )
        .map_err(error)?;
    let destination = &w::codec::sha256(call.correlation_id.as_str().as_bytes()).0[7..];
    let mut stage = root.stage_directory(native(call)).map_err(error)?;
    let mut directories = BTreeSet::new();
    let path = |segments: &[&str]| RelativePath {
        segments: segments
            .iter()
            .map(|value| NativePath::Unix {
                bytes: value.as_bytes().to_vec(),
            })
            .collect(),
    };
    for file in &snapshot.files {
        let segments = file.path.as_str().split('/').collect::<Vec<_>>();
        for end in 1..segments.len() {
            if directories.insert(segments[..end].to_vec()) {
                stage
                    .create_entry(StageEntry {
                        relative: path(&segments[..end]),
                        kind: StageKind::Directory,
                        private_executable: false,
                    })
                    .map_err(error)?;
            }
        }
        stage
            .create_entry(StageEntry {
                relative: path(&segments),
                kind: StageKind::RegularFile,
                private_executable: false,
            })
            .map_err(error)?;
        stage
            .append(&path(&segments), 0, &file.bytes)
            .map_err(error)?;
    }
    if !matches!(
        stage.sync().map_err(error)?,
        NativeDurability::Confirmed { .. }
    ) {
        return Err(publications.error(ErrorCode::Unavailable, "writer.native-input"));
    }
    match root.publish_directory(stage, path(&[destination])) {
        FsMutation::Applied {
            durability: NativeDurability::Confirmed { .. },
            ..
        } => root
            .open_directory(path(&[destination]), &native(call))
            .map_err(error),
        FsMutation::Rejected { error: failure } => Err(error(failure)),
        _ => Err(publications.error(ErrorCode::Unavailable, "writer.native-input")),
    }
}
