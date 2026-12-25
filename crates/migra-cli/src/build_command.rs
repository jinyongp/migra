//! Static build reservation, publication and original result recovery.
use crate::{
    build_artifacts::{self as objects, address},
    build_source, drafts,
    environment_outcome::Progress,
    initialization_command::Publications,
};
use migra_app::{
    authoring::BuildReceipt,
    foundation::{CallContext, MutationOutcome, PortError},
    management::{AllocatedIdentity, IdentityPurpose, IdentitySourcePort},
    planning::{
        ProjectRequestRecord, ProjectRequestResult, ProjectRequestState, ProjectRequestWorkflow,
    },
    project_requests::ProjectRequestCodec,
    storage::{
        PinAcquireRequest, PinTransitionRequest, ProjectRecordBatch, ProjectRecordWrite,
        ProjectRequestEntry, ProjectRequestReserve,
    },
};
use migra_contracts::{
    self as w,
    cli::{BuildData, BuildInput, CommandData, OutputAvailability, ValuesInput, WriterExecution},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain::{
        BuildInputSnapshot, BuildInputSnapshotKind, StaticBuildResult, StaticBuildResultKind,
    },
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{self, PinState, ProjectReadCondition, ProjectRecordKey, ResourceSubject},
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::LocalManagementStore;

const MEANING: &str = "migra/project_request_meaning/1/jcs-rfc8785-v1";

pub(crate) async fn run<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    request: &BuildInput,
    request_id: &mut Option<w::OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<CommandData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let crate::local_project_session::ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *command_project;
    let call = &context.call;
    if request_id.is_none() {
        let errors = publications.clone();
        let provider = migra_host::identities::RandomIdentities {
            diagnostics: move |fault: migra_platform::PlatformError, _: &CallContext| {
                errors.error(crate::local_errors::native(&fault.code), "local.identities")
            },
        };
        let AllocatedIdentity::Request(id) = provider.allocate(call, IdentityPurpose::Request)?
        else {
            return Err(publications.error(c::ErrorCode::Internal, "build.request-id"));
        };
        *request_id = Some(w::OpaqueId(id.as_str().into()));
    }
    let id: c::RequestId = w::raw_core::identity(request_id.as_ref().expect("request ID assigned"))
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "build.request-id"))?;
    let draft: c::DraftId = w::raw_core::identity(&request.draft)
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "build.draft-id"))?;
    let revision = w::raw_core::revision(&request.if_revision)
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "build.draft-revision"))?;
    crate::environment_mutation::link(publications, &id, None, None);
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "build.request-record");
    let errors = publications.clone();
    match host.initialization_request(&id, move |authority, call| errors.store(authority, call))
        .await.map_err(|failure| crate::local_project_session::failure(publications, failure))?
    {
        migra_store::initialization::supersession::InitializationRequestObservation::NotRecorded => {}
        migra_store::initialization::supersession::InitializationRequestObservation::Recorded { .. } => {
            return Err(publications.error(c::ErrorCode::Conflict, "request.initialization-identity-in-use"));
        }
        migra_store::initialization::supersession::InitializationRequestObservation::Unresolved { .. } => {
            return Err(publications.error(c::ErrorCode::Unavailable, "request.initialization-history"));
        }
    }
    let worktree = host.roots().worktree_id();
    let identity = w::codec::canonical_json(
        MEANING,
        &serde_json::json!({
            "command":"change_build", "project_id":host.project_id().as_str(),
            "worktree_id":worktree.as_str(), "body":request,
        }),
    )
    .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "build.request-meaning"))?;
    let meaning = w::raw_core::digest(&identity.digest, MEANING).map_err(|_| invalid())?;
    let original = stores
        .projects
        .lookup_request(host.project_id().clone(), id.clone(), call.clone())
        .await?;
    let entry = match original {
        Some(entry) => entry,
        None => {
            let (working, record_revision) = drafts::lookup(
                &migra_app::management::environment_read::EnvironmentReader {
                    project: stores.projects.as_ref(),
                    artifacts: stores.artifacts.as_ref(),
                    authorization: host.authorization(),
                    registry,
                },
                context,
                host.project_id(),
                &worktree,
                &request.draft,
                publications,
            )
            .await?;
            let view = drafts::view(&working, &record_revision, host.roots(), call, publications)?;
            if view.revision != request.if_revision {
                return Err(publications.error(c::ErrorCode::Conflict, "build.draft-revision"));
            }
            let canonical = w::codec::canonical_json("migra/build-reserve/1/jcs-rfc8785-v1", &serde_json::json!({
                "project":host.project_id().as_str(), "request":id.as_str(), "meaning":identity.digest,
            })).map_err(|_| invalid())?;
            let operation = StandardScalars
                .identity(format!("build:{}", &canonical.digest.0[7..]))
                .map_err(|_| invalid())?;
            let values = match &request.params {
                Some(ValuesInput::File { values_file }) => Some(values_file.0.as_str()),
                _ => None,
            };
            let (snapshot, fingerprint) = drafts::freeze_for_build(
                stores,
                host.roots(),
                &host.config,
                &operation,
                &working.working_source.entry,
                values,
                progress.reporting(call, publications),
            )
            .await?;
            let captured =
                w::management_result::draft_view_revision(&record_revision, &fingerprint)
                    .map_err(|_| invalid())?;
            if captured != request.if_revision {
                return Err(publications.error(c::ErrorCode::Conflict, "build.captured-revision"));
            }
            let project = build_source::project(stores, &snapshot, call, publications).await?;
            let selected = build_source::graph(
                &project,
                build_source::entry(&snapshot, storage::SourceRole::Change).ok_or_else(invalid)?,
                request.graph.as_ref(),
                publications,
            )?;
            let graph = w::raw_core::identity(&selected).map_err(|_| invalid())?;
            let prepared = BuildInputSnapshot {
                kind: BuildInputSnapshotKind::BuildInput,
                format_version: 1,
                project_id: w::OpaqueId(host.project_id().as_str().into()),
                worktree_id: w::OpaqueId(worktree.as_str().into()),
                request_id: w::OpaqueId(id.as_str().into()),
                meaning_digest: identity.digest.clone(),
                draft_id: request.draft.clone(),
                draft_revision: request.if_revision.clone(),
                draft_record_revision: record_revision,
                graph_id: selected,
                source: snapshot.manifest,
                base_candidate: working.base_candidate.clone(),
            };
            let value = serde_json::to_value(prepared).map_err(|_| invalid())?;
            let frozen = objects::freeze(registry, "migra.build_input", value, publications)?;
            objects::publish(
                stores,
                registry,
                &operation,
                &frozen,
                call,
                publications,
                progress,
            )
            .await?;
            effect(
                stores
                    .projects
                    .reserve_request(ProjectRequestReserve {
                        project_id: host.project_id().clone(),
                        record: ProjectRequestRecord {
                            request_id: id.clone(),
                            meaning_digest: meaning.clone(),
                            workflow: ProjectRequestWorkflow::Build {
                                draft_id: draft.clone(),
                                draft_revision: revision.clone(),
                                graph_id: graph,
                            },
                            state: ProjectRequestState::Prepared {
                                operation_id: operation,
                                closure: w::raw_core::artifact(frozen.artifact())
                                    .map_err(|_| invalid())?,
                                compile_attempt: None,
                            },
                        },
                        ctx: call.clone(),
                    })
                    .await,
                publications,
                progress,
            )?
        }
    };
    let ProjectRequestWorkflow::Build {
        draft_id,
        draft_revision,
        graph_id,
    } = &entry.record.workflow
    else {
        return Err(publications.error(c::ErrorCode::Conflict, "build.request-meaning"));
    };
    if entry.record.request_id != id
        || entry.record.meaning_digest != meaning
        || draft_id != &draft
        || draft_revision != &revision
        || request
            .graph
            .as_ref()
            .is_some_and(|asked| asked.0 != graph_id.as_str())
    {
        return Err(publications.error(c::ErrorCode::Conflict, "build.request-meaning"));
    }
    let selected = w::OpaqueId(graph_id.as_str().into());
    if let ProjectRequestState::Completed { .. } = &entry.record.state {
        let value = recover(
            stores,
            registry,
            &entry,
            host.project_id(),
            &worktree,
            call,
            publications,
        )
        .await?;
        progress.replayed = true;
        progress.completed = true;
        progress.effect = Some(w::EffectStatus::None);
        return Ok(CommandData::ChangeBuild(Box::new(value)));
    }
    let ProjectRequestState::Prepared {
        operation_id: operation,
        closure,
        compile_attempt: None,
    } = &entry.record.state
    else {
        return Err(publications.error(c::ErrorCode::Unavailable, "build.original-state"));
    };
    let closure = w::semantic_json::artifact_ref(closure).map_err(|_| invalid())?;
    let prepared = read_input(
        stores,
        registry,
        &closure,
        &entry,
        BuildInputIdentity {
            project: host.project_id(),
            worktree: &worktree,
        },
        call,
        publications,
    )
    .await?;
    let source_port = stores
        .sources
        .as_ref()
        .ok_or_else(|| publications.error(c::ErrorCode::Unavailable, "build.snapshots"))?;
    let snapshot = source_port
        .read(
            w::raw_core::artifact(&prepared.source).map_err(|_| invalid())?,
            call.clone(),
        )
        .await?;
    if snapshot.manifest != prepared.source
        || snapshot.source_root.0 != host.roots().source_id().as_str()
    {
        return Err(invalid());
    }
    let mut candidate = build_source::compile(
        stores,
        &snapshot,
        &selected,
        prepared.base_candidate.as_ref(),
        request,
        call.clone(),
        publications,
    )
    .await?;
    let attempt = w::OpaqueId(address(operation, "attempt", "").as_str().into());
    if let Some(writer) = &request.execute_writer {
        candidate = crate::writer_command::run(
            registry,
            stores,
            host,
            candidate,
            crate::writer_command::WriterAttempt {
                writer_id: writer,
                request: &w::OpaqueId(id.as_str().into()),
                meaning: &identity.digest,
                attempt_id: &attempt,
                operation,
            },
            progress.reporting(call, publications),
        )
        .await?;
    }
    let (candidate, compilation) = objects::publish_candidate(
        stores,
        registry,
        operation,
        candidate,
        call,
        publications,
        progress,
    )
    .await?;
    crate::artifact_command::index(
        registry,
        stores,
        operation,
        &candidate,
        w::cli::ArtifactOrigin::Built,
        progress.reporting(call, publications),
    )
    .await?;
    let receipt = StaticBuildResult {
        kind: StaticBuildResultKind::StaticBuildResult,
        format_version: 1,
        input: closure,
        compilation,
        candidate: candidate.clone(),
        compile_attempt_id: attempt.clone(),
    };
    let frozen = objects::freeze(
        registry,
        "migra.static_build_result",
        serde_json::to_value(&receipt).map_err(|_| invalid())?,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        operation,
        &frozen,
        call,
        publications,
        progress,
    )
    .await?;
    let observed_at = migra_host::clock::observe()
        .map_err(|_| publications.error(c::ErrorCode::Unavailable, "build.clock"))?
        .utc;
    let completed = ProjectRequestRecord {
        request_id: id.clone(),
        meaning_digest: meaning.clone(),
        workflow: ProjectRequestWorkflow::Build {
            draft_id: draft.clone(),
            draft_revision: revision.clone(),
            graph_id: graph_id.clone(),
        },
        state: ProjectRequestState::Completed {
            result: Box::new(ProjectRequestResult::Build {
                receipt: Box::new(BuildReceipt {
                    request_id: id.clone(),
                    meaning_digest: meaning.clone(),
                    draft_id: draft.clone(),
                    draft_revision: revision,
                    snapshot: w::raw_core::artifact(&receipt.compilation)
                        .map_err(|_| invalid())?
                        .digest,
                    candidate: w::raw_core::artifact(&candidate).map_err(|_| invalid())?,
                    compile_attempt: Some(w::raw_core::identity(&attempt).map_err(|_| invalid())?),
                    receipt: w::raw_core::artifact(frozen.artifact()).map_err(|_| invalid())?,
                }),
            }),
            observed_at,
        },
    };
    let request_codec = ProjectRequestCodec::new(
        StandardScalars.name(MEANING.into()).expect("fixed meaning"),
        StandardScalars
            .name("migra/coverage/1/jcs-rfc8785-v1".into())
            .expect("fixed coverage"),
    );
    let completed = request_codec
        .encode(&completed, &|diagnostics| {
            if diagnostics.is_empty() {
                Ok(vec![])
            } else {
                Err(w::semantic_json::SemanticBridgeError::Unrepresentable)
            }
        })
        .map_err(|_| invalid())?;
    let record = objects::freeze(
        registry,
        "migra.project_request",
        serde_json::to_value(completed).map_err(|_| invalid())?,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        operation,
        &record,
        call,
        publications,
        progress,
    )
    .await?;
    let pin = retain(
        stores,
        operation,
        record.artifact(),
        call,
        publications,
        progress,
    )
    .await?;
    host.authorize()
        .await
        .map_err(|error| crate::local_project_session::failure(publications, error))?;
    let commit = address(operation, "commit", "");
    let references = ProtocolCodec::new(registry)
        .artifact_references(record.artifact(), record.bytes(), objects::limits())
        .map_err(|_| invalid())?;
    let schema = w::raw_core::schema(record.schema()).map_err(|_| invalid())?;
    let write = ProjectRecordWrite {
        operation_id: commit.clone(),
        project_id: host.project_id().clone(),
        key: ProjectRecordKey::RequestReceipt {
            id: w::OpaqueId(id.as_str().into()),
        },
        schema,
        payload: w::raw_core::artifact(record.artifact()).map_err(|_| invalid())?,
        references,
        expected: c::ExpectedRevision::Exact {
            revision: entry.revision.clone(),
        },
        runtime_pin_ids: vec![pin],
        ctx: call.clone(),
    };
    let committed = effect(
        stores
            .projects
            .compare_batch(ProjectRecordBatch {
                expected_generation: None,
                operation_id: commit,
                project_id: host.project_id().clone(),
                writes: vec![write],
                read_conditions: vec![ProjectReadCondition {
                    key: ProjectRecordKey::Draft {
                        id: request.draft.clone(),
                    },
                    expected: storage::ExpectedRevision::Exact {
                        revision: prepared.draft_record_revision.clone(),
                    },
                }],
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    );
    let race = match committed {
        Ok(_) => None,
        Err(error) if error.code == c::ErrorCode::Conflict => Some(error),
        Err(error) => return Err(error),
    };
    let replayed = race.is_some();
    // Resolve the committed request from the provider just as a later invocation will.
    let stored = stores
        .projects
        .lookup_request(host.project_id().clone(), id, call.clone())
        .await?
        .ok_or_else(invalid)?;
    if let Some(error) = race
        && (!matches!(stored.record.state, ProjectRequestState::Completed { .. })
            || stored.record.meaning_digest != meaning)
    {
        return Err(error);
    }
    if stored.record.meaning_digest != meaning {
        return Err(invalid());
    }
    progress.effect = Some(w::EffectStatus::Unknown);
    let mut value = recover(
        stores,
        registry,
        &stored,
        host.project_id(),
        &worktree,
        call,
        publications,
    )
    .await?;
    value.replayed = replayed;
    progress.replayed = value.replayed;
    progress.completed = true;
    progress.effect = Some(w::EffectStatus::Complete);
    Ok(CommandData::ChangeBuild(Box::new(value)))
}

pub(crate) struct BuildInputIdentity<'a> {
    pub project: &'a c::ProjectId,
    pub worktree: &'a c::WorktreeId,
}

pub(crate) async fn read_input<E: Fn(CodecFailure) -> CodecError>(
    stores: &LocalManagementStore,
    registry: &BuiltinRegistry<E>,
    reference: &w::ArtifactRef,
    entry: &ProjectRequestEntry,
    identity: BuildInputIdentity<'_>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Box<BuildInputSnapshot>, PortError> {
    let BuildInputIdentity { project, worktree } = identity;
    let ArtifactDocument::BuildInput(input) =
        objects::document(stores, registry, reference, call, publications).await?
    else {
        return Err(publications.error(c::ErrorCode::IntegrityFailed, "build.original-input"));
    };
    verify_input(&input, entry, project, worktree, publications)?;
    Ok(input)
}

fn verify_input(
    input: &BuildInputSnapshot,
    entry: &ProjectRequestEntry,
    project: &c::ProjectId,
    worktree: &c::WorktreeId,
    publications: &Publications,
) -> Result<(), PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "build.original-input");
    let ProjectRequestWorkflow::Build {
        draft_id,
        draft_revision,
        graph_id,
    } = &entry.record.workflow
    else {
        return Err(invalid());
    };
    if input.project_id.0 != project.as_str()
        || input.worktree_id.0 != worktree.as_str()
        || input.request_id.0 != entry.record.request_id.as_str()
        || input.draft_id.0 != draft_id.as_str()
        || input.draft_revision.0 != draft_revision.as_str()
        || input.graph_id.0 != graph_id.as_str()
        || input.source.kind != "migra.source_snapshot"
        || w::raw_core::digest(&input.meaning_digest, MEANING).map_err(|_| invalid())?
            != entry.record.meaning_digest
    {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) async fn recover<E: Fn(CodecFailure) -> CodecError>(
    stores: &LocalManagementStore,
    registry: &BuiltinRegistry<E>,
    entry: &ProjectRequestEntry,
    project: &c::ProjectId,
    worktree: &c::WorktreeId,
    call: &CallContext,
    publications: &Publications,
) -> Result<BuildData, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "build.original-result");
    let ProjectRequestState::Completed { result, .. } = &entry.record.state else {
        return Err(invalid());
    };
    let ProjectRequestResult::Build { receipt } = result.as_ref() else {
        return Err(invalid());
    };
    let reference = w::semantic_json::artifact_ref(&receipt.receipt).map_err(|_| invalid())?;
    let ArtifactDocument::StaticBuildResult(record) =
        objects::document(stores, registry, &reference, call, publications).await?
    else {
        return Err(invalid());
    };
    let input = read_input(
        stores,
        registry,
        &record.input,
        entry,
        BuildInputIdentity { project, worktree },
        call,
        publications,
    )
    .await?;
    if receipt.compile_attempt.as_ref().map(|id| id.as_str())
        != Some(record.compile_attempt_id.0.as_str())
        || receipt.candidate != w::raw_core::artifact(&record.candidate).map_err(|_| invalid())?
        || record.compilation.kind != "migra.compilation"
        || receipt.snapshot
            != w::raw_core::artifact(&record.compilation)
                .map_err(|_| invalid())?
                .digest
    {
        return Err(invalid());
    }
    let ArtifactDocument::Candidate(candidate) =
        objects::document(stores, registry, &record.candidate, call, publications).await?
    else {
        return Err(invalid());
    };
    if !matches!(&candidate.context, w::domain::CandidateContext::Graph { project_id, graph_id }
        if project_id == &input.project_id && graph_id == &input.graph_id)
    {
        return Err(invalid());
    }
    let writer_execution = if let Some(writer) = &candidate.writer_attempt {
        if writer.attempt_id != record.compile_attempt_id
            || writer.request_id.0 != receipt.request_id.as_str()
            || writer.snapshot != record.compilation.digest
        {
            return Err(invalid());
        }
        WriterExecution::Completed
    } else {
        WriterExecution::NotRequired
    };
    Ok(BuildData {
        candidate: w::Nullable::Value(record.candidate),
        source_snapshot: input.source,
        compile_attempt_id: record.compile_attempt_id,
        graph_id: input.graph_id,
        writer_execution,
        diagnostics: vec![],
        output_availability: OutputAvailability::Available,
        replayed: true,
        receipt_ref: w::Nullable::Value(reference),
    })
}

/// The pin `retain` keeps for an operation as the shared catalog names it.
pub(crate) fn completion_pin(
    shared: &c::OperationId,
    reference: &w::ArtifactRef,
) -> Option<c::PinId> {
    let pin = address(shared, "completion-pin", &reference.digest.0);
    StandardScalars.identity(pin.as_str().into()).ok()
}

pub(crate) async fn retain(
    stores: &LocalManagementStore,
    operation: &c::OperationId,
    reference: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<c::PinId, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "build.retention");
    let owner = stores.project_owner().cloned().ok_or_else(invalid)?;
    let subject = ResourceSubject::Artifact {
        artifact: reference.clone(),
    };
    let operation = &objects::shared(stores.project_id(), operation);
    let acquire = address(operation, "complete-acquire", &reference.digest.0);
    let id = completion_pin(operation, reference).ok_or_else(invalid)?;
    let artifact = w::raw_core::artifact(reference).map_err(|_| invalid())?;
    effect(
        stores
            .pins
            .acquire(PinAcquireRequest {
                operation_id: acquire.clone(),
                pin_id: id.clone(),
                owner: owner.clone(),
                subject: subject.clone(),
                expected: c::ExpectedRevision::Absent,
                evidence_refs: vec![artifact.clone()],
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )?;
    let pin = stores
        .pins
        .read(id.clone(), call.clone())
        .await?
        .ok_or_else(invalid)?;
    if pin.owner != owner || pin.subject != subject || pin.id.0 != id.as_str() {
        return Err(invalid());
    }
    match pin.state {
        PinState::Active { .. } => {}
        PinState::Pending { operation_id } if operation_id.0 == acquire.as_str() => {
            let active = effect(
                stores
                    .pins
                    .transition(PinTransitionRequest {
                        operation_id: address(operation, "complete-activate", &reference.digest.0),
                        pin_id: id.clone(),
                        expected: w::raw_core::revision(&pin.revision).map_err(|_| invalid())?,
                        next: PinState::Active {
                            binding_evidence: vec![reference.clone()],
                        },
                        evidence_refs: vec![artifact],
                        ctx: call.clone(),
                    })
                    .await,
                publications,
                progress,
            )?;
            if active.id != pin.id
                || active.subject != subject
                || active.owner != owner
                || !matches!(active.state, PinState::Active { .. })
            {
                return Err(invalid());
            }
        }
        _ => return Err(invalid()),
    }
    Ok(id)
}

pub(crate) fn effect<T>(
    outcome: MutationOutcome<T>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<T, PortError> {
    match outcome {
        MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
            progress.effect = Some(w::EffectStatus::Partial);
            Ok(value)
        }
        MutationOutcome::Rejected { error } => {
            if error.retry == c::Retry::ReconcileFirst {
                progress.effect = Some(w::EffectStatus::Unknown);
            }
            Err(error)
        }
        MutationOutcome::Unknown { .. } => {
            progress.effect = Some(w::EffectStatus::Unknown);
            Err(publications.error(c::ErrorCode::Unavailable, "build.original-operation"))
        }
    }
}
