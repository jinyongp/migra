//! A draft rebase retains one exact, same-graph candidate as its new prerequisite.
use crate::{
    build_artifacts as objects, build_command, drafts, environment_outcome::Progress,
    initialization_command::Publications,
};
use migra_app::{
    foundation::{CallContext, PortError},
    planning::{ProjectRequestRecord, ProjectRequestState, ProjectRequestWorkflow},
    storage::{
        ProjectRecordBatch, ProjectRecordWrite, ProjectRequestEntry, ProjectRequestReserve,
        StoreOperationObservation,
    },
};
use migra_contracts::{
    self as w, ArtifactRef, Nullable, OpaqueId, Revision,
    cli::{
        BuildInput, ChangeRebaseInput, DraftView, MutationDisposition, MutationResult, RequestData,
        RequestDisposition, SourceInput,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain::{CandidateContext, DraftRecord},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{
        ProjectReadCondition, ProjectRecord, ProjectRecordKey, SourceRole, StoreOperationResult,
    },
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault,
    local_roots::RegisteredLocalRoots,
};
use migra_store::management::LocalManagementStore;

const COMMAND: &str = "change_rebase";
const MEANING: &str = crate::plan_publication::MEANING;

struct Intent {
    before: Revision,
    replacement: ArtifactRef,
    fences: Vec<ProjectReadCondition>,
}

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "draft.original-rebase")
}

pub(crate) fn is_rebase(entry: &ProjectRequestEntry) -> bool {
    matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == COMMAND)
}

pub(crate) async fn rebase<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    input: &ChangeRebaseInput,
    request: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<MutationResult<DraftView>, PortError>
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
    let roots = host.roots();
    let call = &context.call;
    let bad = || invalid(publications);
    let operation =
        crate::artifact_command::operation(stores, "draft-rebase", request, call, publications)?;
    let id: c::RequestId = w::raw_core::identity(request.as_ref().expect("assigned"))
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "draft.rebase-request-id"))?;
    let meaning = w::codec::canonical_json(
        MEANING,
        &serde_json::json!({"command":COMMAND,"project":stores.project_id().as_str(),
        "worktree": roots.worktree_id().as_str(),"body":input}),
    )
    .map_err(|_| bad())?
    .digest;
    let semantic = w::raw_core::digest(&meaning, MEANING).map_err(|_| bad())?;
    let existing = stores
        .projects
        .lookup_request(stores.project_id().clone(), id.clone(), call.clone())
        .await?;
    let (intent, receipt) = if let Some(existing) = existing {
        if !is_rebase(&existing) || existing.record.meaning_digest != semantic {
            return Err(publications.error(ErrorCode::Conflict, "draft.rebase-request"));
        }
        let (intent, receipt, original) =
            read(registry, stores, roots, &existing, call, publications).await?;
        if original != operation {
            return Err(bad());
        }
        (intent, receipt)
    } else {
        let errors = publications.clone();
        use migra_store::initialization::supersession::InitializationRequestObservation as Init;
        match host
            .initialization_request(&id, move |authority, call| errors.store(authority, call))
            .await
            .map_err(|error| crate::local_project_session::failure(publications, error))?
        {
            Init::NotRecorded => {}
            Init::Recorded { .. } => {
                return Err(publications.error(ErrorCode::Conflict, "draft.rebase-request"));
            }
            Init::Unresolved { .. } => {
                return Err(publications.error(ErrorCode::Unavailable, "draft.request-history"));
            }
        }
        let (mut draft, expected) = drafts::lookup(
            &migra_app::management::environment_read::EnvironmentReader {
                project: stores.projects.as_ref(),
                artifacts: stores.artifacts.as_ref(),
                authorization: host.authorization(),
                registry,
            },
            context,
            stores.project_id(),
            &roots.worktree_id(),
            &input.draft,
            publications,
        )
        .await?;
        let prior = drafts::view(&draft, &expected, roots, call, publications)?;
        if input.if_revision != prior.revision {
            return Err(publications.error(ErrorCode::Conflict, "draft.rebase-revision"));
        }
        let (base, alias) =
            crate::artifact_command::resolve(registry, stores, &input.onto, call, publications)
                .await?;
        let ArtifactDocument::Candidate(candidate) =
            objects::document(stores, registry, &base, call, publications).await?
        else {
            return Err(publications.error(ErrorCode::InvalidInput, "draft.rebase-candidate"));
        };
        let CandidateContext::Graph {
            project_id,
            graph_id,
        } = &candidate.context
        else {
            return Err(publications.error(ErrorCode::Conflict, "draft.rebase-graph"));
        };
        if project_id.0 != stores.project_id().as_str() {
            return Err(publications.error(ErrorCode::Conflict, "draft.rebase-graph"));
        }
        let (snapshot, observed) = drafts::freeze_for_build(
            stores,
            roots,
            &host.config,
            &operation,
            &draft.working_source.entry,
            None,
            progress.reporting(call, publications),
        )
        .await?;
        if observed != prior.source_digest {
            return Err(publications.error(ErrorCode::Conflict, "draft.rebase-source-changed"));
        }
        let project = crate::build_source::project(stores, &snapshot, call, publications).await?;
        let graph = crate::build_source::graph(
            &project,
            crate::build_source::entry(&snapshot, SourceRole::Change).ok_or_else(bad)?,
            Some(graph_id),
            publications,
        )?;
        crate::build_source::compile(
            stores,
            &snapshot,
            &graph,
            Some(&base),
            &BuildInput {
                draft: input.draft.clone(),
                if_revision: input.if_revision.clone(),
                graph: Some(graph.clone()),
                params: None,
                execute_writer: None,
            },
            call.clone(),
            publications,
        )
        .await?;
        draft.working_source.root_ref = snapshot.manifest;
        draft.original_source_digest = observed;
        draft.graphs = vec![graph];
        draft.base_candidate = Some(base);
        let replacement = objects::freeze(
            registry,
            "migra.draft",
            serde_json::to_value(&*draft).map_err(|_| bad())?,
            publications,
        )?;
        objects::publish(
            stores,
            registry,
            &operation,
            &replacement,
            call,
            publications,
            progress,
        )
        .await?;
        build_command::retain(
            stores,
            &operation,
            replacement.artifact(),
            call,
            publications,
            progress,
        )
        .await?;
        let fences = alias
            .map(|row| crate::plan_publication::exact(row.key, row.revision))
            .into_iter()
            .collect::<Vec<_>>();
        let intent = Intent {
            before: expected,
            replacement: replacement.artifact().clone(),
            fences,
        };
        let fixed = objects::freeze(
            registry,
            "migra.data",
            serde_json::json!({"kind":"migra.draft_rebase", "project":stores.project_id().as_str(),
            "worktree": roots.worktree_id().as_str(), "before":intent.before,"replacement":intent.replacement,"fences":intent.fences}),
            publications,
        )?;
        objects::publish(
            stores,
            registry,
            &operation,
            &fixed,
            call,
            publications,
            progress,
        )
        .await?;
        let closure = w::raw_core::artifact(fixed.artifact()).map_err(|_| bad())?;
        let saved = build_command::effect(
            stores
                .projects
                .reserve_request(ProjectRequestReserve {
                    project_id: stores.project_id().clone(),
                    ctx: call.clone(),
                    record: ProjectRequestRecord {
                        request_id: id,
                        meaning_digest: semantic,
                        workflow: ProjectRequestWorkflow::Management {
                            command_id: StandardScalars
                                .name(COMMAND.into())
                                .expect("fixed command"),
                        },
                        state: ProjectRequestState::Prepared {
                            operation_id: operation.clone(),
                            closure: closure.clone(),
                            compile_attempt: None,
                        },
                    },
                })
                .await,
            publications,
            progress,
        )?;
        if !matches!(saved.record.state, ProjectRequestState::Prepared { operation_id, closure: original, compile_attempt: None }
            if operation_id == operation && original == closure)
        {
            return Err(publications.error(ErrorCode::Conflict, "draft.rebase-request"));
        }
        (intent, fixed.artifact().clone())
    };
    let draft = replacement(registry, stores, roots, &intent, call, publications).await?;
    if draft.draft_id != input.draft {
        return Err(bad());
    }
    let commit_id = commit(&operation);
    let row = match stores
        .projects
        .resolve_operation(commit_id.clone(), call.clone())
        .await?
    {
        StoreOperationObservation::Committed {
            result: StoreOperationResult::ProjectBatchWritten { batch },
            ..
        } => {
            progress.replayed = true;
            only(batch.records, publications)?
        }
        StoreOperationObservation::NotRecorded => {
            let source = drafts::view(&draft, &intent.before, roots, call, publications)?;
            if source.revision != input.if_revision
                || source.source_digest != draft.original_source_digest
            {
                return Err(publications.error(ErrorCode::Conflict, "draft.rebase-source-changed"));
            }
            let bytes = objects::read(stores, &intent.replacement, call, publications).await?;
            let protocol = ProtocolCodec::new(registry);
            let decoded = protocol
                .verify_artifact(&intent.replacement, &bytes, objects::limits())
                .map_err(|_| bad())?;
            let pin = build_command::retain(
                stores,
                &operation,
                &intent.replacement,
                call,
                publications,
                progress,
            )
            .await?;
            let write = ProjectRecordWrite {
                operation_id: commit_id.clone(),
                project_id: stores.project_id().clone(),
                key: ProjectRecordKey::Draft {
                    id: draft.draft_id.clone(),
                },
                schema: w::raw_core::schema(&decoded.contract).map_err(|_| bad())?,
                payload: w::raw_core::artifact(&intent.replacement).map_err(|_| bad())?,
                references: protocol
                    .artifact_references(&intent.replacement, &bytes, objects::limits())
                    .map_err(|_| bad())?,
                runtime_pin_ids: vec![pin],
                expected: c::ExpectedRevision::Exact {
                    revision: w::raw_core::revision(&intent.before).map_err(|_| bad())?,
                },
                ctx: call.clone(),
            };
            let committed = build_command::effect(
                stores
                    .projects
                    .compare_batch(ProjectRecordBatch {
                        operation_id: commit_id,
                        project_id: stores.project_id().clone(),
                        expected_generation: None,
                        writes: vec![write],
                        read_conditions: intent.fences.clone(),
                        ctx: call.clone(),
                    })
                    .await,
                publications,
                progress,
            )?;
            only(committed.records, publications)?
        }
        StoreOperationObservation::Rejected { error, .. } => return Err(error),
        StoreOperationObservation::Unknown { .. } => {
            progress.effect = Some(w::EffectStatus::Unknown);
            return Err(publications.error(ErrorCode::Unavailable, "draft.rebase-outcome"));
        }
        _ => return Err(bad()),
    };
    let view = project_view(draft, &intent, &row, publications)?;
    progress.completed = true;
    progress.effect = Some(if progress.replayed {
        w::EffectStatus::None
    } else {
        w::EffectStatus::Complete
    });
    Ok(MutationResult {
        revision: Nullable::Value(view.revision.clone()),
        resource: Nullable::Value(view),
        disposition: MutationDisposition::Committed,
        replayed: progress.replayed,
        receipt_ref: Nullable::Value(receipt),
        recovery: Nullable::Null,
    })
}

fn commit(operation: &c::OperationId) -> c::OperationId {
    objects::address(operation, "draft-rebase-commit", "")
}

fn only(rows: Vec<ProjectRecord>, publications: &Publications) -> Result<ProjectRecord, PortError> {
    let [row]: [ProjectRecord; 1] = rows.try_into().map_err(|_| invalid(publications))?;
    Ok(row)
}

async fn read<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Intent, ArtifactRef, c::OperationId), PortError> {
    let bad = || invalid(publications);
    let ProjectRequestState::Prepared {
        operation_id,
        closure,
        compile_attempt: None,
    } = &entry.record.state
    else {
        return Err(bad());
    };
    let reference = w::semantic_json::artifact_ref(closure).map_err(|_| bad())?;
    let ArtifactDocument::Data(data) =
        objects::document(stores, registry, &reference, call, publications).await?
    else {
        return Err(bad());
    };
    let mut value = serde_json::to_value(data).map_err(|_| bad())?;
    let object = value.as_object_mut().ok_or_else(bad)?;
    macro_rules! field {
        ($name:literal) => {
            serde_json::from_value(object.remove($name).ok_or_else(bad)?).map_err(|_| bad())?
        };
    }
    let kind: String = field!("kind");
    let project: String = field!("project");
    let worktree: String = field!("worktree");
    let intent = Intent {
        before: field!("before"),
        replacement: field!("replacement"),
        fences: field!("fences"),
    };
    if kind != "migra.draft_rebase" || intent.fences.len() > 1 || !object.is_empty() {
        return Err(bad());
    }
    if project != stores.project_id().as_str() || worktree != roots.worktree_id().as_str() {
        return Err(publications.error(ErrorCode::Denied, "draft.rebase-worktree"));
    }
    Ok((intent, reference, operation_id.clone()))
}

async fn replacement<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    intent: &Intent,
    call: &CallContext,
    publications: &Publications,
) -> Result<DraftRecord, PortError> {
    let ArtifactDocument::DraftRecord(draft) =
        objects::document(stores, registry, &intent.replacement, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    if draft.project_id.0 != stores.project_id().as_str()
        || draft.owning_worktree.as_ref().map(|id| id.0.as_str())
            != Some(roots.worktree_id().as_str())
        || draft.status != w::domain::DraftStatus::Active
        || draft.graphs.len() != 1
        || !draft
            .base_candidate
            .as_ref()
            .is_some_and(|base| base.kind == "migra.candidate")
    {
        return Err(invalid(publications));
    }
    Ok(*draft)
}

fn project_view(
    draft: DraftRecord,
    intent: &Intent,
    row: &ProjectRecord,
    publications: &Publications,
) -> Result<DraftView, PortError> {
    if row.payload != intent.replacement
        || row.key
            != (ProjectRecordKey::Draft {
                id: draft.draft_id.clone(),
            })
    {
        return Err(invalid(publications));
    }
    Ok(DraftView {
        id: draft.draft_id,
        name: draft.name,
        revision: w::management_result::draft_view_revision(
            &row.revision,
            &draft.original_source_digest,
        )
        .map_err(|_| invalid(publications))?,
        source: SourceInput::File {
            source_file: w::cli::PathInput(draft.working_source.entry.0),
        },
        source_digest: draft.original_source_digest,
        graph_ids: draft.graphs,
        candidate_refs: vec![],
        base_candidate: draft.base_candidate,
    })
}

pub(crate) async fn request_view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<RequestData, PortError> {
    let (intent, reference, operation) =
        read(registry, stores, roots, entry, call, publications).await?;
    let draft = replacement(registry, stores, roots, &intent, call, publications).await?;
    let draft_id = draft.draft_id.clone();
    let (receipt, disposition) = match stores
        .projects
        .resolve_operation(commit(&operation), call.clone())
        .await?
    {
        StoreOperationObservation::NotRecorded => (Nullable::Null, RequestDisposition::Accepted),
        StoreOperationObservation::Unknown { .. } => (Nullable::Null, RequestDisposition::Unknown),
        StoreOperationObservation::Rejected { .. } => {
            (Nullable::Null, RequestDisposition::Rejected)
        }
        StoreOperationObservation::Committed {
            result: StoreOperationResult::ProjectBatchWritten { batch },
            ..
        } => {
            project_view(
                draft,
                &intent,
                &only(batch.records, publications)?,
                publications,
            )?;
            (Nullable::Value(reference), RequestDisposition::Committed)
        }
        _ => return Err(invalid(publications)),
    };
    let now = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "draft.rebase-clock"))?;
    Ok(RequestData {
        request_id: OpaqueId(entry.record.request_id.as_str().into()),
        semantic_digest: w::semantic_json::digest(&entry.record.meaning_digest, MEANING)
            .map_err(|_| invalid(publications))?,
        resource_refs: vec![format!("draft:{}", draft_id.0)],
        run_id: Nullable::Null,
        receipt_ref: receipt,
        disposition,
        observed_at: w::foundation::Timestamp(now.utc.as_str().into()),
        replayed: false,
    })
}
