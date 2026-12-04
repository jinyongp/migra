//! A split preserves complete authored operations, native assets and grouping.
//! The original draft and every new draft change in one project catalog batch.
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
    self as w, ArtifactRef, BlobRef, Nullable, OpaqueId, Revision,
    cli::{
        ChangeNewInput, ChangeSplitData, ChangeSplitInput, DraftView, MutationDisposition,
        RequestData, RequestDisposition, SourceInput,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    documents::{AuthoredDocument, ChangeDocument, SourceStep},
    domain::{DraftRecord, DraftStatus},
    protocol::{FrozenProtocolArtifact, ProtocolCodec},
    registry::BuiltinRegistry,
    storage::{ProjectRecord, ProjectRecordKey, SourceEntry, SourceRole, StoreOperationResult},
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault,
    local_roots::RegisteredLocalRoots,
};
use migra_store::management::LocalManagementStore;
use std::collections::{BTreeMap, BTreeSet};

const COMMAND: &str = "change_split";
const MEANING: &str = crate::plan_publication::MEANING;

struct Intent {
    project: OpaqueId,
    worktree: OpaqueId,
    original: DraftView,
    expected: Revision,
    retired: ArtifactRef,
    parts: Vec<ArtifactRef>,
}

impl Intent {
    fn value(&self) -> serde_json::Value {
        serde_json::json!({"kind":"migra.draft_split", "project":self.project, "worktree":self.worktree,
            "original": self.original, "expected":self.expected, "retired":self.retired, "parts":self.parts})
    }
}

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "draft.split-intent")
}

pub(crate) fn is_split(entry: &ProjectRequestEntry) -> bool {
    matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == COMMAND)
}

pub(crate) async fn split<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    input: &ChangeSplitInput,
    request: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<ChangeSplitData, PortError>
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
    if !(2..=16).contains(&input.parts.len()) {
        return Err(publications.error(ErrorCode::InvalidInput, "draft.split-part-count"));
    }
    let roots = host.roots();
    let call = &context.call;
    let operation =
        crate::artifact_command::operation(stores, "draft-split", request, call, publications)?;
    let id: c::RequestId = w::raw_core::identity(request.as_ref().expect("assigned"))
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "draft.split-request-id"))?;
    crate::environment_mutation::link(publications, &id, None, None);
    let request_digest = w::codec::canonical_json(MEANING, &serde_json::json!({"command": COMMAND,
        "project":stores.project_id().as_str(), "worktree":roots.worktree_id().as_str(), "body":input}))
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "draft.split-request"))?.digest;
    let meaning =
        w::raw_core::digest(&request_digest, MEANING).map_err(|_| invalid(publications))?;
    let prior = stores
        .projects
        .lookup_request(stores.project_id().clone(), id.clone(), call.clone())
        .await?;
    let (intent, fixed) = if let Some(prior) = prior {
        if !is_split(&prior) || prior.record.meaning_digest != meaning {
            return Err(publications.error(ErrorCode::Conflict, "draft.split-request"));
        }
        let (intent, fixed, original) =
            read(registry, stores, roots, &prior, call, publications).await?;
        if original != operation
            || intent.original.id != input.draft
            || intent.original.revision != input.if_revision
        {
            return Err(invalid(publications));
        }
        (intent, fixed)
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
                return Err(publications.error(ErrorCode::Conflict, "draft.split-request"));
            }
            Init::Unresolved { .. } => {
                return Err(publications.error(ErrorCode::Unavailable, "draft.request-history"));
            }
        }
        let (original, expected) = drafts::lookup(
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
        let source = drafts::observe(&original, &expected, roots, call, publications)?;
        if original.base_candidate.is_some() {
            return Err(publications.error(ErrorCode::Unsupported, "draft.split-rebased-boundary"));
        }
        if source.0.revision != input.if_revision {
            return Err(publications.error(ErrorCode::Conflict, "draft.split-revision"));
        }
        let original_change = change(&source.2, publications)?;
        let original_assets = asset_identities(&source.1, &original, publications)?;
        let mut paths = BTreeSet::from([original.working_source.entry.0.clone()]);
        let mut ids = BTreeSet::from([original_change.change_id.0.clone()]);
        let mut changes = Vec::new();
        let mut part_records = Vec::new();
        for (index, part) in input.parts.iter().enumerate() {
            if part.name.trim().is_empty()
                || part.name.len() > 4096
                || part.name.chars().any(char::is_control)
                || !paths.insert(part.source_file.0.clone())
            {
                return Err(publications.error(ErrorCode::InvalidInput, "draft.split-input"));
            }
            let part_op = objects::address(&operation, "split-part", &index.to_string());
            let mut draft = drafts::register(
                stores,
                roots,
                call,
                &part_op,
                &ChangeNewInput {
                    name: part.name.clone(),
                    source_file: Some(part.source_file.clone()),
                },
                publications,
                progress,
            )
            .await?;
            draft.graphs = original.graphs.clone();
            let (view, entries, bytes) =
                drafts::observe(&draft, &expected, roots, call, publications)?;
            let parsed = change(&bytes, publications)?;
            if view.source_digest != draft.original_source_digest
                || !ids.insert(parsed.change_id.0.clone())
                || asset_identities(&entries, &draft, publications)?
                    .iter()
                    .any(|(path, blob)| original_assets.get(path) != Some(blob))
            {
                return Err(publications.error(ErrorCode::Conflict, "draft.split-original-bytes"));
            }
            changes.push(parsed);
            part_records.push(draft);
        }
        validate_partition(&original_change, &changes, publications)?;
        let mut retired = *original;
        retired.status = DraftStatus::Removed;
        let retired = freeze_draft(registry, &retired, publications)?;
        let mut parts = Vec::new();
        for draft in part_records {
            let prepared = freeze_draft(registry, &draft, publications)?;
            objects::publish(
                stores,
                registry,
                &operation,
                &prepared,
                call,
                publications,
                progress,
            )
            .await?;
            build_command::retain(
                stores,
                &operation,
                prepared.artifact(),
                call,
                publications,
                progress,
            )
            .await?;
            parts.push(prepared.artifact().clone());
        }
        objects::publish(
            stores,
            registry,
            &operation,
            &retired,
            call,
            publications,
            progress,
        )
        .await?;
        build_command::retain(
            stores,
            &operation,
            retired.artifact(),
            call,
            publications,
            progress,
        )
        .await?;
        let intent = Intent {
            project: OpaqueId(stores.project_id().as_str().into()),
            worktree: OpaqueId(roots.worktree_id().as_str().into()),
            original: source.0,
            expected,
            retired: retired.artifact().clone(),
            parts,
        };
        let fixed = objects::freeze(registry, "migra.data", intent.value(), publications)?;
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
        let closure = w::raw_core::artifact(fixed.artifact()).map_err(|_| invalid(publications))?;
        let prepared = build_command::effect(
            stores
                .projects
                .reserve_request(ProjectRequestReserve {
                    project_id: stores.project_id().clone(),
                    ctx: call.clone(),
                    record: ProjectRequestRecord {
                        request_id: id,
                        meaning_digest: meaning,
                        workflow: ProjectRequestWorkflow::Management {
                            command_id: StandardScalars
                                .name(COMMAND.into())
                                .expect("fixed workflow"),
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
        if !matches!(prepared.record.state, ProjectRequestState::Prepared { operation_id, closure: saved, compile_attempt: None }
            if operation_id == operation && saved == closure)
        {
            return Err(publications.error(ErrorCode::Conflict, "draft.split-request"));
        }
        (intent, fixed.artifact().clone())
    };
    let commit = commit(&operation);
    let documents = restore_drafts(registry, stores, &intent, call, publications).await?;
    let result = match stores
        .projects
        .resolve_operation(commit.clone(), call.clone())
        .await?
    {
        StoreOperationObservation::Committed {
            result: StoreOperationResult::ProjectBatchWritten { batch },
            ..
        } => {
            progress.replayed = true;
            batch
        }
        StoreOperationObservation::NotRecorded => {
            for draft in documents.iter().skip(1) {
                let (view, _, _) =
                    drafts::observe(draft, &intent.expected, roots, call, publications)?;
                if view.source_digest != draft.original_source_digest {
                    return Err(
                        publications.error(ErrorCode::Conflict, "draft.split-source-changed")
                    );
                }
            }
            let current = drafts::view(&documents[0], &intent.expected, roots, call, publications)?;
            if current.revision != intent.original.revision {
                return Err(publications.error(ErrorCode::Conflict, "draft.split-revision"));
            }
            let mut writes = Vec::new();
            for (index, draft) in documents.iter().enumerate() {
                let frozen = freeze_draft(registry, draft, publications)?;
                let pin = build_command::retain(
                    stores,
                    &operation,
                    frozen.artifact(),
                    call,
                    publications,
                    progress,
                )
                .await?;
                let expected = if index == 0 {
                    c::ExpectedRevision::Exact {
                        revision: w::raw_core::revision(&intent.expected)
                            .map_err(|_| invalid(publications))?,
                    }
                } else {
                    c::ExpectedRevision::Absent
                };
                writes.push(ProjectRecordWrite {
                    operation_id: commit.clone(),
                    project_id: stores.project_id().clone(),
                    key: ProjectRecordKey::Draft {
                        id: draft.draft_id.clone(),
                    },
                    expected,
                    schema: w::raw_core::schema(frozen.schema())
                        .map_err(|_| invalid(publications))?,
                    payload: w::raw_core::artifact(frozen.artifact())
                        .map_err(|_| invalid(publications))?,
                    references: ProtocolCodec::new(registry)
                        .artifact_references(frozen.artifact(), frozen.bytes(), objects::limits())
                        .map_err(|_| invalid(publications))?,
                    runtime_pin_ids: vec![pin],
                    ctx: call.clone(),
                });
            }
            build_command::effect(
                stores
                    .projects
                    .compare_batch(ProjectRecordBatch {
                        operation_id: commit,
                        project_id: stores.project_id().clone(),
                        expected_generation: None,
                        writes,
                        read_conditions: vec![],
                        ctx: call.clone(),
                    })
                    .await,
                publications,
                progress,
            )?
        }
        StoreOperationObservation::Rejected { error, .. } => return Err(error),
        StoreOperationObservation::Unknown { .. } => {
            return Err(publications.error(ErrorCode::Unavailable, "draft.split-outcome"));
        }
        _ => return Err(invalid(publications)),
    };
    let views = split_views(&intent, documents, &result.records, publications)?;
    progress.completed = true;
    progress.effect = Some(if progress.replayed {
        w::EffectStatus::None
    } else {
        w::EffectStatus::Complete
    });
    Ok(ChangeSplitData {
        original: intent.original.id,
        original_revision: result.records[0].revision.clone(),
        drafts: views,
        disposition: MutationDisposition::Committed,
        receipt_ref: Nullable::Value(fixed),
        recovery: Nullable::Null,
    })
}

fn freeze_draft<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    draft: &DraftRecord,
    publications: &Publications,
) -> Result<FrozenProtocolArtifact, PortError> {
    objects::freeze(
        registry,
        "migra.draft",
        serde_json::to_value(draft).map_err(|_| invalid(publications))?,
        publications,
    )
}

fn change(bytes: &[u8], publications: &Publications) -> Result<ChangeDocument, PortError> {
    let bad = || publications.error(ErrorCode::InvalidInput, "draft.split-source");
    let AuthoredDocument::Change(change) = migra_authoring::toml::read(bytes, Default::default())
        .map_err(|_| bad())?
        .document
    else {
        return Err(bad());
    };
    Ok(change)
}

fn asset_identities(
    entries: &[SourceEntry],
    draft: &DraftRecord,
    publications: &Publications,
) -> Result<BTreeMap<Vec<String>, BlobRef>, PortError> {
    let path = drafts::path(&draft.working_source.entry.0).ok_or_else(|| invalid(publications))?;
    let directory = &path.segments[..path.segments.len() - 1];
    entries
        .iter()
        .filter(|entry| entry.role == SourceRole::NativeAsset)
        .map(|entry| {
            entry
                .path
                .segments
                .strip_prefix(directory)
                .filter(|rest| !rest.is_empty())
                .map(|path| (path.to_vec(), entry.blob.clone()))
                .ok_or_else(|| invalid(publications))
        })
        .collect()
}

fn validate_partition(
    original: &ChangeDocument,
    parts: &[ChangeDocument],
    publications: &Publications,
) -> Result<(), PortError> {
    if !original.obligations.is_empty()
        || !original.reverse.is_empty()
        || !original.inputs.is_empty()
        || !original.secrets.is_empty()
    {
        return Err(publications.error(ErrorCode::Unsupported, "draft.split-linked-obligations"));
    }
    let bad = || publications.error(ErrorCode::Conflict, "draft.split-operation-boundary");
    let mut steps = original.steps.iter();
    for part in parts {
        if part.steps.is_empty()
            || part.resources != original.resources
            || !part.obligations.is_empty()
            || !part.reverse.is_empty()
            || !part.inputs.is_empty()
            || !part.secrets.is_empty()
        {
            return Err(bad());
        }
        let names = part
            .steps
            .iter()
            .map(|step| components(step).0)
            .collect::<BTreeSet<_>>();
        for step in &part.steps {
            if steps.next() != Some(step)
                || components(step)
                    .1
                    .iter()
                    .any(|dependency| !names.contains(dependency))
            {
                return Err(bad());
            }
        }
    }
    if steps.next().is_some() {
        return Err(bad());
    }
    Ok(())
}

fn components(step: &SourceStep) -> (&OpaqueId, &[OpaqueId]) {
    match step {
        SourceStep::Invoke { id, needs, .. }
        | SourceStep::Assert { id, needs, .. }
        | SourceStep::Atomic { id, needs, .. }
        | SourceStep::Batch { id, needs, .. } => (id, needs),
    }
}

fn commit(operation: &c::OperationId) -> c::OperationId {
    objects::address(operation, "draft-split-commit", "")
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
    if object
        .remove("kind")
        .as_ref()
        .and_then(|item| item.as_str())
        != Some("migra.draft_split")
    {
        return Err(bad());
    }
    macro_rules! field {
        ($key:literal) => {
            serde_json::from_value(object.remove($key).ok_or_else(bad)?).map_err(|_| bad())?
        };
    }
    let intent = Intent {
        project: field!("project"),
        worktree: field!("worktree"),
        original: field!("original"),
        expected: field!("expected"),
        retired: field!("retired"),
        parts: field!("parts"),
    };
    if !object.is_empty() || !(2..=16).contains(&intent.parts.len()) {
        return Err(bad());
    }
    if intent.project.0 != stores.project_id().as_str()
        || intent.worktree.0 != roots.worktree_id().as_str()
    {
        return Err(publications.error(ErrorCode::Denied, "draft.split-worktree"));
    }
    Ok((intent, reference, operation_id.clone()))
}

async fn restore_drafts<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    intent: &Intent,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<DraftRecord>, PortError> {
    let mut drafts = Vec::new();
    for (index, reference) in std::iter::once(&intent.retired)
        .chain(&intent.parts)
        .enumerate()
    {
        let ArtifactDocument::DraftRecord(draft) =
            objects::document(stores, registry, reference, call, publications).await?
        else {
            return Err(invalid(publications));
        };
        if draft.project_id != intent.project
            || draft.owning_worktree.as_ref() != Some(&intent.worktree)
            || (index == 0
                && (draft.draft_id != intent.original.id || draft.status != DraftStatus::Removed))
            || (index > 0 && draft.status != DraftStatus::Active)
        {
            return Err(invalid(publications));
        }
        drafts.push(*draft);
    }
    Ok(drafts)
}

fn split_views(
    intent: &Intent,
    drafts: Vec<DraftRecord>,
    rows: &[ProjectRecord],
    publications: &Publications,
) -> Result<Vec<DraftView>, PortError> {
    let bad = || invalid(publications);
    if rows.len() != intent.parts.len() + 1 || rows.len() != drafts.len() {
        return Err(bad());
    }
    let mut views = Vec::new();
    for (index, ((row, draft), expected)) in rows
        .iter()
        .zip(drafts)
        .zip(std::iter::once(&intent.retired).chain(&intent.parts))
        .enumerate()
    {
        if &row.payload != expected
            || row.key
                != (ProjectRecordKey::Draft {
                    id: draft.draft_id.clone(),
                })
        {
            return Err(bad());
        }
        if index == 0 {
            continue;
        }
        views.push(DraftView {
            id: draft.draft_id,
            name: draft.name,
            revision: w::management_result::draft_view_revision(
                &row.revision,
                &draft.original_source_digest,
            )
            .map_err(|_| bad())?,
            source: SourceInput::File {
                source_file: w::cli::PathInput(draft.working_source.entry.0),
            },
            source_digest: draft.original_source_digest,
            graph_ids: draft.graphs,
            candidate_refs: vec![],
            base_candidate: draft.base_candidate,
        });
    }
    Ok(views)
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
            let drafts = restore_drafts(registry, stores, &intent, call, publications).await?;
            split_views(&intent, drafts, &batch.records, publications)?;
            (Nullable::Value(reference), RequestDisposition::Committed)
        }
        _ => return Err(invalid(publications)),
    };
    let now = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "draft.split-clock"))?;
    Ok(RequestData {
        request_id: OpaqueId(entry.record.request_id.as_str().into()),
        semantic_digest: w::semantic_json::digest(&entry.record.meaning_digest, MEANING)
            .map_err(|_| invalid(publications))?,
        resource_refs: vec![format!("draft:{}", intent.original.id.0)],
        run_id: Nullable::Null,
        receipt_ref: receipt,
        disposition,
        observed_at: w::foundation::Timestamp(now.utc.as_str().into()),
        replayed: false,
    })
}
