//! Explicit byte edits use the same durable source writer as document formatting.
use crate::{
    build_artifacts as objects, build_command, drafts, environment_outcome::Progress,
    initialization_command::Publications,
};
use migra_app::{
    foundation::{CallContext, PortError},
    planning::{ProjectRequestRecord, ProjectRequestState, ProjectRequestWorkflow},
    storage::{
        ProjectRequestEntry, ProjectRequestReserve, SourceViewCondition, SourceWriteRequest,
        StoreOperationObservation,
    },
};
use migra_contracts::{
    self as w, ArtifactRef, BlobRef, Nullable, OpaqueId, Revision, UInt64Decimal,
    cli::{
        ChangeEdit, ChangeEditInput, DraftView, MutationDisposition, MutationResult, RequestData,
        RequestDisposition, SourceEdit,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    documents::AuthoredDocument,
    registry::BuiltinRegistry,
    storage::{
        ExpectedRevision, ProjectRecordKey, SourceEntry, SourceFileWrite, SourceFileWriteOutcome,
        SourceRole, SourceWriteReport, StoreOperationResult,
    },
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault,
    local_roots::RegisteredLocalRoots,
};
use migra_platform::input::ExplicitInputs;
use migra_store::management::LocalManagementStore;
use std::{io::Read, path::Path};

pub(crate) const COMMAND: &str = "change_edit";
const MEANING: &str = crate::plan_publication::MEANING;
const MAX_SOURCE_BYTES: usize = 1_048_576;

struct Intent {
    project: String,
    worktree: String,
    meaning: w::Digest,
    original: DraftView,
    row_revision: Revision,
    source: SourceEntry,
    replacement: String,
}

impl Intent {
    fn value(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": "migra.draft_edit_intent",
            "project": self.project,
            "worktree": self.worktree,
            "meaning": self.meaning,
            "original": self.original,
            "row_revision": self.row_revision,
            "source": self.source,
            "replacement": self.replacement,
        })
    }

    fn read(value: serde_json::Value, publications: &Publications) -> Result<Self, PortError> {
        let Some(mut fields) = value.as_object().cloned() else {
            return Err(invalid(publications));
        };
        let kind = fields.remove("kind").ok_or_else(|| invalid(publications))?;
        if kind != "migra.draft_edit_intent" {
            return Err(invalid(publications));
        }
        macro_rules! field {
            ($key:literal) => {
                serde_json::from_value(fields.remove($key).ok_or_else(|| invalid(publications))?)
                    .map_err(|_| invalid(publications))?
            };
        }
        let intent = Self {
            project: field!("project"),
            worktree: field!("worktree"),
            meaning: field!("meaning"),
            original: field!("original"),
            row_revision: field!("row_revision"),
            source: field!("source"),
            replacement: field!("replacement"),
        };
        if !fields.is_empty() {
            return Err(invalid(publications));
        }
        Ok(intent)
    }

    fn content(&self) -> BlobRef {
        BlobRef {
            digest: w::codec::sha256(self.replacement.as_bytes()),
            byte_length: UInt64Decimal(self.replacement.len().to_string()),
        }
    }
}

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "draft.edit-intent")
}

pub(crate) async fn edit<E, R, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    inputs: &ExplicitInputs<R>,
    input: &ChangeEditInput,
    request_id: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<MutationResult<DraftView>, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    R: Read + Send,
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
    let roots = host.roots();
    let operation =
        crate::artifact_command::operation(stores, "draft-edit", request_id, call, publications)?;
    let id: c::RequestId = w::raw_core::identity(request_id.as_ref().expect("allocated"))
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "draft.request-id"))?;
    crate::environment_mutation::link(publications, &id, None, None);
    let meaning = w::codec::canonical_json(
        MEANING,
        &serde_json::json!({
            "command": COMMAND, "project": stores.project_id().as_str(),
            "worktree": roots.worktree_id().as_str(), "body": input,
        }),
    )
    .map_err(|_| publications.error(ErrorCode::InvalidInput, "draft.edit-request"))?
    .digest;
    let prior = stores
        .projects
        .lookup_request(stores.project_id().clone(), id.clone(), call.clone())
        .await?;
    let (intent, reference) = if let Some(prior) = prior {
        let (intent, reference, original_operation) =
            read_intent(registry, stores, roots, &prior, call, publications).await?;
        if intent.meaning != meaning || original_operation != operation {
            return Err(publications.error(ErrorCode::Conflict, "draft.edit-request"));
        }
        (intent, reference)
    } else {
        let errors = publications.clone();
        match host.initialization_request(&id, move |error, call| errors.store(error, call)).await
            .map_err(|error| crate::local_project_session::failure(publications, error))? {
            migra_store::initialization::supersession::InitializationRequestObservation::NotRecorded => {}
            migra_store::initialization::supersession::InitializationRequestObservation::Recorded { .. } =>
                return Err(publications.error(ErrorCode::Conflict, "draft.request-identity")),
            migra_store::initialization::supersession::InitializationRequestObservation::Unresolved { .. } =>
                return Err(publications.error(ErrorCode::Unavailable, "draft.request-history")),
        }
        let (draft, row_revision) = drafts::lookup(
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
        let (original, sources, bytes) =
            drafts::observe(&draft, &row_revision, roots, call, publications)?;
        if original.revision != input.if_revision {
            return Err(publications.error(ErrorCode::Conflict, "draft.edit-revision"));
        }
        let [source] = sources.as_slice() else {
            return Err(publications.error(ErrorCode::Unsupported, "draft.edit-native-assets"));
        };
        let bad_source = || publications.error(ErrorCode::InvalidInput, "draft.edit-source");
        let replacement = match &input.edit {
            ChangeEdit::FileReplacement { source_file } => {
                let replacement = inputs
                    .file(Path::new(&source_file.0), MAX_SOURCE_BYTES as u64)
                    .map_err(|error| {
                        publications.error(
                            crate::local_errors::native(&error.code),
                            "draft.replacement-file",
                        )
                    })?;
                String::from_utf8(replacement).map_err(|_| bad_source())?
            }
            ChangeEdit::Patch { edits, .. } => {
                let original = std::str::from_utf8(&bytes).map_err(|_| bad_source())?;
                patch(original, edits).ok_or_else(bad_source)?
            }
            ChangeEdit::Editor { .. } => {
                return Err(publications.error(ErrorCode::Unsupported, "draft.editor-profile"));
            }
        };
        let read_change = |content: &[u8]| {
            let parsed = migra_authoring::toml::read(content, Default::default())
                .map_err(|_| bad_source())?;
            let AuthoredDocument::Change(change) = parsed.document else {
                return Err(bad_source());
            };
            Ok(change.change_id)
        };
        if read_change(&bytes)? != read_change(replacement.as_bytes())? {
            return Err(publications.error(ErrorCode::Conflict, "draft.change-identity"));
        }
        if !drafts::asset_paths(&source.path, replacement.as_bytes(), publications)?.is_empty() {
            return Err(publications.error(ErrorCode::Unsupported, "draft.edit-native-assets"));
        }
        let intent = Intent {
            project: stores.project_id().as_str().into(),
            worktree: roots.worktree_id().as_str().into(),
            meaning: meaning.clone(),
            original,
            row_revision,
            source: source.clone(),
            replacement,
        };
        let frozen = objects::freeze(registry, "migra.data", intent.value(), publications)?;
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
        build_command::retain(
            stores,
            &operation,
            frozen.artifact(),
            call,
            publications,
            progress,
        )
        .await?;
        let state = ProjectRequestState::Prepared {
            operation_id: operation.clone(),
            closure: w::raw_core::artifact(frozen.artifact()).map_err(|_| invalid(publications))?,
            compile_attempt: None,
        };
        let reserved = build_command::effect(
            stores
                .projects
                .reserve_request(ProjectRequestReserve {
                    project_id: stores.project_id().clone(),
                    ctx: call.clone(),
                    record: ProjectRequestRecord {
                        request_id: id,
                        meaning_digest: w::raw_core::digest(&meaning, MEANING)
                            .map_err(|_| invalid(publications))?,
                        workflow: ProjectRequestWorkflow::Management {
                            command_id: StandardScalars
                                .name(COMMAND.into())
                                .expect("registered command"),
                        },
                        state,
                    },
                })
                .await,
            publications,
            progress,
        )?;
        if !matches!(reserved.record.state, ProjectRequestState::Prepared { operation_id, closure, compile_attempt: None }
            if operation_id == operation && w::semantic_json::artifact_ref(&closure).ok().as_ref() == Some(frozen.artifact()))
        {
            return Err(publications.error(ErrorCode::Conflict, "draft.original-edit"));
        }
        (intent, frozen.artifact().clone())
    };
    let writer = stores
        .source_writes
        .as_ref()
        .ok_or_else(|| publications.error(ErrorCode::Unavailable, "draft.source-writer"))?;
    let write = file_operation(&operation);
    let content = intent.content();
    let report = match writer
        .resolve_operation(write.clone(), call.clone())
        .await?
    {
        StoreOperationObservation::Committed {
            result: StoreOperationResult::SourceWritten { report },
            ..
        } => {
            progress.replayed = true;
            report
        }
        StoreOperationObservation::Committed { .. } => return Err(invalid(publications)),
        _ => {
            crate::documents::mutation::upload(
                stores,
                &operation,
                &content,
                intent.replacement.as_bytes(),
                call,
                publications,
                progress,
            )
            .await?;
            let retain =
                build_command::retain(stores, &operation, &reference, call, publications, progress)
                    .await?;
            let revision =
                w::raw_core::revision(&intent.row_revision).map_err(|_| invalid(publications))?;
            build_command::effect(
                writer
                    .compare_write(SourceWriteRequest {
                        operation_id: write.clone(),
                        root_locator: roots.source_id().clone(),
                        files: vec![SourceFileWrite {
                            path: intent.source.path.clone(),
                            content: content.clone(),
                            expected: ExpectedRevision::Exact {
                                revision: intent.source.source_revision.clone(),
                            },
                        }],
                        view: Some(SourceViewCondition {
                            project_id: stores.project_id().clone(),
                            key: ProjectRecordKey::Draft {
                                id: intent.original.id.clone(),
                            },
                            expected: c::ExpectedRevision::Exact { revision },
                        }),
                        runtime_pin_ids: vec![retain],
                        ctx: call.clone(),
                    })
                    .await,
                publications,
                progress,
            )?
        }
    };
    let outcome = original_outcome(&report, &intent, &write, publications)?;
    let (source_revision, changed) = match outcome {
        SourceFileWriteOutcome::Written {
            source_revision, ..
        } => (source_revision, true),
        SourceFileWriteOutcome::Unchanged {
            source_revision, ..
        } => (source_revision, false),
        SourceFileWriteOutcome::Rejected { error } => {
            return Err(migra_app::project_requests::restore_port_error(
                error,
                publications
                    .archive
                    .import(&error.diagnostics)
                    .map_err(|_| invalid(publications))?,
            ));
        }
        SourceFileWriteOutcome::Unknown { .. } => {
            progress.effect = Some(w::EffectStatus::Unknown);
            return Err(publications.error(ErrorCode::Unavailable, "draft.original-write"));
        }
        SourceFileWriteOutcome::NotAttempted {} => {
            return Err(publications.error(ErrorCode::Conflict, "draft.edit-revision"));
        }
    };
    let mut entries = [SourceEntry {
        path: intent.source.path,
        role: SourceRole::Change,
        blob: content,
        source_revision: source_revision.clone(),
    }];
    let mut resource = intent.original;
    resource.source_digest = drafts::fingerprint(&mut entries, publications)?;
    resource.revision =
        w::management_result::draft_view_revision(&intent.row_revision, &resource.source_digest)
            .map_err(|_| invalid(publications))?;
    progress.completed = true;
    progress.effect = Some(if changed && !progress.replayed {
        w::EffectStatus::Complete
    } else {
        w::EffectStatus::None
    });
    Ok(MutationResult {
        revision: Nullable::Value(resource.revision.clone()),
        resource: Nullable::Value(resource),
        disposition: if changed {
            MutationDisposition::Committed
        } else {
            MutationDisposition::Unchanged
        },
        replayed: progress.replayed,
        receipt_ref: Nullable::Null,
        recovery: Nullable::Null,
    })
}

fn patch(original: &str, edits: &[SourceEdit]) -> Option<String> {
    let mut text = String::new();
    let mut end = 0;
    let mut start_previous = None;
    for edit in edits {
        let start = usize::try_from(w::raw_core::unsigned(&edit.start_byte).ok()?).ok()?;
        let next = usize::try_from(w::raw_core::unsigned(&edit.end_byte).ok()?).ok()?;
        if start > next || start_previous == Some(start) || !original.is_char_boundary(next) {
            return None;
        }
        let adjacent = original.get(end..start)?;
        if text
            .len()
            .checked_add(adjacent.len())?
            .checked_add(edit.replacement_utf8.len())?
            > MAX_SOURCE_BYTES
        {
            return None;
        }
        text.push_str(adjacent);
        text.push_str(&edit.replacement_utf8);
        end = next;
        start_previous = Some(start);
    }
    let remaining = original.get(end..)?;
    if edits.is_empty() || text.len().checked_add(remaining.len())? > MAX_SOURCE_BYTES {
        return None;
    }
    text.push_str(remaining);
    Some(text)
}

fn file_operation(operation: &c::OperationId) -> c::OperationId {
    objects::address(operation, "draft-source-write", "")
}

async fn read_intent<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Intent, ArtifactRef, c::OperationId), PortError> {
    if !matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == COMMAND)
    {
        return Err(publications.error(ErrorCode::Conflict, "draft.request-identity"));
    }
    let ProjectRequestState::Prepared {
        operation_id,
        closure,
        compile_attempt: None,
    } = &entry.record.state
    else {
        return Err(invalid(publications));
    };
    let reference = w::semantic_json::artifact_ref(closure).map_err(|_| invalid(publications))?;
    let ArtifactDocument::Data(data) =
        objects::document(stores, registry, &reference, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    let value = serde_json::to_value(data).map_err(|_| invalid(publications))?;
    let intent = Intent::read(value, publications)?;
    if intent.project != stores.project_id().as_str()
        || intent.worktree != roots.worktree_id().as_str()
    {
        return Err(publications.error(ErrorCode::Denied, "draft.original-worktree"));
    }
    let meaning = w::semantic_json::digest(&entry.record.meaning_digest, MEANING)
        .map_err(|_| invalid(publications))?;
    if intent.meaning != meaning {
        return Err(invalid(publications));
    }
    Ok((intent, reference, operation_id.clone()))
}

fn original_outcome<'a>(
    report: &'a SourceWriteReport,
    intent: &Intent,
    operation: &c::OperationId,
    publications: &Publications,
) -> Result<&'a SourceFileWriteOutcome, PortError> {
    match report.items.as_slice() {
        [item]
            if report.operation_id.0 == operation.as_str()
                && item.path == intent.source.path
                && item.content == intent.content() =>
        {
            Ok(&item.outcome)
        }
        _ => Err(invalid(publications)),
    }
}

pub(crate) async fn show<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<RequestData, PortError> {
    let (intent, _, operation) =
        read_intent(registry, stores, roots, entry, call, publications).await?;
    let write = file_operation(&operation);
    let disposition =
        match stores
            .artifacts
            .resolve_operation(write.clone(), call.clone())
            .await?
        {
            StoreOperationObservation::NotRecorded => RequestDisposition::Accepted,
            StoreOperationObservation::Unknown { .. } => RequestDisposition::Unknown,
            StoreOperationObservation::Rejected { .. } => RequestDisposition::Rejected,
            StoreOperationObservation::Committed {
                result: StoreOperationResult::SourceWritten { report },
                ..
            } => match original_outcome(&report, &intent, &write, publications)? {
                SourceFileWriteOutcome::Written { .. }
                | SourceFileWriteOutcome::Unchanged { .. } => RequestDisposition::Committed,
                SourceFileWriteOutcome::Rejected { .. }
                | SourceFileWriteOutcome::NotAttempted {} => RequestDisposition::Rejected,
                SourceFileWriteOutcome::Unknown { .. } => RequestDisposition::Unknown,
            },
            _ => return Err(invalid(publications)),
        };
    let stamp = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "draft.observation-clock"))?;
    Ok(RequestData {
        request_id: OpaqueId(entry.record.request_id.as_str().into()),
        semantic_digest: intent.meaning,
        resource_refs: vec![format!("draft:{}", intent.original.id.0)],
        run_id: Nullable::Null,
        receipt_ref: Nullable::Null,
        disposition,
        observed_at: w::foundation::Timestamp(stamp.utc.as_str().into()),
        replayed: false,
    })
}
