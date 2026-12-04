//! Journal explicit TOML edits before handing their bytes to the source writer.
use super::*;
use crate::{
    build_artifacts as objects, build_command, environment_outcome::Progress,
    initialization_command::Publications, local_initialization,
};
use migra_app::{
    foundation::{CallContext, MutationOutcome, PortError},
    management::{AllocatedIdentity, IdentityPurpose, IdentitySourcePort},
    planning::{ProjectRequestRecord, ProjectRequestState, ProjectRequestWorkflow},
    storage::{
        ProjectRequestEntry, ProjectRequestReserve, SourceWriteRequest, StoreOperationObservation,
        UploadBegin, UploadChunk,
    },
};
use migra_contracts::storage::{
    DocumentEditIntent as Intent, DocumentEditIntentKind, SourceFileWrite, SourceFileWriteOutcome,
    SourcePath, StoreOperationResult,
};
use migra_core::{ErrorCode, OperationId, RequestId, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault,
    local_roots::RegisteredLocalRoots,
};
use migra_platform::{NativePath, RelativePath, input::ExplicitInputs};
use migra_store::management::LocalManagementStore;
use std::path::PathBuf;

const MEANING: &str = crate::plan_publication::MEANING;

pub(crate) fn handles(input: &CommandInput) -> bool {
    matches!(input, CommandInput::DocumentUpgrade(_))
        || matches!(input, CommandInput::DocumentFormat(request) if matches!(request.body.mode, DocumentFormatMode::Write { .. }))
}

pub(crate) async fn execute<E, R, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    root_path: &Path,
    inputs: &ExplicitInputs<R>,
    invocation_id: &OpaqueId,
    request: &mut CommandInput,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<CommandData, PortError>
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
    let invalid = || publications.error(ErrorCode::InvalidInput, "document.source-location");
    let (source, destination, expected, command, request_id) = match request {
        CommandInput::DocumentFormat(request) => {
            let DocumentFormatMode::Write { if_revision } = &request.body.mode else {
                return Err(invalid());
            };
            (
                &request.body.source_file,
                &request.body.source_file,
                Some(if_revision),
                "document_format",
                &mut request.request_id,
            )
        }
        CommandInput::DocumentUpgrade(request) => {
            if request.body.to_version.0 != 1 {
                return Err(publications.error(ErrorCode::Unsupported, "document.upgrade-profile"));
            }
            (
                &request.body.source_file,
                &request.body.out,
                None,
                "document_upgrade",
                &mut request.request_id,
            )
        }
        _ => return Err(invalid()),
    };
    let resolve = |input: &PathInput| -> Result<(PathBuf, SourcePath), PortError> {
        let absolute = inputs
            .path(Path::new(&input.0))
            .ok()
            .and_then(crate::initialization_command::absolute)
            .ok_or_else(invalid)?;
        let relative = absolute
            .strip_prefix(root_path)
            .ok()
            .and_then(Path::to_str)
            .and_then(crate::drafts::path)
            .ok_or_else(invalid)?;
        Ok((absolute, relative))
    };
    let (absolute_source, source_path) = resolve(source)?;
    let (absolute_destination, destination_path) = resolve(destination)?;
    if expected.is_none() && destination_path == source_path {
        return Err(invalid());
    }
    if request_id.is_none() {
        let errors = |cause: migra_platform::PlatformError, _: &CallContext| {
            publications.error(
                crate::local_errors::native(&cause.code),
                "document.request-id",
            )
        };
        let AllocatedIdentity::Request(id) = (migra_host::identities::RandomIdentities {
            diagnostics: errors,
        })
        .allocate(call, IdentityPurpose::Request)?
        else {
            return Err(publications.error(ErrorCode::Internal, "document.request-id"));
        };
        *request_id = Some(OpaqueId(id.as_str().into()));
    }
    let request_id: RequestId =
        w::raw_core::identity(request_id.as_ref().expect("assigned")).map_err(|_| invalid())?;
    let meaning = w::codec::canonical_json(MEANING, &serde_json::json!({
        "command": command, "project": stores.project_id().as_str(), "worktree": roots.source_id().as_str(),
        "source": source_path, "out": destination_path, "expected": expected, "upgrade_revision": if expected.is_none() { 1 } else { 0 },
    })).map_err(|_| invalid())?.digest;
    let corrupt = || publications.error(ErrorCode::IntegrityFailed, "document.original-edit");
    let semantic = w::raw_core::digest(&meaning, MEANING).map_err(|_| corrupt())?;
    let operation: OperationId = StandardScalars
        .identity(request_id.as_str().into())
        .map_err(|_| corrupt())?;
    let operation = objects::address(&operation, "document-edit", roots.source_id().as_str());
    let entry = stores
        .projects
        .lookup_request(
            stores.project_id().clone(),
            request_id.clone(),
            call.clone(),
        )
        .await?;
    let (intent, reference) = if let Some(entry) = entry {
        if entry.record.meaning_digest != semantic
            || !matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == command)
        {
            return Err(publications.error(ErrorCode::Conflict, "document.request-meaning"));
        }
        let ProjectRequestState::Prepared {
            operation_id,
            closure,
            ..
        } = entry.record.state
        else {
            return Err(corrupt());
        };
        if operation_id != operation {
            return Err(corrupt());
        }
        let reference = w::semantic_json::artifact_ref(&closure).map_err(|_| corrupt())?;
        (
            read_intent(registry, stores, &reference, call, publications).await?,
            reference,
        )
    } else {
        let errors = publications.clone();
        match host.initialization_request(&request_id, move |authority, call| errors.store(authority, call)).await
            .map_err(|failure| crate::local_project_session::failure(publications, failure))? {
            migra_store::initialization::supersession::InitializationRequestObservation::NotRecorded => {}
            migra_store::initialization::supersession::InitializationRequestObservation::Recorded { .. } => {
                return Err(publications.error(ErrorCode::Conflict, "document.request-identity"));
            }
            migra_store::initialization::supersession::InitializationRequestObservation::Unresolved { .. } => {
                return Err(publications.error(ErrorCode::Unavailable, "document.request-history"));
            }
        }
        let location = absolute_source.to_str().ok_or_else(invalid)?;
        let (bytes, revision, identity) =
            super::capture(inputs, location, invocation_id).map_err(|error| {
                let code = match error.cause {
                    AdmissionCause::Input(InputIssue::Native(cause)) => {
                        crate::local_errors::native(&cause.code)
                    }
                    _ => ErrorCode::InvalidInput,
                };
                publications.error(code, "document.source-file")
            })?;
        let native_revision =
            registered_revision(roots, &source_path, &bytes, identity, call, publications)?;
        let expected_write = if let Some(expected) = expected {
            if expected != &native_revision {
                let latest = super::capture(inputs, location, invocation_id).map_err(|_| {
                    publications.error(ErrorCode::Conflict, "document.source-revision")
                })?;
                if expected != &revision || latest.1 != revision || latest.2 != identity {
                    return Err(publications.error(ErrorCode::Conflict, "document.source-revision"));
                }
            }
            w::storage::ExpectedRevision::Exact {
                revision: native_revision,
            }
        } else {
            w::storage::ExpectedRevision::Absent {}
        };
        let data = super::check(registry, &bytes, revision.clone()).map_err(|_| invalid())?;
        let formatted = super::format(&bytes, revision.clone(), &DocumentFormatMode::Return)
            .map_err(|_| invalid())?;
        let Nullable::Value(output) = formatted.content else {
            return Err(corrupt());
        };
        let intent = Intent {
            kind: DocumentEditIntentKind::Edit,
            format_revision: 1,
            project: OpaqueId(stores.project_id().as_str().into()),
            worktree: OpaqueId(roots.source_id().as_str().into()),
            meaning: meaning.clone(),
            destination: destination_path.clone(),
            expected: expected_write,
            bytes: output,
            original_revision: revision,
            semantic_digest: formatted.semantic_digest_before,
            profile: if expected.is_some() {
                formatted.formatter_profile
            } else {
                data.source_profile
            },
            authored_kind: data.kind,
            changed: formatted.changed,
        };
        let frozen = objects::freeze(
            registry,
            "migra.document_edit_intent",
            serde_json::to_value(&intent).map_err(|_| corrupt())?,
            publications,
        )?;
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
        let reservation = build_command::effect(
            stores
                .projects
                .reserve_request(ProjectRequestReserve {
                    project_id: stores.project_id().clone(),
                    record: ProjectRequestRecord {
                        request_id: request_id.clone(),
                        meaning_digest: semantic,
                        workflow: ProjectRequestWorkflow::Management {
                            command_id: StandardScalars
                                .name(command.into())
                                .expect("registered command"),
                        },
                        state: ProjectRequestState::Prepared {
                            operation_id: operation.clone(),
                            closure: w::raw_core::artifact(frozen.artifact())
                                .map_err(|_| corrupt())?,
                            compile_attempt: None,
                        },
                    },
                    ctx: call.clone(),
                })
                .await,
            publications,
            progress,
        )?;
        let ProjectRequestState::Prepared {
            closure,
            operation_id,
            ..
        } = &reservation.record.state
        else {
            return Err(corrupt());
        };
        if operation_id != &operation
            || w::semantic_json::artifact_ref(closure).map_err(|_| corrupt())? != *frozen.artifact()
        {
            return Err(publications.error(ErrorCode::Conflict, "document.original-selection"));
        }
        (intent, frozen.artifact().clone())
    };
    if intent.project.0 != stores.project_id().as_str()
        || intent.worktree.0 != roots.source_id().as_str()
        || intent.meaning != meaning
        || intent.destination != destination_path
    {
        return Err(corrupt());
    }
    let content = BlobRef {
        digest: w::codec::sha256(intent.bytes.as_bytes()),
        byte_length: UInt64Decimal(intent.bytes.len().to_string()),
    };
    let writer = stores
        .source_writes
        .as_ref()
        .ok_or_else(|| publications.error(ErrorCode::Unavailable, "document.source-writer"))?;
    let write = file_operation(&operation);
    let prior = writer
        .resolve_operation(write.clone(), call.clone())
        .await?;
    let report = if let StoreOperationObservation::Committed {
        result: StoreOperationResult::SourceWritten { report },
        ..
    } = prior
    {
        progress.replayed = true;
        report
    } else {
        upload(
            stores,
            &operation,
            &content,
            intent.bytes.as_bytes(),
            call,
            publications,
            progress,
        )
        .await?;
        let protection =
            build_command::retain(stores, &operation, &reference, call, publications, progress)
                .await?;
        build_command::effect(
            writer
                .compare_write(SourceWriteRequest {
                    operation_id: write.clone(),
                    root_locator: roots.source_id().clone(),
                    files: vec![SourceFileWrite {
                        path: intent.destination.clone(),
                        content: content.clone(),
                        expected: intent.expected.clone(),
                    }],
                    view: None,
                    runtime_pin_ids: vec![protection],
                    ctx: call.clone(),
                })
                .await,
            publications,
            progress,
        )?
    };
    let [item] = report.items.as_slice() else {
        return Err(corrupt());
    };
    if report.operation_id.0 != write.as_str()
        || item.path != intent.destination
        || item.content != content
    {
        return Err(corrupt());
    }
    let written_revision = match &item.outcome {
        SourceFileWriteOutcome::Written {
            source_revision, ..
        }
        | SourceFileWriteOutcome::Unchanged {
            source_revision, ..
        } => source_revision.clone(),
        SourceFileWriteOutcome::Rejected { error } => {
            return Err(migra_app::project_requests::restore_port_error(
                error,
                publications
                    .archive
                    .import(&error.diagnostics)
                    .map_err(|_| corrupt())?,
            ));
        }
        SourceFileWriteOutcome::Unknown { .. } => {
            progress.effect = Some(EffectStatus::Unknown);
            return Err(publications.error(ErrorCode::Unavailable, "document.original-file-write"));
        }
        SourceFileWriteOutcome::NotAttempted {} => {
            return Err(publications.error(ErrorCode::Conflict, "document.source-revision"));
        }
    };
    progress.completed = true;
    progress.effect = Some(
        if matches!(item.outcome, SourceFileWriteOutcome::Unchanged { .. }) {
            EffectStatus::None
        } else {
            EffectStatus::Complete
        },
    );
    if command == "document_format" {
        Ok(CommandData::DocumentFormat(Box::new(DocumentFormatData {
            source_revision: intent.original_revision,
            formatter_profile: intent.profile,
            changed: intent.changed,
            content: Nullable::Null,
            written_revision: Nullable::Value(written_revision),
            semantic_digest_before: intent.semantic_digest.clone(),
            semantic_digest_after: intent.semantic_digest,
        })))
    } else {
        Ok(CommandData::DocumentUpgrade(Box::new(
            DocumentUpgradeData {
                source_revision: intent.original_revision,
                source_profile: intent.profile.clone(),
                target_profile: intent.profile,
                output: Nullable::Value(FileResult {
                    path: AbsolutePath(absolute_destination.to_str().ok_or_else(invalid)?.into()),
                    blob: content,
                    kind: intent.authored_kind,
                    created: true,
                    source_ref: Nullable::Null,
                }),
                semantic_diff: vec![],
                losses: vec![],
                proposed_lock: Nullable::Null,
                original_preserved: AlwaysTrue(true),
            },
        )))
    }
}

fn file_operation(operation: &OperationId) -> OperationId {
    objects::address(operation, "document-source-write", "")
}

pub(crate) async fn show<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<RequestData, PortError> {
    let corrupt = || publications.error(ErrorCode::IntegrityFailed, "document.original-edit");
    let ProjectRequestState::Prepared {
        operation_id,
        closure,
        compile_attempt: None,
    } = &entry.record.state
    else {
        return Err(corrupt());
    };
    let reference = w::semantic_json::artifact_ref(closure).map_err(|_| corrupt())?;
    let intent = read_intent(registry, stores, &reference, call, publications).await?;
    if intent.project.0 != stores.project_id().as_str()
        || intent.worktree.0 != roots.source_id().as_str()
    {
        return Err(publications.error(ErrorCode::Denied, "document.original-worktree"));
    }
    let meaning =
        w::semantic_json::digest(&entry.record.meaning_digest, MEANING).map_err(|_| corrupt())?;
    if intent.meaning != meaning {
        return Err(corrupt());
    }
    let operation = file_operation(operation_id);
    let disposition = match stores
        .artifacts
        .resolve_operation(operation.clone(), call.clone())
        .await?
    {
        StoreOperationObservation::NotRecorded => RequestDisposition::Accepted,
        StoreOperationObservation::Unknown { .. } => RequestDisposition::Unknown,
        StoreOperationObservation::Rejected { .. } => RequestDisposition::Rejected,
        StoreOperationObservation::Committed {
            result: StoreOperationResult::SourceWritten { report },
            ..
        } => {
            let [file] = report.items.as_slice() else {
                return Err(corrupt());
            };
            if report.operation_id.0 != operation.as_str()
                || file.path != intent.destination
                || file.content.digest != w::codec::sha256(intent.bytes.as_bytes())
                || file.content.byte_length.0 != intent.bytes.len().to_string()
            {
                return Err(corrupt());
            }
            match file.outcome {
                SourceFileWriteOutcome::Written { .. }
                | SourceFileWriteOutcome::Unchanged { .. } => RequestDisposition::Committed,
                SourceFileWriteOutcome::Rejected { .. }
                | SourceFileWriteOutcome::NotAttempted {} => RequestDisposition::Rejected,
                SourceFileWriteOutcome::Unknown { .. } => RequestDisposition::Unknown,
            }
        }
        _ => return Err(corrupt()),
    };
    let observed_at = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "document.observation-clock"))?
        .utc;
    Ok(RequestData {
        request_id: OpaqueId(entry.record.request_id.as_str().into()),
        semantic_digest: meaning,
        resource_refs: vec![
            format!("project:{}", stores.project_id().as_str()),
            format!("worktree:{}", roots.worktree_id().as_str()),
        ],
        run_id: Nullable::Null,
        receipt_ref: Nullable::Null,
        disposition,
        observed_at: w::foundation::Timestamp(observed_at.as_str().into()),
        replayed: false,
    })
}

async fn read_intent<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Intent, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "document.original-edit");
    match objects::document(stores, registry, reference, call, publications).await? {
        ArtifactDocument::DocumentEditIntent(intent) => Ok(*intent),
        ArtifactDocument::Data(data) => {
            let serde_json::Value::Object(mut value) =
                serde_json::to_value(data).map_err(|_| invalid())?
            else {
                return Err(invalid());
            };
            if value.contains_key("kind") || value.contains_key("format_revision") {
                return Err(invalid());
            }
            value.insert(
                "kind".into(),
                serde_json::json!("migra.document_edit_intent"),
            );
            value.insert("format_revision".into(), serde_json::json!(1));
            serde_json::from_value(serde_json::Value::Object(value)).map_err(|_| invalid())
        }
        _ => Err(invalid()),
    }
}

fn registered_revision(
    roots: &RegisteredLocalRoots,
    path: &SourcePath,
    original: &[u8],
    identity: [u8; 32],
    call: &CallContext,
    publications: &Publications,
) -> Result<Revision, PortError> {
    let mut ctx = local_initialization::native(call);
    ctx.max_read_bytes = 1_048_576;
    let fail = |error: migra_platform::PlatformError| {
        publications.error(
            crate::local_errors::native(&error.code),
            "document.source-file",
        )
    };
    let relative = RelativePath {
        segments: path
            .segments
            .iter()
            .map(|value| NativePath::Unix {
                bytes: value.as_bytes().to_vec(),
            })
            .collect(),
    };
    let file = roots
        .source()
        .read(relative, ctx.max_read_bytes, ctx)
        .map_err(fail)?;
    let digest = file.digest().map_err(fail)?;
    let seen = file
        .observe(roots.source_id().as_str().as_bytes(), digest)
        .map_err(fail)?;
    if seen.object_identity != identity
        || crate::lock_command::digest(&digest) != w::codec::sha256(original)
    {
        return Err(publications.error(ErrorCode::Conflict, "document.source-revision"));
    }
    Ok(Revision(format!(
        "source:{}",
        &crate::lock_command::digest(&seen.revision).0[7..]
    )))
}

pub(crate) async fn upload(
    stores: &LocalManagementStore,
    operation: &OperationId,
    content: &BlobRef,
    bytes: &[u8],
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<(), PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "document.output-bytes");
    let mut upload = stores
        .artifacts
        .begin_blob(UploadBegin {
            operation_id: objects::address(operation, "document-output", ""),
            expected: w::raw_core::blob(content).map_err(|_| invalid())?,
            ctx: call.clone(),
        })
        .await?;
    let offset = upload.progress().accepted_length;
    let Some(remaining) = bytes.get(usize::try_from(offset).map_err(|_| invalid())?..) else {
        let _ = upload.abort().await;
        return Err(invalid());
    };
    if !remaining.is_empty()
        && let Err(mut error) = upload
            .append(UploadChunk {
                offset,
                bytes: remaining.to_vec(),
            })
            .await
    {
        if let MutationOutcome::Rejected { error: cleanup } = upload.abort().await {
            error.diagnostics.extend(cleanup.diagnostics);
        }
        return Err(error);
    }
    let stored = build_command::effect(upload.finish().await, publications, progress)?;
    if stored.blob != *content {
        return Err(invalid());
    }
    Ok(())
}
