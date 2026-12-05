//! Durable CLI pin updates. The original intent protects both CAS boundaries.
use crate::{
    build_artifacts as objects,
    build_command::{effect, retain},
    environment_outcome::Progress,
    initialization_command::Publications,
    local_initialization, lock_command,
};
use migra_app::{
    foundation::{CallContext, PortError},
    management::{AllocatedIdentity, IdentityPurpose, IdentitySourcePort},
    planning::{
        ProjectRequestRecord, ProjectRequestResult, ProjectRequestState, ProjectRequestWorkflow,
    },
    project_requests::ProjectRequestCodec,
    storage::{
        ProjectRecordBatch, ProjectRecordWrite, ProjectRequestEntry, ProjectRequestReserve,
        SourceViewCondition, SourceWriteRequest, StoreOperationObservation,
    },
};
use migra_contracts::{
    self as w, Nullable,
    cli::{
        LockUpdate, LockUpdateData, LockUpdateInput, LockView, MeaningChange, MeaningDiff,
        MutationDisposition, MutationResult,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, LockDocument},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    release::{ProfileRef, RuntimePinIntent, RuntimePinIntentKind},
    storage::{
        self, ProjectReadCondition, ProjectRecordKey, ResourceState, ResourceSubject,
        SourceFileWrite, SourceFileWriteOutcome, SourcePath, StoreOperationResult,
    },
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationFault, cached_release::verify_cached_release,
    local_authorization::LocalAuthorizationFault,
};
use migra_platform::{RelativePath, input::ExplicitInputs, paths::native_path};
use migra_store::management::LocalManagementStore;
use std::{io::Read, path::Path};

const WORKFLOW: &str = "lock_update";
const MEANING: &str = "migra/project_request_meaning/1/jcs-rfc8785-v1";

pub(crate) fn is_pin_update(entry: &ProjectRequestEntry) -> bool {
    matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == WORKFLOW)
}

pub(crate) async fn show<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<w::cli::RequestData, PortError> {
    use w::cli::RequestDisposition as Disposition;
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "request.lock-pin-intent");
    let meaning =
        w::semantic_json::digest(&entry.record.meaning_digest, MEANING).map_err(|_| invalid())?;
    let id = entry.record.request_id.as_str();
    let operation: c::OperationId = StandardScalars.identity(id.into()).map_err(|_| invalid())?;
    let operation = objects::address(&operation, "runtime-pin", roots.worktree_id().as_str());
    let (disposition, reference) = match &entry.record.state {
        ProjectRequestState::Prepared {
            operation_id,
            closure,
            compile_attempt: None,
        } if operation_id == &operation => (Disposition::Accepted, Some(closure)),
        ProjectRequestState::Completed { result, .. } => match result.as_ref() {
            ProjectRequestResult::Management { result } => (Disposition::Committed, Some(result)),
            _ => return Err(invalid()),
        },
        ProjectRequestState::Rejected { .. } => (Disposition::Rejected, None),
        ProjectRequestState::Unknown { .. } => (Disposition::Unknown, None),
        _ => return Err(invalid()),
    };
    let mut resources = vec![
        format!("project:{}", stores.project_id().as_str()),
        format!("operation:{}", operation.as_str()),
    ];
    let mut receipt_ref = Nullable::Null;
    if let Some(reference) = reference {
        let reference = w::semantic_json::artifact_ref(reference).map_err(|_| invalid())?;
        let ArtifactDocument::RuntimePinIntent(intent) =
            objects::document(stores, registry, &reference, call, publications).await?
        else {
            return Err(invalid());
        };
        if intent.project_id.0 != stores.project_id().as_str()
            || intent.request_id.0 != id
            || intent.worktree_id.0 != roots.worktree_id().as_str()
            || intent.meaning_digest != meaning
        {
            return Err(invalid());
        }
        resources.push(intent.replacement.digest.0.clone());
        if disposition == Disposition::Committed {
            let original = stores
                .projects
                .resolve_operation(objects::address(&operation, "pin-commit", ""), call.clone())
                .await?;
            let StoreOperationObservation::Committed {
                result: StoreOperationResult::ProjectBatchWritten { batch },
                ..
            } = original
            else {
                return Err(invalid());
            };
            original_lock_in_batch(&batch, &intent, &lock_command::worktree_key(roots))
                .ok_or_else(invalid)?;
            receipt_ref = Nullable::Value(reference);
        }
    }
    let observed = migra_host::clock::observe()
        .map_err(|_| publications.error(c::ErrorCode::Unavailable, "local.observation-clock"))?;
    Ok(w::cli::RequestData {
        request_id: w::OpaqueId(id.into()),
        semantic_digest: meaning,
        resource_refs: resources,
        run_id: Nullable::Null,
        receipt_ref,
        disposition,
        observed_at: w::foundation::Timestamp(observed.utc.as_str().into()),
        replayed: false,
    })
}

pub(crate) async fn run<E, S, P, R>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    inputs: &ExplicitInputs<R>,
    request: &LockUpdateInput,
    request_id: &mut Option<w::OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<LockUpdateData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    R: Read + Send,
{
    let crate::local_project_session::ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *command_project;
    let LockUpdate::Cli {
        version,
        cli_manifest,
    } = &request.update
    else {
        return Err(publications.error(c::ErrorCode::Unsupported, "lock.update-selection"));
    };
    let call = &context.call;
    if request_id.is_none() {
        let errors = publications.clone();
        let identities = migra_host::identities::RandomIdentities {
            diagnostics: move |failure: migra_platform::PlatformError, _: &CallContext| {
                errors.error(
                    crate::local_errors::native(&failure.code),
                    "lock.request-id",
                )
            },
        };
        let AllocatedIdentity::Request(id) = identities.allocate(call, IdentityPurpose::Request)?
        else {
            return Err(publications.error(c::ErrorCode::Internal, "lock.request-id"));
        };
        *request_id = Some(w::OpaqueId(id.as_str().into()));
    }
    let id: c::RequestId =
        w::raw_core::identity(request_id.as_ref().expect("allocated request"))
            .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "lock.request-id"))?;
    crate::environment_mutation::link(publications, &id, None, None);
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
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "lock.original-pin-update");
    let worktree = host.roots().worktree_id();
    let meaning = w::codec::canonical_json(
        MEANING,
        &serde_json::json!({
            "command": WORKFLOW, "project_id": host.project_id().as_str(),
            "worktree_id": worktree.as_str(), "body": request,
        }),
    )
    .map_err(|_| invalid())?
    .digest;
    let semantic = w::raw_core::digest(&meaning, MEANING).map_err(|_| invalid())?;
    let workflow = ProjectRequestWorkflow::Management {
        command_id: StandardScalars
            .name(WORKFLOW.into())
            .expect("registered command"),
    };
    let operation: c::OperationId = StandardScalars
        .identity(id.as_str().into())
        .map_err(|_| invalid())?;
    let operation = objects::address(&operation, "runtime-pin", worktree.as_str());
    let key = lock_command::worktree_key(host.roots());
    let existing = stores
        .projects
        .lookup_request(host.project_id().clone(), id.clone(), call.clone())
        .await?;
    let resuming = existing.is_some();
    let entry = if let Some(entry) = existing {
        if entry.record.meaning_digest != semantic || !is_pin_update(&entry) {
            return Err(publications.error(c::ErrorCode::Conflict, "lock.request-meaning"));
        }
        entry
    } else {
        let old =
            lock_command::read_lock(registry, host.roots(), stores, call, publications).await?;
        if old.record.revision != request.if_revision {
            return Err(publications.error(c::ErrorCode::Conflict, "lock.expected-revision"));
        }
        let source_revision = source_revision(host.roots(), call, &old.bytes, publications)?;
        let target = crate::version::build_identity([0; 32])
            .map_err(|_| invalid())?
            .target;
        let verified = lock_command::verify_planning_release(
            host.roots(),
            version,
            target,
            call,
            publications,
        )?;
        if let Some(locator) = cli_manifest {
            let bytes = inputs.file(Path::new(&locator.0), 1_048_576).map_err(|_| {
                publications.error(c::ErrorCode::Unavailable, "lock.explicit-manifest")
            })?;
            ProtocolCodec::new(registry)
                .verify_artifact(&verified.summary().manifest_ref, &bytes, objects::limits())
                .map_err(|_| {
                    publications.error(c::ErrorCode::IntegrityFailed, "lock.explicit-manifest")
                })?;
        }
        let identity = verified
            .runtime_identity(1)
            .map_err(|_| publications.error(c::ErrorCode::Unsupported, "lock.release-cli-api"))?;
        let runtime = identity.requirement().clone();
        let runtime_subject = ResourceSubject::RuntimeBytes {
            requirement: runtime.clone(),
        };
        if !stores
            .observe_resource(&runtime_subject, call)?
            .is_some_and(|row| {
                row.subject == runtime_subject && matches!(row.state, ResourceState::Available {})
            })
        {
            return Err(publications.error(c::ErrorCode::Unavailable, "lock.retained-runtime"));
        }
        let edit = identity
            .prepare_pin(&old.document, &old.record.revision, &request.if_revision)
            .map_err(|_| invalid())?;
        let mut replacement = edit.replacement().clone();
        crate::atomic_target::profile::enroll(
            registry,
            stores,
            &mut replacement,
            &verified.manifest().profiles,
            &operation,
            progress.reporting(call, publications),
        )
        .await?;
        let replacement = objects::freeze(
            registry,
            "migra.lock",
            serde_json::to_value(replacement).map_err(|_| invalid())?,
            publications,
        )?;
        let artifact = replacement.artifact().clone();
        if artifact != old.record.payload {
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
        }
        let prepared_at = migra_host::clock::observe()
            .map_err(|_| publications.error(c::ErrorCode::Unavailable, "lock.receipt-clock"))?
            .utc;
        let frozen = objects::freeze(
            registry,
            "migra.runtime_pin_intent",
            serde_json::to_value(RuntimePinIntent {
                kind: RuntimePinIntentKind::RuntimePinIntent,
                format_revision: 1,
                project_id: w::OpaqueId(host.project_id().as_str().into()),
                worktree_id: w::OpaqueId(worktree.as_str().into()),
                request_id: w::OpaqueId(id.as_str().into()),
                meaning_digest: meaning.clone(),
                original_lock: old.record,
                replacement: artifact,
                source_revision,
                prepared_at: w::domain::Timestamp(prepared_at.as_str().into()),
                runtime,
            })
            .map_err(|_| invalid())?,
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
        effect(
            stores
                .projects
                .reserve_request(ProjectRequestReserve {
                    project_id: host.project_id().clone(),
                    record: ProjectRequestRecord {
                        request_id: id.clone(),
                        meaning_digest: semantic,
                        workflow,
                        state: ProjectRequestState::Prepared {
                            operation_id: operation.clone(),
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
    };
    let (reference, replayed) = match &entry.record.state {
        ProjectRequestState::Prepared {
            operation_id,
            closure,
            compile_attempt: None,
        } if operation_id == &operation => (closure, false),
        ProjectRequestState::Completed { result, .. } => match result.as_ref() {
            ProjectRequestResult::Management { result } => (result, true),
            _ => return Err(invalid()),
        },
        _ => return Err(invalid()),
    };
    let reference = w::semantic_json::artifact_ref(reference).map_err(|_| invalid())?;
    let ArtifactDocument::RuntimePinIntent(intent) =
        objects::document(stores, registry, &reference, call, publications).await?
    else {
        return Err(invalid());
    };
    if intent.worktree_id.0 != worktree.as_str()
        || intent.project_id.0 != stores.project_id().as_str()
        || intent.request_id.0 != id.as_str()
        || intent.meaning_digest != meaning
        || intent.original_lock.revision != request.if_revision
    {
        return Err(invalid());
    }
    let bytes = objects::read(stores, &intent.replacement, call, publications).await?;
    let protocol = ProtocolCodec::new(registry);
    let fixed = protocol
        .verify_artifact(&intent.replacement, &bytes, objects::limits())
        .map_err(|_| invalid())?;
    let ArtifactDocument::Lock(lock) = fixed.value else {
        return Err(invalid());
    };
    let Some(pin) = &lock.cli else {
        return Err(invalid());
    };
    let profile = lock_profiles(&lock).ok_or_else(invalid)?;
    if &pin.version != version
        || pin.release_manifest_ref.digest != intent.runtime.release_manifest.digest
    {
        return Err(invalid());
    }
    let references = protocol
        .artifact_references(&intent.replacement, &bytes, objects::limits())
        .map_err(|_| invalid())?;
    let dependencies = references
        .iter()
        .filter_map(|subject| match subject {
            ResourceSubject::Artifact { artifact } => Some(artifact.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let commit = objects::address(&operation, "pin-commit", "");
    let unchanged = intent.original_lock.payload == intent.replacement;
    let change = if unchanged {
        None
    } else {
        let ArtifactDocument::Lock(original) = objects::document(
            stores,
            registry,
            &intent.original_lock.payload,
            call,
            publications,
        )
        .await?
        else {
            return Err(invalid());
        };
        Some(if original.cli.is_some() {
            MeaningChange::Replaced
        } else {
            MeaningChange::Added
        })
    };
    let record = if replayed {
        let observation = stores
            .projects
            .resolve_operation(commit.clone(), call.clone())
            .await?;
        let StoreOperationObservation::Committed {
            result: StoreOperationResult::ProjectBatchWritten { batch },
            ..
        } = observation
        else {
            return Err(invalid());
        };
        original_lock_in_batch(&batch, &intent, &key).ok_or_else(invalid)?
    } else {
        if resuming {
            let target = crate::version::build_identity([0; 32])
                .map_err(|_| invalid())?
                .target;
            let verified = verify_cached_release(host.roots().state(), version, target, call)
                .map_err(|error| lock_command::cache_failure(publications, &error))?;
            let runtime = verified.runtime_identity(1).map_err(|_| invalid())?;
            if runtime.requirement() != &intent.runtime || runtime.verify_lock(&lock).is_err() {
                return Err(publications.error(c::ErrorCode::Conflict, "lock.original-runtime"));
            }
        }
        host.authorize()
            .await
            .map_err(|error| crate::local_project_session::failure(publications, error))?;
        let protection =
            retain(stores, &operation, &reference, call, publications, progress).await?;
        let guard = w::raw_core::revision(&intent.original_lock.revision).map_err(|_| invalid())?;
        if !unchanged {
            write_file(
                stores,
                host.roots(),
                &operation,
                &intent,
                &bytes,
                protection.clone(),
                progress.reporting(call, publications),
            )
            .await?;
        }
        let receipt_key = ProjectRecordKey::RequestReceipt {
            id: w::OpaqueId(id.as_str().into()),
        };
        let receipt = receipt_document(
            registry,
            &entry,
            &reference,
            &intent.prepared_at,
            publications,
        )?;
        objects::publish(
            stores,
            registry,
            &operation,
            &receipt,
            call,
            publications,
            progress,
        )
        .await?;
        let receipt_pin = retain(
            stores,
            &operation,
            receipt.artifact(),
            call,
            publications,
            progress,
        )
        .await?;
        let receipt_refs = protocol
            .artifact_references(receipt.artifact(), receipt.bytes(), objects::limits())
            .map_err(|_| invalid())?;
        let writes = vec![
            ProjectRecordWrite {
                operation_id: commit.clone(),
                project_id: stores.project_id().clone(),
                key: key.clone(),
                schema: w::raw_core::schema(&fixed.contract).map_err(|_| invalid())?,
                payload: w::raw_core::artifact(&intent.replacement).map_err(|_| invalid())?,
                references: references.clone(),
                expected: if intent.original_lock.key == key {
                    c::ExpectedRevision::Exact { revision: guard }
                } else {
                    c::ExpectedRevision::Absent
                },
                runtime_pin_ids: vec![protection],
                ctx: call.clone(),
            },
            ProjectRecordWrite {
                operation_id: commit.clone(),
                project_id: stores.project_id().clone(),
                key: receipt_key,
                schema: w::raw_core::schema(receipt.schema()).map_err(|_| invalid())?,
                payload: w::raw_core::artifact(receipt.artifact()).map_err(|_| invalid())?,
                references: receipt_refs,
                expected: c::ExpectedRevision::Exact {
                    revision: entry.revision.clone(),
                },
                runtime_pin_ids: vec![receipt_pin],
                ctx: call.clone(),
            },
        ];
        host.authorize()
            .await
            .map_err(|error| crate::local_project_session::failure(publications, error))?;
        let batch = effect(
            stores
                .projects
                .compare_batch(ProjectRecordBatch {
                    operation_id: commit,
                    project_id: stores.project_id().clone(),
                    expected_generation: None,
                    writes,
                    read_conditions: vec![ProjectReadCondition {
                        key: intent.original_lock.key.clone(),
                        expected: storage::ExpectedRevision::Exact {
                            revision: intent.original_lock.revision.clone(),
                        },
                    }],
                    ctx: call.clone(),
                })
                .await,
            publications,
            progress,
        )?;
        progress.effect = Some(w::EffectStatus::Unknown);
        original_lock_in_batch(&batch, &intent, &key).ok_or_else(invalid)?
    };
    let view = view(&lock, &record, profile, dependencies.clone());
    progress.completed = true;
    progress.replayed = replayed;
    progress.effect = Some(if replayed {
        w::EffectStatus::None
    } else {
        w::EffectStatus::Complete
    });
    Ok(LockUpdateData {
        mutation: MutationResult {
            resource: Nullable::Value(view),
            revision: Nullable::Value(record.revision),
            disposition: if unchanged {
                MutationDisposition::Unchanged
            } else {
                MutationDisposition::Committed
            },
            replayed,
            receipt_ref: Nullable::Value(reference),
            recovery: Nullable::Null,
        },
        diff: change
            .into_iter()
            .map(|change| MeaningDiff {
                path: "/cli".into(),
                change,
                before_ref: Nullable::Value(intent.original_lock.payload.clone()),
                after_ref: Nullable::Value(intent.replacement.clone()),
                explanation: "CLI release pin updated.".into(),
            })
            .collect(),
        preserved_closure: dependencies,
        pending_pins: vec![],
    })
}

fn source_revision(
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    call: &CallContext,
    expected: &[u8],
    publications: &Publications,
) -> Result<w::Revision, PortError> {
    let mut native = local_initialization::native(call);
    native.max_read_bytes = 1_048_576;
    native.max_write_bytes = 0;
    let native_error = |cause: migra_platform::PlatformError| {
        publications.error(
            crate::local_errors::native(&cause.code),
            "lock.worktree-file",
        )
    };
    let file = roots
        .source()
        .read(
            RelativePath {
                segments: vec![native_path("migra.lock.json".as_ref())],
            },
            native.max_read_bytes,
            native,
        )
        .map_err(native_error)?;
    let observed = file.digest().map_err(native_error)?;
    if lock_command::digest(&observed) != w::codec::sha256(expected) {
        return Err(publications.error(c::ErrorCode::Conflict, "lock.worktree-file"));
    }
    let revision = file
        .observe(roots.source_id().as_str().as_bytes(), observed)
        .map_err(native_error)?
        .revision;
    Ok(w::Revision(format!(
        "source:{}",
        &lock_command::digest(&revision).0[7..]
    )))
}

async fn write_file(
    stores: &LocalManagementStore,
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    operation: &c::OperationId,
    intent: &RuntimePinIntent,
    bytes: &[u8],
    protection: c::PinId,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<(), PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let writer = stores
        .source_writes
        .as_ref()
        .ok_or_else(|| publications.error(c::ErrorCode::Unavailable, "lock.source-writer"))?;
    let path = SourcePath {
        segments: vec!["migra.lock.json".into()],
    };
    let content = w::BlobRef {
        digest: w::codec::sha256(bytes),
        byte_length: intent.replacement.byte_length.clone(),
    };
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "lock.source-receipt");
    let source_operation = objects::address(operation, "pin-file", "");
    let report = effect(
        writer
            .compare_write(SourceWriteRequest {
                operation_id: source_operation.clone(),
                root_locator: roots.source_id().clone(),
                files: vec![SourceFileWrite {
                    path: path.clone(),
                    content: content.clone(),
                    expected: storage::ExpectedRevision::Exact {
                        revision: intent.source_revision.clone(),
                    },
                }],
                view: Some(SourceViewCondition {
                    project_id: stores.project_id().clone(),
                    key: intent.original_lock.key.clone(),
                    expected: c::ExpectedRevision::Exact {
                        revision: w::raw_core::revision(&intent.original_lock.revision)
                            .map_err(|_| invalid())?,
                    },
                }),
                runtime_pin_ids: vec![protection],
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )?;
    let [item] = report.items.as_slice() else {
        return Err(invalid());
    };
    if report.operation_id.0 != source_operation.as_str()
        || item.path != path
        || item.content != content
    {
        return Err(invalid());
    }
    match &item.outcome {
        SourceFileWriteOutcome::Written { .. } | SourceFileWriteOutcome::Unchanged { .. } => Ok(()),
        SourceFileWriteOutcome::Unknown { .. } => {
            progress.effect = Some(w::EffectStatus::Unknown);
            Err(publications.error(c::ErrorCode::Unavailable, "lock.original-source-write"))
        }
        SourceFileWriteOutcome::Rejected { error } => {
            let mut imported = publications.error(c::ErrorCode::Conflict, "lock.source-write");
            if let Ok(diagnostics) = publications.archive.import(&error.diagnostics) {
                imported.diagnostics = diagnostics;
            }
            Err(imported)
        }
        SourceFileWriteOutcome::NotAttempted {} => {
            Err(publications.error(c::ErrorCode::Conflict, "lock.source-write"))
        }
    }
}

fn receipt_document<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    original: &ProjectRequestEntry,
    intent: &w::ArtifactRef,
    prepared_at: &w::domain::Timestamp,
    publications: &Publications,
) -> Result<migra_contracts::protocol::FrozenProtocolArtifact, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "lock.update-receipt");
    let record = ProjectRequestRecord {
        request_id: original.record.request_id.clone(),
        meaning_digest: original.record.meaning_digest.clone(),
        workflow: ProjectRequestWorkflow::Management {
            command_id: StandardScalars
                .name(WORKFLOW.into())
                .expect("registered command"),
        },
        state: ProjectRequestState::Completed {
            result: Box::new(ProjectRequestResult::Management {
                result: w::raw_core::artifact(intent).map_err(|_| invalid())?,
            }),
            observed_at: StandardScalars
                .timestamp(prepared_at.0.clone())
                .map_err(|_| invalid())?,
        },
    };
    let codec = ProjectRequestCodec::new(
        StandardScalars.name(MEANING.into()).expect("fixed meaning"),
        StandardScalars
            .name("migra/coverage/1/jcs-rfc8785-v1".into())
            .expect("fixed coverage"),
    );
    let encoded = codec
        .encode(&record, &|diagnostics| {
            if diagnostics.is_empty() {
                Ok(vec![])
            } else {
                Err(w::semantic_json::SemanticBridgeError::Unrepresentable)
            }
        })
        .map_err(|_| invalid())?;
    objects::freeze(
        registry,
        "migra.project_request",
        serde_json::to_value(encoded).map_err(|_| invalid())?,
        publications,
    )
}

fn original_lock_in_batch(
    batch: &storage::ProjectBatchResult,
    intent: &RuntimePinIntent,
    key: &ProjectRecordKey,
) -> Option<storage::ProjectRecord> {
    batch
        .records
        .iter()
        .find(|record| &record.key == key && record.payload == intent.replacement)
        .cloned()
}

fn lock_profiles(lock: &LockDocument) -> Option<(ProfileRef, ProfileRef)> {
    let normalizer = &lock.project_config.normalizer_ref;
    let mut defaults = normalizer
        .assets
        .iter()
        .filter(|entry| entry.name.0 == "normalization.defaults");
    let first = defaults.next().map(|entry| &entry.artifact);
    if defaults.next().is_some() {
        return None;
    }
    let defaults = first.or_else(|| {
        lock.document_profiles
            .iter()
            .find(|profile| {
                profile.kind == w::domain::DocumentKind::Project
                    && profile.normalizer == *normalizer
                    && profile.schema == lock.project_config.schema_ref
            })
            .map(|profile| &profile.defaults)
    })?;
    Some((
        ProfileRef {
            id: w::OpaqueId(normalizer.id.0.clone()),
            revision: normalizer.manifest.format_revision,
            digest: normalizer.manifest.digest.clone(),
        },
        ProfileRef {
            id: w::OpaqueId("normalization.defaults".into()),
            revision: defaults.format_revision,
            digest: defaults.digest.clone(),
        },
    ))
}

fn view(
    lock: &LockDocument,
    record: &storage::ProjectRecord,
    profiles: (ProfileRef, ProfileRef),
    dependencies: Vec<w::ArtifactRef>,
) -> LockView {
    LockView {
        r#ref: record.payload.clone(),
        revision: record.revision.clone(),
        project_config_schema: lock.project_config.schema_ref.clone(),
        normalizer: profiles.0,
        defaults: profiles.1,
        cli: lock.cli.clone().map_or(Nullable::Null, Nullable::Value),
        dependencies,
    }
}
