//! Multi-file source writes preserve original beforeimages, prepare every new
//! file before mutation, and retain per-file observations for original recovery.
use crate::{
    blobs::LocalBlobs,
    borrows::ActiveBorrow,
    bridge,
    catalog::{self, CatalogChanges, CatalogSession},
    diagnostics::*,
    errors::SourceValidationError,
    snapshots::SourceRootBinding,
};
use migra_app::{
    foundation::*,
    storage::{
        BlobReadRequest, ReadRange, SourceSnapshotPort, SourceSnapshotRequest, SourceWritePort,
        SourceWriteRequest, StoreOperationObservation,
    },
};
use migra_catalog::CatalogView;
use migra_contracts::{self as wire, codec, storage::*, storage_codec};
use migra_core::{self as core, ScalarSemantics, StandardScalars};
use migra_platform::{
    local::{
        self,
        source::{SourceDirectory, SourceExpected, SourcePublishRequest, SourceWriterGuard},
    },
    paths::native_path,
    *,
};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

const DOMAIN: &str = "migra/source-write/1/jcs-rfc8785-v1";
pub struct SourceWrites<V, P, E: StoreDiagnostics, T> {
    blobs: Arc<LocalBlobs<V, E>>,
    project: Arc<CatalogSession<P>>,
    snapshots: Arc<T>,
    roots: BTreeMap<core::SourceRootId, SourceRootBinding>,
}
fn limit(call: &CallContext, key: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == key)
        .map(|(_, value)| *value)
        .unwrap_or(0)
}
fn digest(bytes: &[u8; 32]) -> wire::Digest {
    wire::Digest(format!(
        "sha256:{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}
fn raw(value: &wire::Digest) -> Option<[u8; 32]> {
    if value.0.len() != 71
        || !value.0.starts_with("sha256:")
        || !value.0[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value.0[7 + i * 2..9 + i * 2], 16).ok()?;
    }
    Some(bytes)
}
fn source_revision(value: &[u8; 32]) -> wire::Revision {
    wire::Revision(format!("source:{}", &digest(value).0[7..]))
}
fn native_revision(value: &wire::Revision) -> Option<[u8; 32]> {
    raw(&wire::Digest(format!(
        "sha256:{}",
        value.0.strip_prefix("source:")?
    )))
}
fn relative(path: &SourcePath) -> RelativePath {
    RelativePath {
        segments: path
            .segments
            .iter()
            .map(|segment| native_path(segment.as_ref()))
            .collect(),
    }
}
fn native(operation: &core::OperationId, call: &CallContext) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(operation.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns: call.deadline.map(|deadline| {
            local::monotonic_ns().saturating_add(
                u64::try_from(
                    deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_nanos(),
                )
                .unwrap_or(u64::MAX),
            )
        }),
        max_read_bytes: limit(call, "source.read_bytes"),
        max_write_bytes: limit(call, "source.write_bytes"),
        max_entries: limit(call, "source.path_segments"),
        max_processes: 0,
    }
}
fn phase(path: &SourcePath) -> String {
    format!(
        "file:{}",
        &codec::canonical_json(
            "migra/source-write-path/1/jcs-rfc8785-v1",
            &serde_json::json!(path)
        )
        .expect("typed path")
        .digest
        .0[7..]
    )
}
struct Prepared {
    file: SourceFileWrite,
    operation: core::OperationId,
    preparation: SourceFilePreparation,
    stage: Option<local::StagedFile>,
    previous: bool,
}
impl<
    V: CatalogView + Send + 'static,
    P: CatalogView + Send + 'static,
    E: StoreDiagnostics + 'static,
    T: SourceSnapshotPort,
> SourceWrites<V, P, E, T>
{
    fn finish(
        &self,
        request: &SourceWriteRequest,
        items: Vec<SourceWriteItem>,
        leases: &[ActiveBorrow],
        meaning: &wire::Digest,
    ) -> MutationOutcome<SourceWriteReport> {
        let observed_view_revision = items
            .iter()
            .any(|item| {
                matches!(
                    item.outcome,
                    SourceFileWriteOutcome::Written { .. }
                        | SourceFileWriteOutcome::Unchanged { .. }
                )
            })
            .then(|| {
                request.view.as_ref().and_then(|view| match &view.expected {
                    core::ExpectedRevision::Exact { revision } => {
                        Some(wire::Revision(revision.as_str().into()))
                    }
                    _ => None,
                })
            })
            .flatten();
        let result = self.blobs.coordinator.run(
            request.operation_id.clone(),
            CatalogChanges {
                pins: leases
                    .iter()
                    .map(|lease| lease.release(&request.operation_id))
                    .collect(),
                request_digest: Some(meaning.clone()),
                store_result: Some(CatalogResultTemplate::Fixed {
                    result: Box::new(StoreOperationResult::SourceWritten {
                        report: SourceWriteReport {
                            operation_id: wire::OpaqueId(request.operation_id.as_str().into()),
                            items,
                            observed_view_revision,
                        },
                    }),
                }),
                ..Default::default()
            },
            &request.ctx,
            |result| match result {
                StoreOperationResult::SourceWritten { report } => Some(report),
                _ => None,
            },
        );
        match result {
            MutationOutcome::Rejected { .. } => self.blobs.coordinator.unknown_with_domain(
                request.operation_id.clone(),
                meaning,
                DOMAIN,
            ),
            outcome => outcome,
        }
    }
    async fn write(&self, mut request: SourceWriteRequest) -> MutationOutcome<SourceWriteReport> {
        let call = &request.ctx;
        let operation = &request.operation_id;
        let reject = |reason| MutationOutcome::Rejected {
            error: self.invalid(reason, operation, call),
        };
        request
            .files
            .sort_by(|a, b| a.path.segments.cmp(&b.path.segments));
        request.runtime_pin_ids.sort();
        if request.files.len() as u64 > limit(call, "source.entries")
            || request.runtime_pin_ids.len() as u64 > limit(call, "store.entries")
            || request
                .runtime_pin_ids
                .windows(2)
                .any(|pair| pair[0] == pair[1])
        {
            return reject(SourceValidationError::BudgetExceeded);
        }
        let mut total = 0u64;
        for (index, file) in request.files.iter().enumerate() {
            if storage_codec::validate_source_file_write(&serde_json::json!(file)).is_err()
                || file.path.segments.len() as u64 > limit(call, "source.path_segments")
                || raw(&file.content.digest).is_none()
            {
                return reject(SourceValidationError::InvalidPath);
            }
            if index > 0 && request.files[index - 1].path == file.path {
                return reject(SourceValidationError::DuplicatePath {
                    path: file.path.clone(),
                });
            }
            if matches!(&file.expected,ExpectedRevision::Exact{revision}if native_revision(revision).is_none())
            {
                return reject(SourceValidationError::InvalidRequest);
            }
            total = match file
                .content
                .byte_length
                .0
                .parse::<u64>()
                .ok()
                .and_then(|length| total.checked_add(length))
            {
                Some(total) => total,
                None => return reject(SourceValidationError::BudgetExceeded),
            };
        }
        if total > limit(call, "source.write_bytes") {
            return reject(SourceValidationError::BudgetExceeded);
        }
        let view = request.view.as_ref().map(|view| SourceViewCondition {
            project_id: wire::OpaqueId(view.project_id.as_str().into()),
            key: view.key.clone(),
            expected: bridge::expected(view.expected.clone()),
        });
        // Versions of Migra name the pins of one request differently. The write
        // stays the same, so it keeps the names it began with.
        let ids = match self.document(operation, "intent", call) {
            Ok(Some(StorageRequestDocument::SourceWrite {
                runtime_pin_ids, ..
            })) => runtime_pin_ids,
            _ => request
                .runtime_pin_ids
                .iter()
                .map(|id| wire::OpaqueId(id.as_str().into()))
                .collect::<Vec<_>>(),
        };
        let meaning=codec::canonical_json(DOMAIN,&serde_json::json!({"root":request.root_locator.as_str(),"files":request.files,"view":view,"pins":ids})).expect("typed source request").digest;
        let unknown = || {
            self.blobs
                .coordinator
                .unknown_with_domain(operation.clone(), &meaning, DOMAIN)
        };
        let _operation_guard = match self.blobs.bytes.lock_operation(operation, call) {
            Ok(guard) => guard,
            Err(_) => return unknown(),
        };
        let original = match self.document(operation, "intent", call) {
            Ok(Some(document @ StorageRequestDocument::SourceWrite { .. })) => document,
            Ok(Some(_)) => {
                return MutationOutcome::Rejected {
                    error: self.blobs.coordinator.invalid(
                        CatalogErrorCode::Conflict,
                        "The operation belongs to another storage workflow.",
                        Some(operation.clone()),
                        call,
                    ),
                };
            }
            Ok(None) => {
                let Some(binding) = self.roots.get(&request.root_locator) else {
                    return reject(SourceValidationError::SnapshotRootMismatch);
                };
                let document = StorageRequestDocument::SourceWrite {
                    operation_id: wire::OpaqueId(operation.as_str().into()),
                    project_id: wire::OpaqueId(binding.project_id.as_str().into()),
                    worktree_id: wire::OpaqueId(binding.worktree_id.as_str().into()),
                    root_locator: wire::OpaqueId(request.root_locator.as_str().into()),
                    root_identity: digest(&binding.directory.root_identity()),
                    before_limit: wire::UInt64Decimal(
                        limit(call, "source.read_bytes").max(1).to_string(),
                    ),
                    files: request.files.clone(),
                    view: view.clone(),
                    runtime_pin_ids: ids.clone(),
                };
                if let Err(error) = self.blobs.coordinator.reserve_document(
                    operation,
                    meaning.clone(),
                    document.clone(),
                    call,
                ) {
                    return MutationOutcome::Rejected { error };
                }
                document
            }
            _ => return unknown(),
        };
        let StorageRequestDocument::SourceWrite {
            operation_id,
            project_id,
            worktree_id,
            root_locator,
            root_identity,
            before_limit,
            files,
            view: original_view,
            runtime_pin_ids,
        } = &original
        else {
            unreachable!("selected source intent")
        };
        if operation_id.0 != operation.as_str()
            || root_locator.0 != request.root_locator.as_str()
            || files != &request.files
            || original_view != &view
            || runtime_pin_ids != &ids
        {
            return MutationOutcome::Rejected {
                error: self.blobs.coordinator.invalid(
                    CatalogErrorCode::Conflict,
                    "The operation belongs to different source writes.",
                    Some(operation.clone()),
                    call,
                ),
            };
        }
        if !matches!(self.project.scope(),CatalogViewKind::Project{project_id:bound}if bound==project_id)
            || view
                .as_ref()
                .is_some_and(|view| view.project_id != *project_id)
        {
            return reject(SourceValidationError::SnapshotRootMismatch);
        }
        match self.blobs.coordinator.lookup(operation.clone(), call) {
            Ok(CatalogOperationObservation::Committed { commit, .. }) => {
                if let (Some(StoreOperationResult::SourceWritten { report }), Ok(revision)) = (
                    commit.store_result.map(|result| *result),
                    StandardScalars.revision(commit.generation.0),
                ) {
                    return MutationOutcome::Unchanged {
                        value: report,
                        revision,
                    };
                }
                return unknown();
            }
            Ok(CatalogOperationObservation::NotRecorded {}) => {}
            _ => return unknown(),
        }
        let mut items = match self.observations(operation, files, call) {
            Ok(items) => items,
            Err(_) => return unknown(),
        };
        let mut leases = Vec::new();
        let mut unique = HashSet::new();
        for file in files {
            let subject = ResourceSubject::Blob {
                blob: file.content.clone(),
            };
            let identity = storage_codec::resource_identity(&subject).expect("typed blob subject");
            if !unique.insert(identity.bytes) {
                continue;
            }
            match ActiveBorrow::acquire(
                &self.blobs.coordinator,
                operation,
                &format!("input:{}", &identity.digest.0[7..]),
                subject,
                call,
            ) {
                Ok(lease) => leases.push(lease),
                Err(_) => return unknown(),
            }
        }
        let mut previous_wave = true;
        for file in files {
            match self.document(
                &bridge::child(operation, &phase(&file.path)),
                "prepared",
                call,
            ) {
                Ok(Some(StorageRequestDocument::SourceFilePrepared { .. })) => {}
                Ok(None) => previous_wave = false,
                _ => return unknown(),
            }
        }
        let has_rejection = items
            .iter()
            .any(|item| matches!(item.outcome, SourceFileWriteOutcome::Rejected { .. }));
        if has_rejection {
            for (index, file) in files.iter().enumerate() {
                if !matches!(
                    items[index].outcome,
                    SourceFileWriteOutcome::NotAttempted {}
                ) {
                    continue;
                }
                let child = bridge::child(operation, &phase(&file.path));
                match self.document(&child, "observed", call) {
                    Ok(Some(_)) => {}
                    Ok(None) if !previous_wave => {
                        if !self.freeze(
                            &child,
                            "observed",
                            StorageRequestDocument::SourceFileObserved {
                                operation_id: wire::OpaqueId(child.as_str().into()),
                                item: items[index].clone(),
                            },
                            &meaning,
                            call,
                        ) {
                            return unknown();
                        }
                    }
                    _ => return unknown(),
                }
            }
            return self.finish(&request, items, &leases, &meaning);
        }
        if items.iter().all(|item| {
            matches!(
                item.outcome,
                SourceFileWriteOutcome::Written { .. } | SourceFileWriteOutcome::Unchanged { .. }
            )
        }) {
            return self.finish(&request, items, &leases, &meaning);
        }
        let Some(binding) = self.roots.get(&request.root_locator) else {
            return unknown();
        };
        if digest(&binding.directory.root_identity()) != *root_identity
            || binding.project_id.as_str() != project_id.0
            || binding.worktree_id.as_str() != worktree_id.0
        {
            return unknown();
        }
        if view
            .as_ref()
            .is_some_and(|view| view.project_id.0 != project_id.0)
        {
            return reject(SourceValidationError::SnapshotRootMismatch);
        }
        let exact = files
            .iter()
            .filter(|file| matches!(file.expected, ExpectedRevision::Exact { .. }))
            .map(|file| SourceEntryRequest {
                path: file.path.clone(),
                role: SourceRole::NativeAsset,
                expected_digest: None,
                max_bytes: before_limit.clone(),
            })
            .collect::<Vec<_>>();
        let before = if exact.is_empty() {
            None
        } else {
            let captured = match self
                .snapshots
                .capture(SourceSnapshotRequest {
                    operation_id: bridge::child(operation, "before"),
                    project_id: binding.project_id.clone(),
                    worktree_id: binding.worktree_id.clone(),
                    root_locator: request.root_locator.clone(),
                    entries: exact,
                    ctx: call.clone(),
                })
                .await
            {
                MutationOutcome::Committed { value, .. }
                | MutationOutcome::Unchanged { value, .. } => value,
                _ => return unknown(),
            };
            if captured.source_root.0 != request.root_locator.as_str() {
                return unknown();
            }
            // The backup borrow remains active after the source-write result;
            // later adoption/retention policy owns ending that obligation.
            if ActiveBorrow::acquire(
                &self.blobs.coordinator,
                operation,
                "backup",
                ResourceSubject::Artifact {
                    artifact: captured.manifest.clone(),
                },
                call,
            )
            .is_err()
            {
                return unknown();
            }
            Some(captured)
        };
        let guard = match self
            .blobs
            .bytes
            .source_writer(&binding.directory, operation, call)
        {
            Ok(guard) => guard,
            Err(_) => return unknown(),
        };
        let mut prepared = Vec::new();
        for (index, file) in files.iter().enumerate() {
            if !matches!(
                items[index].outcome,
                SourceFileWriteOutcome::NotAttempted {}
            ) {
                continue;
            }
            let child = bridge::child(operation, &phase(&file.path));
            match self
                .prepare(
                    file,
                    child.clone(),
                    (&request.root_locator, binding),
                    before
                        .as_ref()
                        .map(|before| before.entries.as_slice())
                        .unwrap_or(&[]),
                    &meaning,
                    call,
                )
                .await
            {
                Ok(mut value) => {
                    value.previous = previous_wave;
                    prepared.push((index, value))
                }
                Err(error) => {
                    if previous_wave {
                        return unknown();
                    }
                    let Ok(error) = self.blobs.coordinator.diagnostics.export(&error, call) else {
                        return unknown();
                    };
                    let item = SourceWriteItem {
                        path: file.path.clone(),
                        content: file.content.clone(),
                        outcome: SourceFileWriteOutcome::Rejected { error },
                    };
                    if !self.freeze(
                        &child,
                        "observed",
                        StorageRequestDocument::SourceFileObserved {
                            operation_id: wire::OpaqueId(child.as_str().into()),
                            item: item.clone(),
                        },
                        &meaning,
                        call,
                    ) {
                        return unknown();
                    }
                    items[index] = item;
                    for (skip_index, skip) in files.iter().enumerate() {
                        if !matches!(
                            items[skip_index].outcome,
                            SourceFileWriteOutcome::NotAttempted {}
                        ) {
                            continue;
                        }
                        let skipped = bridge::child(operation, &phase(&skip.path));
                        if !self.freeze(
                            &skipped,
                            "observed",
                            StorageRequestDocument::SourceFileObserved {
                                operation_id: wire::OpaqueId(skipped.as_str().into()),
                                item: items[skip_index].clone(),
                            },
                            &meaning,
                            call,
                        ) {
                            return unknown();
                        }
                    }
                    return self.finish(&request, items, &leases, &meaning);
                }
            }
        }
        let mut checks = match self.caller_pins(&ids, operation, call) {
            Ok(checks) => checks,
            Err(_) => return unknown(),
        };
        checks.extend(leases.iter().map(|lease| CatalogReadCondition {
            key: CatalogKey::Pin {
                id: lease.pin.id.clone(),
            },
            expected: ExpectedRevision::Exact {
                revision: lease.pin.revision.clone(),
            },
        }));
        let backup = before.as_ref().map(|before| &before.manifest);
        let project_checks = view
            .as_ref()
            .map(|view| {
                vec![CatalogReadCondition {
                    key: CatalogKey::Project {
                        key: view.key.clone(),
                    },
                    expected: view.expected.clone(),
                }]
            })
            .unwrap_or_default();
        // Native writes use only prepared bytes while the runtime/project
        // conditions are held. No catalog I/O occurs inside the dependent action.
        let applied = self.blobs.coordinator.catalog.with_fence(checks, call, || {
            self.project.with_fence(project_checks, call, || {
                let mut results = Vec::new();
                for (index, file) in &mut prepared {
                    let item = self.apply(
                        file,
                        &binding.directory,
                        &request.root_locator,
                        &guard,
                        backup,
                        call,
                    );
                    let stop = !matches!(
                        item.outcome,
                        SourceFileWriteOutcome::Written { .. }
                            | SourceFileWriteOutcome::Unchanged { .. }
                    );
                    results.push((*index, item));
                    if stop {
                        break;
                    }
                }
                results
            })
        });
        let results = match applied {
            Ok((Ok((results, _)), _)) => results,
            _ => return unknown(),
        };
        let mut uncertain = false;
        for (index, item) in results {
            if matches!(item.outcome, SourceFileWriteOutcome::Unknown { .. }) {
                uncertain = true;
                continue;
            }
            let child = bridge::child(operation, &phase(&item.path));
            if !self.freeze(
                &child,
                "observed",
                StorageRequestDocument::SourceFileObserved {
                    operation_id: wire::OpaqueId(child.as_str().into()),
                    item: item.clone(),
                },
                &meaning,
                call,
            ) {
                uncertain = true;
                continue;
            }
            items[index] = item;
        }
        if uncertain {
            return unknown();
        }
        if items
            .iter()
            .any(|item| matches!(item.outcome, SourceFileWriteOutcome::Rejected { .. }))
        {
            for (index, file) in files.iter().enumerate() {
                if matches!(
                    items[index].outcome,
                    SourceFileWriteOutcome::NotAttempted {}
                ) {
                    let child = bridge::child(operation, &phase(&file.path));
                    if !self.freeze(
                        &child,
                        "observed",
                        StorageRequestDocument::SourceFileObserved {
                            operation_id: wire::OpaqueId(child.as_str().into()),
                            item: items[index].clone(),
                        },
                        &meaning,
                        call,
                    ) {
                        return unknown();
                    }
                }
            }
        }
        self.finish(&request, items, &leases, &meaning)
    }
    pub fn new(
        blobs: Arc<LocalBlobs<V, E>>,
        project: Arc<CatalogSession<P>>,
        snapshots: Arc<T>,
        roots: impl IntoIterator<Item = (core::SourceRootId, SourceRootBinding)>,
    ) -> Result<Self, CatalogError> {
        let CatalogViewKind::Project { project_id } = project.scope() else {
            return Err(catalog::failure(
                CatalogErrorCode::Invalid,
                "Source writes require the opened project view.",
            ));
        };
        let mut selected = BTreeMap::new();
        for (id, root) in roots {
            if root.project_id.as_str() != project_id.0 || selected.insert(id, root).is_some() {
                return Err(catalog::failure(
                    CatalogErrorCode::Invalid,
                    "Source roots must be unique and belong to this project.",
                ));
            }
        }
        Ok(Self {
            blobs,
            project,
            snapshots,
            roots: selected,
        })
    }
    fn invalid(
        &self,
        reason: SourceValidationError,
        operation: &core::OperationId,
        call: &CallContext,
    ) -> PortError {
        self.blobs
            .coordinator
            .diagnostics
            .issue(StoreDiagnosticRequest {
                source: StoreFailureSource::SourceValidation(reason),
                scope: StoreDiagnosticScope::SourceWrite,
                phase: core::Phase::Materialization,
                operation_id: Some(operation.clone()),
                subject: None,
                call: call.clone(),
            })
    }
    fn native_error(
        &self,
        error: PlatformError,
        operation: &core::OperationId,
        call: &CallContext,
    ) -> PortError {
        self.blobs
            .coordinator
            .diagnostics
            .issue(StoreDiagnosticRequest {
                source: StoreFailureSource::Native(error),
                scope: StoreDiagnosticScope::SourceWrite,
                phase: core::Phase::Materialization,
                operation_id: Some(operation.clone()),
                subject: None,
                call: call.clone(),
            })
    }
    fn document(
        &self,
        operation: &core::OperationId,
        stage: &str,
        call: &CallContext,
    ) -> Result<Option<StorageRequestDocument>, PortError> {
        match self
            .blobs
            .coordinator
            .lookup(bridge::child(operation, stage), call)?
        {
            CatalogOperationObservation::NotRecorded {} => Ok(None),
            CatalogOperationObservation::Committed { commit, .. } => {
                match commit.store_result.map(|result| *result) {
                    Some(StoreOperationResult::RequestReserved { request }) => Ok(Some(*request)),
                    _ => Err(self.invalid(
                        SourceValidationError::PreparedManifestMismatch,
                        operation,
                        call,
                    )),
                }
            }
            _ => Err(self.blobs.coordinator.invalid(
                CatalogErrorCode::StorageUnavailable,
                "The original source phase requires reconciliation.",
                Some(operation.clone()),
                call,
            )),
        }
    }
    fn freeze(
        &self,
        operation: &core::OperationId,
        stage: &str,
        document: StorageRequestDocument,
        meaning: &wire::Digest,
        call: &CallContext,
    ) -> bool {
        matches!(
            self.blobs.coordinator.catalog.execute(
                bridge::child(operation, stage),
                CatalogChanges {
                    request_digest: Some(meaning.clone()),
                    store_result: Some(CatalogResultTemplate::Fixed {
                        result: Box::new(StoreOperationResult::RequestReserved {
                            request: Box::new(document)
                        })
                    }),
                    ..Default::default()
                },
                call
            ),
            CatalogCommitOutcome::Committed { .. } | CatalogCommitOutcome::Unchanged { .. }
        )
    }
    fn observations(
        &self,
        operation: &core::OperationId,
        files: &[SourceFileWrite],
        call: &CallContext,
    ) -> Result<Vec<SourceWriteItem>, PortError> {
        files
            .iter()
            .map(|file| {
                match self.document(
                    &bridge::child(operation, &phase(&file.path)),
                    "observed",
                    call,
                )? {
                    Some(StorageRequestDocument::SourceFileObserved { operation_id, item })
                        if operation_id.0
                            == bridge::child(operation, &phase(&file.path)).as_str()
                            && item.path == file.path
                            && item.content == file.content =>
                    {
                        Ok(item)
                    }
                    None => Ok(SourceWriteItem {
                        path: file.path.clone(),
                        content: file.content.clone(),
                        outcome: SourceFileWriteOutcome::NotAttempted {},
                    }),
                    _ => Err(self.invalid(
                        SourceValidationError::PreparedManifestMismatch,
                        operation,
                        call,
                    )),
                }
            })
            .collect()
    }
    fn caller_pins(
        &self,
        ids: &[wire::OpaqueId],
        operation: &core::OperationId,
        call: &CallContext,
    ) -> Result<Vec<CatalogReadCondition>, PortError> {
        ids.iter()
            .map(|id| {
                let key = CatalogKey::Pin { id: id.clone() };
                let row = self.blobs.coordinator.read(key.clone(), call)?;
                match row {
                    Some(CatalogRecord {
                        revision,
                        body: CatalogBody::Pin { value },
                        ..
                    }) if value.id == *id
                        && value.revision == revision
                        && !matches!(value.state, PinState::Released { .. }) =>
                    {
                        Ok(CatalogReadCondition {
                            key,
                            expected: ExpectedRevision::Exact { revision },
                        })
                    }
                    row => Err(self.invalid(
                        SourceValidationError::PinNotLive {
                            id: id.clone(),
                            state: row.and_then(|row| match row.body {
                                CatalogBody::Pin { value } => Some(value.state),
                                _ => None,
                            }),
                        },
                        operation,
                        call,
                    )),
                }
            })
            .collect()
    }
    async fn prepare(
        &self,
        file: &SourceFileWrite,
        operation: core::OperationId,
        binding: (&core::SourceRootId, &SourceRootBinding),
        before: &[SourceEntry],
        meaning: &wire::Digest,
        call: &CallContext,
    ) -> Result<Prepared, PortError> {
        let (root_id, binding) = binding;
        let root = &binding.directory;
        if let Some(document) = self.document(&operation, "prepared", call)? {
            let StorageRequestDocument::SourceFilePrepared {
                operation_id,
                path,
                content,
                preparation,
            } = document
            else {
                return Err(self.invalid(
                    SourceValidationError::PreparedManifestMismatch,
                    &operation,
                    call,
                ));
            };
            if operation_id.0 != operation.as_str() || path != file.path || content != file.content
            {
                return Err(self.invalid(
                    SourceValidationError::PreparedManifestMismatch,
                    &operation,
                    call,
                ));
            }
            return Ok(Prepared {
                file: file.clone(),
                operation,
                preparation,
                stage: None,
                previous: true,
            });
        }
        let current = match root.read(
            relative(&file.path),
            limit(call, "source.read_bytes"),
            native(&operation, call),
        ) {
            Ok(current) => Some(current),
            Err(error) if error.code == PlatformErrorCode::Missing => None,
            Err(error) => return Err(self.native_error(error, &operation, call)),
        };
        let observed = match &current {
            Some(current) => {
                let hash = current
                    .digest()
                    .map_err(|error| self.native_error(error, &operation, call))?;
                let observation = current
                    .observe(root_id.as_str().as_bytes(), hash)
                    .map_err(|error| self.native_error(error, &operation, call))?;
                Some((
                    source_revision(&observation.revision),
                    digest(&observation.object_identity),
                    digest(&hash),
                    observation.byte_length,
                ))
            }
            None => None,
        };
        let expected_matches = match (&file.expected, &observed) {
            (ExpectedRevision::Absent {}, None) => true,
            (ExpectedRevision::Exact { revision }, Some((actual, ..))) => revision == actual,
            _ => false,
        };
        if !expected_matches {
            return Err(self.invalid(
                SourceValidationError::StaleSourceRevision {
                    path: file.path.clone(),
                    expected: file.expected.clone(),
                    observed: observed.as_ref().map(|(r, ..)| r.clone()),
                },
                &operation,
                call,
            ));
        }
        let previous = if let Some((revision, identity, hash, length)) = observed {
            let entry = before
                .iter()
                .find(|entry| {
                    entry.path == file.path
                        && entry.source_revision == revision
                        && entry.blob.digest == hash
                        && entry.blob.byte_length.0 == length.to_string()
                })
                .ok_or_else(|| {
                    self.invalid(
                        SourceValidationError::PreparedManifestMismatch,
                        &operation,
                        call,
                    )
                })?;
            Some(SourceBeforeimage {
                blob: entry.blob.clone(),
                source_revision: revision,
                native_identity: identity,
            })
        } else {
            None
        };
        let mut stage = None;
        let preparation = if let Some(previous) = previous
            .as_ref()
            .filter(|previous| previous.blob == file.content)
        {
            SourceFilePreparation::Unchanged {
                before: previous.clone(),
            }
        } else {
            let mut owned = match root.stage_owned_file(native(&operation, call)) {
                Ok(stage) => stage,
                Err(error) if error.code == PlatformErrorCode::AlreadyExists => root
                    .recover_owned_file(native(&operation, call))
                    .map_err(|error| self.native_error(error, &operation, call))?,
                Err(error) => return Err(self.native_error(error, &operation, call)),
            };
            let length = file.content.byte_length.0.parse::<u64>().map_err(|_| {
                self.invalid(SourceValidationError::InvalidRequest, &operation, call)
            })?;
            if owned.byte_length() > length {
                return Err(self.invalid(
                    SourceValidationError::PreparedManifestMismatch,
                    &operation,
                    call,
                ));
            }
            if owned.byte_length() < length {
                let blob = core::BlobRef {
                    digest: bridge::fixed_digest(&file.content.digest, "migra/blob/1/raw-sha256"),
                    byte_length: length,
                };
                let mut reader = self
                    .blobs
                    .open_blob(BlobReadRequest {
                        blob,
                        ctx: call.clone(),
                    })
                    .await?;
                let mut offset = 0;
                while offset < length {
                    let part = reader
                        .read(ReadRange {
                            offset,
                            max_bytes: (length - offset).min(65536),
                        })
                        .await?;
                    if part.offset != offset
                        || part.bytes.is_empty()
                        || part.bytes.len() as u64 > length - offset
                    {
                        return Err(self.invalid(
                            SourceValidationError::PreparedManifestMismatch,
                            &operation,
                            call,
                        ));
                    }
                    let overlap = owned
                        .byte_length()
                        .saturating_sub(offset)
                        .min(part.bytes.len() as u64);
                    if overlap > 0
                        && owned
                            .read_chunk(NativeReadRange {
                                offset,
                                max_bytes: overlap,
                            })
                            .map_err(|error| self.native_error(error, &operation, call))?
                            .bytes
                            != part.bytes[..overlap as usize]
                    {
                        return Err(self.invalid(
                            SourceValidationError::PreparedManifestMismatch,
                            &operation,
                            call,
                        ));
                    }
                    if overlap < part.bytes.len() as u64 {
                        owned
                            .append(offset + overlap, &part.bytes[overlap as usize..])
                            .map_err(|error| self.native_error(error, &operation, call))?;
                    }
                    offset += part.bytes.len() as u64;
                }
                reader.close().await?;
            }
            let identity = digest(
                &owned
                    .object_identity()
                    .map_err(|error| self.native_error(error, &operation, call))?,
            );
            stage = Some(owned);
            match previous {
                Some(before) => SourceFilePreparation::Replace {
                    before,
                    native_identity: identity,
                },
                None => SourceFilePreparation::Create {
                    native_identity: identity,
                },
            }
        };
        if !self.freeze(
            &operation,
            "prepared",
            StorageRequestDocument::SourceFilePrepared {
                operation_id: wire::OpaqueId(operation.as_str().into()),
                path: file.path.clone(),
                content: file.content.clone(),
                preparation: preparation.clone(),
            },
            meaning,
            call,
        ) {
            return Err(self.invalid(
                SourceValidationError::PreparedManifestMismatch,
                &operation,
                call,
            ));
        }
        Ok(Prepared {
            file: file.clone(),
            operation,
            preparation,
            stage,
            previous: false,
        })
    }
    fn apply(
        &self,
        prepared: &mut Prepared,
        root: &SourceDirectory,
        root_id: &core::SourceRootId,
        guard: &SourceWriterGuard,
        before_ref: Option<&wire::ArtifactRef>,
        call: &CallContext,
    ) -> SourceWriteItem {
        let file = &prepared.file;
        let operation = &prepared.operation;
        let evidence = before_ref.cloned().into_iter().collect::<Vec<_>>();
        let unknown = || SourceWriteItem {
            path: file.path.clone(),
            content: file.content.clone(),
            outcome: SourceFileWriteOutcome::Unknown {
                evidence: evidence.clone(),
            },
        };
        let rejected = |error: PortError| {
            if prepared.previous {
                unknown()
            } else {
                match self.blobs.coordinator.diagnostics.export(&error, call) {
                    Ok(error) => SourceWriteItem {
                        path: file.path.clone(),
                        content: file.content.clone(),
                        outcome: SourceFileWriteOutcome::Rejected { error },
                    },
                    Err(_) => unknown(),
                }
            }
        };
        let (identity, before) = match &prepared.preparation {
            SourceFilePreparation::Unchanged { before } => {
                let fresh = root
                    .read(
                        relative(&file.path),
                        limit(call, "source.read_bytes"),
                        native(operation, call),
                    )
                    .and_then(|file| {
                        let hash = file.digest()?;
                        file.observe(root_id.as_str().as_bytes(), hash)
                    });
                return match fresh {
                    Ok(observed)
                        if source_revision(&observed.revision) == before.source_revision =>
                    {
                        SourceWriteItem {
                            path: file.path.clone(),
                            content: file.content.clone(),
                            outcome: SourceFileWriteOutcome::Unchanged {
                                source_revision: before.source_revision.clone(),
                                evidence: evidence.clone(),
                            },
                        }
                    }
                    Ok(observed) => rejected(self.invalid(
                        SourceValidationError::StaleSourceRevision {
                            path: file.path.clone(),
                            expected: file.expected.clone(),
                            observed: Some(source_revision(&observed.revision)),
                        },
                        operation,
                        call,
                    )),
                    Err(error) => rejected(self.native_error(error, operation, call)),
                };
            }
            SourceFilePreparation::Create { native_identity } => (native_identity, None),
            SourceFilePreparation::Replace {
                before,
                native_identity,
            } => (native_identity, Some(before)),
        };
        let Some(identity) = raw(identity) else {
            return unknown();
        };
        let Some(hash) = raw(&file.content.digest) else {
            return unknown();
        };
        let Ok(length) = file.content.byte_length.0.parse::<u64>() else {
            return unknown();
        };
        if let Ok(observed) = root.resync_published(
            relative(&file.path),
            root_id.as_str().as_bytes(),
            identity,
            hash,
            length,
            native(operation, call),
        ) {
            if let Some(before) = before {
                let (Some(id), Some(hash), Ok(length)) = (
                    raw(&before.native_identity),
                    raw(&before.blob.digest),
                    before.blob.byte_length.0.parse::<u64>(),
                ) else {
                    return unknown();
                };
                if root
                    .retained_beforeimage(guard, id, hash, length, native(operation, call))
                    .is_err()
                {
                    return unknown();
                }
            }
            return SourceWriteItem {
                path: file.path.clone(),
                content: file.content.clone(),
                outcome: SourceFileWriteOutcome::Written {
                    source_revision: source_revision(&observed.revision),
                    evidence: evidence.clone(),
                },
            };
        }
        let stage = match prepared.stage.take().map(Ok).unwrap_or_else(|| {
            root.recover_replacement_stage(guard, identity, native(operation, call))
        }) {
            Ok(stage) => stage,
            Err(_) => return unknown(),
        };
        let expected = match &file.expected {
            ExpectedRevision::Absent {} => SourceExpected::Absent,
            ExpectedRevision::Exact { revision } => match native_revision(revision) {
                Some(revision) => SourceExpected::Exact { revision },
                None => return unknown(),
            },
        };
        let outcome = match root.compare_publish(
            stage,
            guard,
            SourcePublishRequest {
                relative: relative(&file.path),
                root_scope: root_id.as_str().as_bytes(),
                expected,
                expected_sha256: hash,
                ctx: native(operation, call),
            },
        ) {
            FsMutation::Applied {
                value,
                durability: NativeDurability::Confirmed { .. },
            } => SourceFileWriteOutcome::Written {
                source_revision: source_revision(&value.observation.revision),
                evidence: evidence.clone(),
            },
            FsMutation::Rejected { error } => {
                return rejected(self.native_error(error, operation, call));
            }
            _ => return unknown(),
        };
        SourceWriteItem {
            path: file.path.clone(),
            content: file.content.clone(),
            outcome,
        }
    }
}
impl<
    V: CatalogView + Send + 'static,
    P: CatalogView + Send + 'static,
    E: StoreDiagnostics + 'static,
    T: SourceSnapshotPort,
> SourceWritePort for SourceWrites<V, P, E, T>
{
    fn compare_write(
        &self,
        request: SourceWriteRequest,
    ) -> PortFuture<'_, MutationOutcome<SourceWriteReport>> {
        Box::pin(self.write(request))
    }
    fn resolve_operation(
        &self,
        operation_id: core::OperationId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>> {
        Box::pin(async move {
            let observation = self.blobs.coordinator.resolve(operation_id.clone(), &ctx)?;
            let original = self.document(&operation_id, "intent", &ctx)?;
            let Some(StorageRequestDocument::SourceWrite {
                project_id,
                files,
                view,
                ..
            }) = original
            else {
                return Ok(observation);
            };
            if !matches!(self.project.scope(),CatalogViewKind::Project{project_id:bound}if bound==&project_id)
            {
                return Err(self.invalid(
                    SourceValidationError::SnapshotRootMismatch,
                    &operation_id,
                    &ctx,
                ));
            }
            if !matches!(observation, StoreOperationObservation::Unknown { .. }) {
                return Ok(observation);
            }
            let mut items = self.observations(&operation_id, &files, &ctx)?;
            for item in &mut items {
                if matches!(item.outcome, SourceFileWriteOutcome::NotAttempted {})
                    && self
                        .document(
                            &bridge::child(&operation_id, &phase(&item.path)),
                            "observed",
                            &ctx,
                        )?
                        .is_none()
                    && self
                        .document(
                            &bridge::child(&operation_id, &phase(&item.path)),
                            "prepared",
                            &ctx,
                        )?
                        .is_some()
                {
                    item.outcome = SourceFileWriteOutcome::Unknown { evidence: vec![] };
                }
            }
            let observed_view_revision = if items.iter().any(|item| {
                matches!(
                    item.outcome,
                    SourceFileWriteOutcome::Written { .. }
                        | SourceFileWriteOutcome::Unchanged { .. }
                )
            }) {
                view.and_then(|view| match view.expected {
                    ExpectedRevision::Exact { revision } => Some(revision),
                    _ => None,
                })
            } else {
                None
            };
            Ok(StoreOperationObservation::Unknown {
                operation_id: operation_id.clone(),
                evidence_refs: vec![],
                partial: Some(StoreOperationResult::SourceWritten {
                    report: SourceWriteReport {
                        operation_id: wire::OpaqueId(operation_id.as_str().into()),
                        items,
                        observed_view_revision,
                    },
                }),
            })
        })
    }
}
