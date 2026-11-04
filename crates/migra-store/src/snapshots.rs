//! Frozen source capture. A durable prepared manifest precedes source blob
//! publication. Replays use that original manifest; read never visits sources.
use crate::{
    blobs::LocalBlobs, bridge, catalog::CatalogChanges, closure, diagnostics::*,
    errors::SourceValidationError as Error,
};
use migra_app::{
    foundation::*,
    storage::{
        ArtifactPublishRequest, ArtifactReadRequest, ArtifactStorePort, BlobReadRequest, ReadRange,
        SourceSnapshotPort, SourceSnapshotRequest, StoreOperationObservation, UploadBegin,
        UploadChunk,
    },
};
use migra_catalog::CatalogView;
use migra_contracts::{self as wire, codec, commands::CodecLimits, storage::*, storage_codec};
use migra_core::{self as core, ScalarSemantics, StandardScalars};
use migra_platform::{
    unix::{self, source::SourceDirectory},
    *,
};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

const CAPTURE_DOMAIN: &str = "migra/source-capture/1/jcs-rfc8785-v1";
const MANIFEST_DOMAIN: &str = "migra/source_snapshot/1/jcs-rfc8785-v1";
const CLOSURE_DOMAIN: &str = "migra/source-closure/1/jcs-rfc8785-v1";
pub struct SourceRootBinding {
    pub project_id: core::ProjectId,
    pub worktree_id: core::WorktreeId,
    pub directory: Arc<SourceDirectory>,
}
pub struct SourceSnapshots<V, E: StoreDiagnostics, S> {
    blobs: Arc<LocalBlobs<V, E>>,
    artifacts: Arc<S>,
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
fn relative(path: &SourcePath) -> RelativePath {
    RelativePath {
        segments: path
            .segments
            .iter()
            .map(|segment| NativePath::Unix {
                bytes: segment.as_bytes().to_vec(),
            })
            .collect(),
    }
}
fn digest(raw: &[u8; 32]) -> wire::Digest {
    wire::Digest(format!(
        "sha256:{}",
        raw.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
}
fn core_blob(blob: &wire::BlobRef) -> Result<core::BlobRef, Error> {
    if blob.digest.0.len() != 71
        || !blob.digest.0.starts_with("sha256:")
        || !blob.digest.0[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::PreparedManifestMismatch);
    }
    Ok(core::BlobRef {
        digest: bridge::fixed_digest(&blob.digest, "migra/blob/1/raw-sha256"),
        byte_length: blob
            .byte_length
            .0
            .parse()
            .map_err(|_| Error::PreparedManifestMismatch)?,
    })
}
fn blob_phase(path: &SourcePath) -> String {
    let hash = codec::canonical_json(
        "migra/source-entry/1/jcs-rfc8785-v1",
        &serde_json::json!(path),
    )
    .expect("validated source path has a canonical encoding");
    format!("source:{}", &hash.digest.0[7..])
}
fn role_domain(role: SourceRole) -> &'static [u8] {
    match role {
        SourceRole::ProjectConfig => b"migra/source/project_config/1/raw",
        SourceRole::Lock => b"migra/source/lock/1/raw",
        SourceRole::Change => b"migra/source/change/1/raw",
        SourceRole::Fragment => b"migra/source/fragment/1/raw",
        SourceRole::Scenario => b"migra/source/scenario/1/raw",
        SourceRole::Values => b"migra/source/values/1/raw",
        SourceRole::Targets => b"migra/source/targets/1/raw",
        SourceRole::NativeAsset => b"migra/source/native_asset/1/raw",
    }
}
fn native(call: &CallContext, operation: &core::OperationId, remaining: u64) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(operation.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns: call.deadline.map(|deadline| {
            unix::monotonic_ns().saturating_add(
                u64::try_from(
                    deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_nanos(),
                )
                .unwrap_or(u64::MAX),
            )
        }),
        max_read_bytes: remaining,
        max_write_bytes: 0,
        max_entries: limit(call, "source.path_segments"),
        max_processes: 0,
    }
}
fn closure_digest(entries: &[SourceEntry]) -> Result<wire::Digest, Error> {
    let value = serde_json::json!(
        entries
            .iter()
            .map(|entry| serde_json::json!({
                "path":entry.path,"role":entry.role,"blob":entry.blob,
            }))
            .collect::<Vec<_>>()
    );
    codec::canonical_json(CLOSURE_DOMAIN, &value)
        .map(|document| document.digest)
        .map_err(|_| Error::InvalidRequest)
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static, S: ArtifactStorePort>
    SourceSnapshots<V, E, S>
{
    pub fn new(
        blobs: Arc<LocalBlobs<V, E>>,
        artifacts: Arc<S>,
        roots: impl IntoIterator<Item = (core::SourceRootId, SourceRootBinding)>,
    ) -> Result<Self, CatalogError> {
        let mut selected = BTreeMap::new();
        for (id, binding) in roots {
            if selected.insert(id, binding).is_some() {
                return Err(crate::catalog::failure(
                    CatalogErrorCode::Invalid,
                    "Source root locators must be unique.",
                ));
            }
        }
        Ok(Self {
            blobs,
            artifacts,
            roots: selected,
        })
    }
    fn error(
        &self,
        reason: Error,
        operation: Option<core::OperationId>,
        call: &CallContext,
    ) -> PortError {
        self.blobs
            .coordinator
            .diagnostics
            .issue(StoreDiagnosticRequest {
                source: StoreFailureSource::SourceValidation(reason),
                scope: if operation.is_some() {
                    StoreDiagnosticScope::SnapshotCapture
                } else {
                    StoreDiagnosticScope::SnapshotRead
                },
                phase: if operation.is_some() {
                    core::Phase::Materialization
                } else {
                    core::Phase::Observation
                },
                operation_id: operation,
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
                scope: StoreDiagnosticScope::SnapshotCapture,
                phase: core::Phase::Observation,
                operation_id: Some(operation.clone()),
                subject: None,
                call: call.clone(),
            })
    }
    fn decode(&self, bytes: &[u8], call: &CallContext) -> Result<SourceSnapshotManifest, Error> {
        let max = limit(call, "source.manifest_bytes");
        let value = codec::parse_json(
            bytes,
            &CodecLimits {
                max_bytes: wire::UInt64Decimal(max.to_string()),
                max_depth: 32,
                max_items: wire::UInt64Decimal(max.to_string()),
            },
        )
        .map_err(|_| Error::PreparedManifestMismatch)?;
        storage_codec::validate_source_manifest(&value)
            .map_err(|_| Error::PreparedManifestMismatch)?;
        let manifest: SourceSnapshotManifest =
            serde_json::from_value(value).map_err(|_| Error::PreparedManifestMismatch)?;
        if !matches!(
            manifest.consistency,
            SnapshotConsistency::VerifiedPerFile {}
        ) {
            return Err(Error::UnsupportedConsistency);
        }
        if manifest.entries.len() as u64 > limit(call, "source.entries") {
            return Err(Error::BudgetExceeded);
        }
        let mut paths = HashSet::new();
        for entry in &manifest.entries {
            if entry.path.segments.len() as u64 > limit(call, "source.path_segments") {
                return Err(Error::BudgetExceeded);
            }
            if !paths.insert(entry.path.segments.clone()) {
                return Err(Error::DuplicatePath {
                    path: entry.path.clone(),
                });
            }
        }
        if closure_digest(&manifest.entries)? != manifest.closure_digest {
            return Err(Error::SnapshotDigestMismatch);
        }
        Ok(manifest)
    }
    fn release_inputs(
        &self,
        original: &core::OperationId,
        snapshot: &CapturedSourceSnapshot,
        call: &CallContext,
    ) {
        let Some(snapshot_pin) = &snapshot.publication_pin else {
            return;
        };
        let Ok(Some(root_pin)) = self.blobs.coordinator.read(
            CatalogKey::Pin {
                id: snapshot_pin.id.clone(),
            },
            call,
        ) else {
            return;
        };
        if !matches!(&root_pin.body, CatalogBody::Pin { value } if value.subject == (ResourceSubject::Artifact { artifact: snapshot.manifest.clone() })
            && matches!(value.state, PinState::Active { .. }))
        {
            return;
        }
        let Ok(Some(receipt)) = self.blobs.coordinator.read(
            CatalogKey::Operation {
                id: wire::OpaqueId(original.as_str().into()),
            },
            call,
        ) else {
            return;
        };
        if !matches!(&receipt.body, CatalogBody::Operation { value: CatalogOperationObservation::Committed { commit, .. } }
            if matches!(&commit.store_result, Some(StoreOperationResult::SourceCaptured { snapshot: stored }) if stored.manifest == snapshot.manifest))
        {
            return;
        }
        let mut operations = snapshot
            .entries
            .iter()
            .map(|entry| bridge::child(original, &blob_phase(&entry.path)))
            .collect::<Vec<_>>();
        operations.push(bridge::child(original, "prepared"));
        operations.push(bridge::child(original, "manifest"));
        for operation in operations {
            let Ok(CatalogOperationObservation::Committed { commit, .. }) =
                self.blobs.coordinator.lookup(operation.clone(), call)
            else {
                continue;
            };
            let (pin, subject) = match commit.store_result {
                Some(StoreOperationResult::BlobPublished { publication }) => (
                    publication.publication_pin,
                    ResourceSubject::Blob {
                        blob: publication.blob,
                    },
                ),
                Some(StoreOperationResult::ArtifactPublished { publication }) => (
                    publication.publication_pin,
                    ResourceSubject::Artifact {
                        artifact: publication.artifact,
                    },
                ),
                _ => continue,
            };
            let Some(pin) = pin else { continue };
            let Ok(Some(current)) = self
                .blobs
                .coordinator
                .read(CatalogKey::Pin { id: pin.id.clone() }, call)
            else {
                continue;
            };
            if !matches!(&current.body, CatalogBody::Pin { value } if value.owner == (PinOwner::Publication { operation_id: wire::OpaqueId(operation.as_str().into()) })
                && value.subject == subject && matches!(value.state, PinState::Active { .. }))
            {
                continue;
            }
            let release = bridge::child(original, &format!("adopt-input:{}", operation.as_str()));
            let changes = CatalogChanges {
                checks: vec![
                    CatalogReadCondition {
                        key: root_pin.key.clone(),
                        expected: ExpectedRevision::Exact {
                            revision: root_pin.revision.clone(),
                        },
                    },
                    CatalogReadCondition {
                        key: receipt.key.clone(),
                        expected: ExpectedRevision::Exact {
                            revision: receipt.revision.clone(),
                        },
                    },
                ],
                pins: vec![PinCommand::Transition {
                    request: PinTransitionRequestBody {
                        operation_id: wire::OpaqueId(release.as_str().into()),
                        pin_id: pin.id.clone(),
                        expected: current.revision,
                        next: PinState::Released {
                            release_evidence: vec![snapshot.manifest.clone()],
                        },
                        evidence_refs: vec![snapshot.manifest.clone()],
                    },
                }],
                store_result: Some(CatalogResultTemplate::PinChanged { id: pin.id }),
                ..Default::default()
            };
            // Cleanup failure preserves the old pin and the committed result.
            let _ = self
                .blobs
                .coordinator
                .catalog
                .execute(release, changes, call);
        }
    }
    async fn read_blob(
        &self,
        blob: &wire::BlobRef,
        call: &CallContext,
    ) -> Result<Vec<u8>, PortError> {
        let expected = core_blob(blob).map_err(|error| self.error(error, None, call))?;
        if expected.byte_length > limit(call, "source.manifest_bytes") {
            return Err(self.error(Error::BudgetExceeded, None, call));
        }
        let mut reader = self
            .artifacts
            .open_blob(BlobReadRequest {
                blob: expected.clone(),
                ctx: call.clone(),
            })
            .await?;
        let mut bytes = Vec::new();
        while (bytes.len() as u64) < expected.byte_length {
            let chunk = reader
                .read(ReadRange {
                    offset: bytes.len() as u64,
                    max_bytes: (expected.byte_length - bytes.len() as u64).min(65536),
                })
                .await?;
            if chunk.offset != bytes.len() as u64
                || chunk.bytes.is_empty()
                || chunk.bytes.len() as u64 > expected.byte_length - bytes.len() as u64
            {
                return Err(self.error(Error::PreparedManifestMismatch, None, call));
            }
            bytes.extend_from_slice(&chunk.bytes);
        }
        reader.close().await?;
        if codec::sha256(&bytes) != blob.digest {
            return Err(self.error(Error::SnapshotDigestMismatch, None, call));
        }
        Ok(bytes)
    }
    async fn capture_inner(
        &self,
        mut request: SourceSnapshotRequest,
    ) -> MutationOutcome<CapturedSourceSnapshot> {
        let reject = |reason| MutationOutcome::Rejected {
            error: self.error(reason, Some(request.operation_id.clone()), &request.ctx),
        };
        if request.entries.len() as u64 > limit(&request.ctx, "source.entries") {
            return reject(Error::BudgetExceeded);
        }
        request
            .entries
            .sort_by(|left, right| left.path.segments.cmp(&right.path.segments));
        for (index, entry) in request.entries.iter().enumerate() {
            let value = match serde_json::to_value(entry) {
                Ok(value) => value,
                Err(_) => return reject(Error::InvalidRequest),
            };
            if storage_codec::validate_source_entry_request(&value).is_err() {
                return reject(Error::InvalidPath);
            }
            if entry
                .max_bytes
                .0
                .parse::<u64>()
                .ok()
                .is_none_or(|limit| limit == 0)
            {
                return reject(Error::InvalidRequest);
            }
            if entry.path.segments.len() as u64 > limit(&request.ctx, "source.path_segments") {
                return reject(Error::BudgetExceeded);
            }
            if index > 0 && request.entries[index - 1].path == entry.path {
                return reject(Error::DuplicatePath {
                    path: entry.path.clone(),
                });
            }
        }
        let meaning = match codec::canonical_json(
            CAPTURE_DOMAIN,
            &serde_json::json!({
                "project_id":request.project_id.as_str(),"worktree_id":request.worktree_id.as_str(),
                "root":request.root_locator.as_str(),"entries":request.entries,
            }),
        ) {
            Ok(document) => document.digest,
            Err(_) => return reject(Error::InvalidRequest),
        };
        let unknown = || {
            self.blobs.coordinator.unknown_with_domain(
                request.operation_id.clone(),
                &meaning,
                CAPTURE_DOMAIN,
            )
        };
        if let Err(error) = self.blobs.coordinator.reserve_intent(
            &request.operation_id,
            meaning.clone(),
            &request.ctx,
        ) {
            return MutationOutcome::Rejected { error };
        }
        match self
            .blobs
            .coordinator
            .lookup(request.operation_id.clone(), &request.ctx)
        {
            Ok(CatalogOperationObservation::Committed { commit, .. }) => {
                if let (Some(StoreOperationResult::SourceCaptured { snapshot }), Ok(revision)) = (
                    commit.store_result,
                    StandardScalars.revision(commit.generation.0),
                ) {
                    self.release_inputs(&request.operation_id, &snapshot, &request.ctx);
                    return MutationOutcome::Unchanged {
                        value: snapshot,
                        revision,
                    };
                }
                return reject(Error::PreparedManifestMismatch);
            }
            Ok(CatalogOperationObservation::NotRecorded {}) => {}
            Ok(_) => return unknown(),
            Err(error) => return MutationOutcome::Rejected { error },
        }
        let prepared_operation = bridge::child(&request.operation_id, "prepared");
        // Serialize this parent workflow, including a replay of the same ID in
        // another worktree/process. Kernel lock release fences the old actor.
        let _operation_guard = match self
            .blobs
            .bytes
            .lock_operation(&request.operation_id, &request.ctx)
        {
            Ok(guard) => guard,
            Err(_) => return unknown(),
        };
        match self
            .blobs
            .coordinator
            .lookup(request.operation_id.clone(), &request.ctx)
        {
            Ok(CatalogOperationObservation::Committed { commit, .. }) => {
                if let (Some(StoreOperationResult::SourceCaptured { snapshot }), Ok(revision)) = (
                    commit.store_result,
                    StandardScalars.revision(commit.generation.0),
                ) {
                    self.release_inputs(&request.operation_id, &snapshot, &request.ctx);
                    return MutationOutcome::Unchanged {
                        value: snapshot,
                        revision,
                    };
                }
                return unknown();
            }
            Ok(CatalogOperationObservation::NotRecorded {}) => {}
            _ => return unknown(),
        }
        let mut prepared_observation = self
            .artifacts
            .resolve_operation(prepared_operation.clone(), request.ctx.clone())
            .await;
        if matches!(
            prepared_observation,
            Ok(StoreOperationObservation::Unknown { .. })
        ) {
            prepared_observation = match self
                .blobs
                .recover_blob(prepared_operation.clone(), request.ctx.clone())
            {
                Ok(
                    MutationOutcome::Committed { value, revision }
                    | MutationOutcome::Unchanged { value, revision },
                ) => Ok(StoreOperationObservation::Committed {
                    result: StoreOperationResult::BlobPublished { publication: value },
                    revision,
                }),
                _ => return unknown(),
            };
        }
        let _source_guard;
        let (manifest, prepared, mut files) = match prepared_observation {
            Ok(StoreOperationObservation::Committed {
                result: StoreOperationResult::BlobPublished { publication },
                ..
            }) => {
                let bytes = match self.read_blob(&publication.blob, &request.ctx).await {
                    Ok(bytes) => bytes,
                    Err(_) => return unknown(),
                };
                let manifest = match self.decode(&bytes, &request.ctx) {
                    Ok(manifest) => manifest,
                    Err(reason) => return reject(reason),
                };
                (manifest, publication.blob, BTreeMap::new())
            }
            Ok(StoreOperationObservation::NotRecorded) => {
                let Some(binding) = self.roots.get(&request.root_locator) else {
                    return reject(Error::SnapshotRootMismatch);
                };
                if binding.project_id != request.project_id
                    || binding.worktree_id != request.worktree_id
                {
                    return reject(Error::SnapshotRootMismatch);
                }
                // Hold through capture/materialization so our own multi-file
                // writers cannot publish half of their wave into this capture.
                // External editors still require the per-file verification.
                _source_guard = match self.blobs.bytes.source_reader(
                    &binding.directory,
                    &request.operation_id,
                    &request.ctx,
                ) {
                    Ok(guard) => guard,
                    Err(error) => return MutationOutcome::Rejected { error },
                };
                let mut remaining = limit(&request.ctx, "source.read_bytes");
                let mut entries = Vec::new();
                let mut files = BTreeMap::new();
                let mut identities = BTreeMap::new();
                for entry in &request.entries {
                    let cap = entry
                        .max_bytes
                        .0
                        .parse::<u64>()
                        .expect("validated positive decimal")
                        .min(remaining);
                    let file = match binding.directory.read(
                        relative(&entry.path),
                        cap,
                        native(&request.ctx, &request.operation_id, remaining),
                    ) {
                        Ok(file) => file,
                        Err(error) => {
                            return MutationOutcome::Rejected {
                                error: self.native_error(
                                    error,
                                    &request.operation_id,
                                    &request.ctx,
                                ),
                            };
                        }
                    };
                    let cost =
                        match file
                            .byte_length()
                            .checked_mul(if entry.expected_digest.is_some() {
                                3
                            } else {
                                2
                            }) {
                            Some(cost) if cost <= remaining => cost,
                            _ => return reject(Error::BudgetExceeded),
                        };
                    remaining -= cost;
                    let raw = match file.digest() {
                        Ok(raw) => raw,
                        Err(error) => {
                            return MutationOutcome::Rejected {
                                error: self.native_error(
                                    error,
                                    &request.operation_id,
                                    &request.ctx,
                                ),
                            };
                        }
                    };
                    if let Some(expected) = &entry.expected_digest {
                        let actual = match file.digest_domain(role_domain(entry.role)) {
                            Ok(actual) => digest(&actual),
                            Err(error) => {
                                return MutationOutcome::Rejected {
                                    error: self.native_error(
                                        error,
                                        &request.operation_id,
                                        &request.ctx,
                                    ),
                                };
                            }
                        };
                        if actual != *expected {
                            return reject(Error::ExpectedDigestMismatch {
                                path: entry.path.clone(),
                                expected: expected.clone(),
                                observed: actual,
                            });
                        }
                    }
                    let observed = match file.observe(request.root_locator.as_str().as_bytes(), raw)
                    {
                        Ok(observed) => observed,
                        Err(error) => {
                            return MutationOutcome::Rejected {
                                error: self.native_error(
                                    error,
                                    &request.operation_id,
                                    &request.ctx,
                                ),
                            };
                        }
                    };
                    if let Some(first) =
                        identities.insert(observed.object_identity, entry.path.clone())
                    {
                        return reject(Error::DuplicateObject {
                            first,
                            second: entry.path.clone(),
                        });
                    }
                    entries.push(SourceEntry {
                        path: entry.path.clone(),
                        role: entry.role,
                        blob: wire::BlobRef {
                            digest: digest(&raw),
                            byte_length: wire::UInt64Decimal(observed.byte_length.to_string()),
                        },
                        source_revision: wire::Revision(format!(
                            "source:{}",
                            &digest(&observed.revision).0[7..]
                        )),
                    });
                    files.insert(entry.path.segments.clone(), file);
                }
                let closed = match closure_digest(&entries) {
                    Ok(digest) => digest,
                    Err(error) => return reject(error),
                };
                let manifest = SourceSnapshotManifest {
                    kind: SourceSnapshotManifestKind::SourceSnapshot,
                    format_version: 1,
                    entries,
                    closure_digest: closed,
                    consistency: SnapshotConsistency::VerifiedPerFile {},
                    source_root: wire::OpaqueId(request.root_locator.as_str().into()),
                };
                let document =
                    match codec::canonical_json(MANIFEST_DOMAIN, &serde_json::json!(manifest)) {
                        Ok(document) => document,
                        Err(_) => return reject(Error::InvalidRequest),
                    };
                let prepared = wire::BlobRef {
                    digest: codec::sha256(&document.bytes),
                    byte_length: wire::UInt64Decimal(document.bytes.len().to_string()),
                };
                let total = manifest.entries.iter().try_fold(0u64, |total, entry| {
                    total
                        .checked_add(entry.blob.byte_length.0.parse::<u64>().ok()?)
                        .and_then(|value| value.checked_add(65536))
                });
                if document.bytes.len() as u64 > limit(&request.ctx, "source.manifest_bytes")
                    || total
                        .and_then(|total| {
                            total.checked_add((document.bytes.len() as u64).saturating_mul(2))
                        })
                        .and_then(|total| total.checked_add(131072))
                        .is_none_or(|total| total > limit(&request.ctx, "source.write_bytes"))
                {
                    return reject(Error::BudgetExceeded);
                }
                let mut upload = match self
                    .artifacts
                    .begin_blob(UploadBegin {
                        operation_id: prepared_operation,
                        expected: core_blob(&prepared).expect("fresh raw SHA and length"),
                        ctx: request.ctx.clone(),
                    })
                    .await
                {
                    Ok(upload) => upload,
                    Err(_) => return unknown(),
                };
                let offset = upload.progress().accepted_length;
                if offset > document.bytes.len() as u64 {
                    return unknown();
                }
                if offset < document.bytes.len() as u64 {
                    match upload
                        .append(UploadChunk {
                            offset,
                            bytes: document.bytes[offset as usize..].to_vec(),
                        })
                        .await
                    {
                        Ok(progress) if progress.accepted_length == document.bytes.len() as u64 => {
                        }
                        _ => return unknown(),
                    }
                }
                match upload.finish().await {
                    MutationOutcome::Committed { value, .. }
                    | MutationOutcome::Unchanged { value, .. }
                        if value.blob == prepared => {}
                    _ => return unknown(),
                }
                (manifest, prepared, files)
            }
            Ok(StoreOperationObservation::Rejected { error }) => {
                return MutationOutcome::Rejected { error };
            }
            _ => return unknown(),
        };
        if manifest.source_root.0 != request.root_locator.as_str()
            || manifest.entries.len() != request.entries.len()
            || manifest
                .entries
                .iter()
                .zip(&request.entries)
                .any(|(actual, expected)| {
                    actual.path != expected.path || actual.role != expected.role
                })
        {
            return reject(Error::PreparedManifestMismatch);
        }
        let mut remaining = limit(&request.ctx, "source.read_bytes");
        for entry in &manifest.entries {
            let operation = bridge::child(&request.operation_id, &blob_phase(&entry.path));
            match self
                .artifacts
                .resolve_operation(operation.clone(), request.ctx.clone())
                .await
            {
                Ok(StoreOperationObservation::Committed {
                    result: StoreOperationResult::BlobPublished { publication },
                    ..
                }) if publication.blob == entry.blob => continue,
                Ok(StoreOperationObservation::Committed { .. }) => {
                    return reject(Error::PreparedManifestMismatch);
                }
                Ok(StoreOperationObservation::Unknown { .. }) => {
                    if let Ok(
                        MutationOutcome::Committed { value, .. }
                        | MutationOutcome::Unchanged { value, .. },
                    ) = self
                        .blobs
                        .recover_blob(operation.clone(), request.ctx.clone())
                    {
                        if value.blob == entry.blob {
                            continue;
                        }
                        return reject(Error::PreparedManifestMismatch);
                    }
                }
                _ => {}
            }
            let file = if let Some(file) = files.remove(&entry.path.segments) {
                file
            } else {
                let Some(binding) = self.roots.get(&request.root_locator) else {
                    return unknown();
                };
                if binding.project_id != request.project_id
                    || binding.worktree_id != request.worktree_id
                {
                    return reject(Error::SnapshotRootMismatch);
                }
                let expected = match core_blob(&entry.blob) {
                    Ok(expected) => expected,
                    Err(reason) => return reject(reason),
                };
                let cost = match expected.byte_length.checked_mul(2) {
                    Some(cost) if cost <= remaining => cost,
                    _ => return reject(Error::BudgetExceeded),
                };
                let file = match binding.directory.read(
                    relative(&entry.path),
                    expected.byte_length.max(1),
                    native(&request.ctx, &request.operation_id, remaining),
                ) {
                    Ok(file) => file,
                    Err(_) => return unknown(),
                };
                remaining -= cost;
                if file.byte_length() != expected.byte_length
                    || file.digest().ok().map(|raw| digest(&raw)) != Some(entry.blob.digest.clone())
                {
                    return unknown();
                }
                file
            };
            let mut upload = match self
                .artifacts
                .begin_blob(UploadBegin {
                    operation_id: operation,
                    expected: core_blob(&entry.blob).expect("validated source entry"),
                    ctx: request.ctx.clone(),
                })
                .await
            {
                Ok(upload) => upload,
                Err(_) => return unknown(),
            };
            let mut offset = upload.progress().accepted_length;
            if offset > file.byte_length() {
                return unknown();
            }
            while offset < file.byte_length() {
                let chunk = match file.read_chunk(NativeReadRange {
                    offset,
                    max_bytes: (file.byte_length() - offset).min(1024 * 1024),
                }) {
                    Ok(chunk)
                        if !chunk.bytes.is_empty()
                            && chunk.offset == offset
                            && chunk.bytes.len() as u64
                                <= (file.byte_length() - offset).min(1024 * 1024) =>
                    {
                        chunk
                    }
                    _ => return unknown(),
                };
                let length = chunk.bytes.len() as u64;
                let progress = match upload
                    .append(UploadChunk {
                        offset,
                        bytes: chunk.bytes,
                    })
                    .await
                {
                    Ok(progress)
                        if progress.accepted_length >= offset + length
                            && progress.accepted_length <= file.byte_length() =>
                    {
                        progress
                    }
                    _ => return unknown(),
                };
                offset = progress.accepted_length;
            }
            match upload.finish().await {
                MutationOutcome::Committed { value, .. }
                | MutationOutcome::Unchanged { value, .. }
                    if value.blob == entry.blob => {}
                _ => return unknown(),
            }
        }
        let value = serde_json::json!(manifest);
        let document =
            codec::canonical_json(MANIFEST_DOMAIN, &value).expect("validated fixed manifest");
        let reference = wire::ArtifactRef {
            kind: "migra.source_snapshot".into(),
            format_revision: 1,
            digest: document.digest.clone(),
            byte_length: wire::UInt64Decimal(document.bytes.len().to_string()),
        };
        let mut blobs = manifest
            .entries
            .iter()
            .map(|entry| entry.blob.clone())
            .collect::<Vec<_>>();
        blobs.push(prepared.clone());
        let mut unique = HashSet::new();
        blobs.retain(|blob| unique.insert((blob.digest.0.clone(), blob.byte_length.0.clone())));
        let closed = match closure::seal(StoredClosure {
            root: reference.clone(),
            artifacts: vec![],
            blobs,
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: codec::sha256(b""),
        }) {
            Ok(closed) => closed,
            Err(_) => return reject(Error::PreparedManifestMismatch),
        };
        let artifact = core::ArtifactRef {
            kind: StandardScalars
                .name(reference.kind.clone())
                .expect("fixed kind"),
            format_revision: StandardScalars.positive_int(1).expect("fixed format"),
            digest: bridge::fixed_digest(&reference.digest, MANIFEST_DOMAIN),
            byte_length: document.bytes.len() as u64,
        };
        let subject = ResourceSubject::Artifact {
            artifact: reference.clone(),
        };
        let current = match self.blobs.current(&subject, &request.ctx) {
            Ok(value) => value,
            Err(_) => return unknown(),
        };
        let manifest_operation = bridge::child(&request.operation_id, "manifest");
        if !matches!(&current, Some(row) if matches!(row.state, ResourceState::Available {})) {
            let expected_manifest = match self
                .blobs
                .coordinator
                .lookup(bridge::child(&manifest_operation, "intent"), &request.ctx)
            {
                Ok(CatalogOperationObservation::Committed { commit, .. }) => {
                    match commit.store_result {
                        Some(StoreOperationResult::RequestReserved { request: stored }) => {
                            match *stored {
                                StorageRequestDocument::ArtifactPublication {
                                    operation_id,
                                    artifact: original,
                                    content,
                                    closure,
                                    expected,
                                } if operation_id.0 == manifest_operation.as_str()
                                    && original == reference
                                    && content == prepared
                                    && closure == closed =>
                                {
                                    expected
                                }
                                _ => return unknown(),
                            }
                        }
                        _ => return unknown(),
                    }
                }
                Ok(CatalogOperationObservation::NotRecorded {}) => match &current {
                    None => ExpectedRevision::Absent {},
                    Some(row)
                        if matches!(
                            row.state,
                            ResourceState::Deleted { .. } | ResourceState::NotMaterialized { .. }
                        ) =>
                    {
                        ExpectedRevision::Exact {
                            revision: row.revision.clone(),
                        }
                    }
                    _ => return unknown(),
                },
                _ => return unknown(),
            };
            let expected_manifest = match expected_manifest {
                ExpectedRevision::Absent {} => core::ExpectedRevision::Absent,
                ExpectedRevision::Exact { revision } => core::ExpectedRevision::Exact {
                    revision: match StandardScalars.revision(revision.0) {
                        Ok(value) => value,
                        Err(_) => return unknown(),
                    },
                },
            };
            match self
                .artifacts
                .publish(ArtifactPublishRequest {
                    operation_id: manifest_operation,
                    artifact,
                    content: core_blob(&prepared).expect("prepared raw blob"),
                    closure: closed,
                    expected: expected_manifest,
                    ctx: request.ctx.clone(),
                })
                .await
            {
                MutationOutcome::Committed { value, .. }
                | MutationOutcome::Unchanged { value, .. }
                    if value.artifact == reference => {}
                _ => return unknown(),
            };
        }
        let resource_key = CatalogKey::Resource {
            subject: ResourceSubject::Artifact {
                artifact: reference.clone(),
            },
        };
        let resource_revision = match self
            .blobs
            .coordinator
            .read(resource_key.clone(), &request.ctx)
        {
            Ok(Some(CatalogRecord {
                revision,
                body: CatalogBody::Resource { value },
                ..
            })) if matches!(value.state, ResourceState::Available {})
                && value.revision == revision =>
            {
                revision
            }
            _ => return unknown(),
        };
        let retain = bridge::child(&request.operation_id, "retain");
        let pin_id = wire::OpaqueId(retain.as_str().into());
        let pin = match self.blobs.coordinator.run(
            retain.clone(),
            CatalogChanges {
                checks: vec![CatalogReadCondition {
                    key: resource_key.clone(),
                    expected: ExpectedRevision::Exact {
                        revision: resource_revision.clone(),
                    },
                }],
                pins: vec![PinCommand::Acquire {
                    request: PinAcquireRequestBody {
                        operation_id: wire::OpaqueId(retain.as_str().into()),
                        pin_id: pin_id.clone(),
                        subject,
                        owner: PinOwner::Publication {
                            operation_id: wire::OpaqueId(request.operation_id.as_str().into()),
                        },
                        expected: ExpectedRevision::Absent {},
                        evidence_refs: vec![reference.clone()],
                    },
                }],
                store_result: Some(CatalogResultTemplate::PinChanged { id: pin_id.clone() }),
                ..Default::default()
            },
            &request.ctx,
            |result| match result {
                StoreOperationResult::PinChanged { pin } => Some(pin),
                _ => None,
            },
        ) {
            MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
                value
            }
            _ => return unknown(),
        };
        let snapshot = CapturedSourceSnapshot {
            manifest: reference,
            entries: manifest.entries,
            closure_digest: manifest.closure_digest,
            consistency: manifest.consistency,
            source_root: manifest.source_root,
            publication_pin: None,
        };
        let operation = request.operation_id.clone();
        let outcome = self.blobs.coordinator.run(
            request.operation_id,
            CatalogChanges {
                checks: vec![CatalogReadCondition {
                    key: resource_key,
                    expected: ExpectedRevision::Exact {
                        revision: resource_revision,
                    },
                }],
                request_digest: Some(meaning),
                pins: vec![PinCommand::Transition {
                    request: PinTransitionRequestBody {
                        operation_id: wire::OpaqueId(operation.as_str().into()),
                        pin_id: pin_id.clone(),
                        expected: pin.revision,
                        next: PinState::Active {
                            binding_evidence: vec![snapshot.manifest.clone()],
                        },
                        evidence_refs: vec![snapshot.manifest.clone()],
                    },
                }],
                store_result: Some(CatalogResultTemplate::SourceCaptured {
                    snapshot: Box::new(snapshot),
                    publication_pin: pin_id,
                }),
                ..Default::default()
            },
            &request.ctx,
            |result| match result {
                StoreOperationResult::SourceCaptured { snapshot } => Some(snapshot),
                _ => None,
            },
        );
        if let MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } =
            &outcome
        {
            self.release_inputs(&operation, value, &request.ctx);
        }
        outcome
    }
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static, S: ArtifactStorePort>
    SourceSnapshotPort for SourceSnapshots<V, E, S>
{
    fn capture(
        &self,
        request: SourceSnapshotRequest,
    ) -> PortFuture<'_, MutationOutcome<CapturedSourceSnapshot>> {
        Box::pin(self.capture_inner(request))
    }
    fn read(
        &self,
        reference: core::ArtifactRef,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<CapturedSourceSnapshot, PortError>> {
        Box::pin(async move {
            if reference.kind.as_str() != "migra.source_snapshot"
                || reference.format_revision.get() != 1
            {
                return Err(self.error(Error::SnapshotReferenceMismatch, None, &ctx));
            }
            if reference.byte_length > limit(&ctx, "source.manifest_bytes") {
                return Err(self.error(Error::BudgetExceeded, None, &ctx));
            }
            let mut reader = self
                .artifacts
                .open_artifact(ArtifactReadRequest {
                    artifact: reference.clone(),
                    ctx: ctx.clone(),
                })
                .await?;
            let mut bytes = Vec::new();
            while (bytes.len() as u64) < reference.byte_length {
                let chunk = reader
                    .read(ReadRange {
                        offset: bytes.len() as u64,
                        max_bytes: (reference.byte_length - bytes.len() as u64).min(65536),
                    })
                    .await?;
                if chunk.offset != bytes.len() as u64
                    || chunk.bytes.is_empty()
                    || chunk.bytes.len() as u64 > reference.byte_length - bytes.len() as u64
                {
                    return Err(self.error(Error::SnapshotReferenceMismatch, None, &ctx));
                }
                bytes.extend_from_slice(&chunk.bytes);
            }
            reader.close().await?;
            let manifest = self
                .decode(&bytes, &ctx)
                .map_err(|reason| self.error(reason, None, &ctx))?;
            let document = codec::canonical_json(MANIFEST_DOMAIN, &serde_json::json!(manifest))
                .map_err(|_| self.error(Error::SnapshotDigestMismatch, None, &ctx))?;
            if document.bytes != bytes || document.digest != bridge::digest(&reference.digest) {
                return Err(self.error(Error::SnapshotDigestMismatch, None, &ctx));
            }
            Ok(CapturedSourceSnapshot {
                manifest: bridge::artifact(&reference),
                entries: manifest.entries,
                closure_digest: manifest.closure_digest,
                consistency: manifest.consistency,
                source_root: manifest.source_root,
                publication_pin: None,
            })
        })
    }
}
