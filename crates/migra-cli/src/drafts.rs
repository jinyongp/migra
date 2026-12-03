//! Draft file observation on the current registered worktree.
use crate::{
    environment_outcome::Progress, initialization_command::Publications, local_initialization,
};
use migra_app::{
    foundation::{CallContext, MutationOutcome, PortError},
    storage::{
        BlobReadRequest, ReadRange, SourceSnapshotRequest, SourceWriteRequest, UploadBegin,
        UploadChunk,
    },
};
use migra_contracts::{
    self as w,
    cli::{ChangeNewInput, DraftView, PathInput, SourceInput},
    documents::AuthoredDocument,
    domain::{DraftKind, DraftRecord, DraftStatus, VirtualPath, WorkingSource},
    storage::*,
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_host::local_roots::RegisteredLocalRoots;
use migra_platform::{NativePath, NativeReadRange, RelativePath};
use migra_store::management::LocalManagementStore;

const ENTRY_LIMIT: u64 = 1_048_576;

pub async fn lookup<E: Fn(w::codec::CodecFailure) -> w::commands::CodecError>(
    project: &dyn migra_app::storage::ProjectStorePort,
    artifacts: &dyn migra_app::storage::ArtifactStorePort,
    authorization: &dyn migra_app::execution::AuthorizationPort,
    registry: &w::registry::BuiltinRegistry<E>,
    context: &migra_app::foundation::UseCaseContext,
    project_id: &c::ProjectId,
    worktree: &c::WorktreeId,
    id: &w::OpaqueId,
    publications: &Publications,
) -> Result<(Box<DraftRecord>, w::Revision), PortError> {
    use migra_app::management::drafts::{DraftLookup, lookup};
    match lookup(
        project,
        artifacts,
        authorization,
        registry,
        context,
        project_id,
        worktree,
        id,
    )
    .await
    .map_err(|failure| crate::environment_command::read_failure(publications, failure))?
    {
        DraftLookup::Active(draft, revision) => Ok((draft, revision)),
        DraftLookup::Missing => Err(publications.error(c::ErrorCode::NotFound, "draft.id")),
        DraftLookup::ForeignWorktree => {
            Err(publications.error(c::ErrorCode::Denied, "draft.worktree"))
        }
    }
}

pub fn path(value: &str) -> Option<SourcePath> {
    StandardScalars.virtual_path(value.into()).ok()?;
    (value.len() <= 4096 && !value.chars().any(char::is_control)).then(|| SourcePath {
        segments: value.split('/').map(str::to_owned).collect(),
    })
}

fn bytes_digest(value: &[u8; 32]) -> w::Digest {
    w::Digest(format!(
        "sha256:{}",
        value.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

pub(crate) fn asset_paths(
    entry: &SourcePath,
    bytes: &[u8],
    publications: &Publications,
) -> Result<Vec<SourcePath>, PortError> {
    let invalid = || publications.error(c::ErrorCode::InvalidInput, "draft.change-source");
    let parsed = migra_authoring::toml::read(bytes, Default::default()).map_err(|_| invalid())?;
    let AuthoredDocument::Change(change) = parsed.document else {
        return Err(invalid());
    };
    let parent = &entry.segments[..entry.segments.len() - 1];
    migra_authoring::change_assets::paths(&change)
        .into_iter()
        .map(|name| {
            let relative = path(name).ok_or_else(invalid)?;
            let segments = parent.iter().cloned().chain(relative.segments).collect();
            let joined = SourcePath { segments };
            if &joined == entry {
                return Err(invalid());
            }
            Ok(joined)
        })
        .collect()
}

pub(crate) fn fingerprint(
    entries: &mut [SourceEntry],
    publications: &Publications,
) -> Result<w::Digest, PortError> {
    entries.sort_by(|a, b| a.path.segments.cmp(&b.path.segments));
    let value = serde_json::to_value(entries)
        .map_err(|_| publications.error(c::ErrorCode::Internal, "draft.source-fingerprint"))?;
    w::codec::canonical_json("migra/draft-source/1/jcs-rfc8785-v1", &value)
        .map(|doc| doc.digest)
        .map_err(|_| publications.error(c::ErrorCode::Internal, "draft.source-fingerprint"))
}

pub fn view(
    draft: &DraftRecord,
    record_revision: &w::Revision,
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    publications: &Publications,
) -> Result<DraftView, PortError> {
    observe(draft, record_revision, roots, call, publications).map(|(view, _, _)| view)
}

pub(crate) fn observe(
    draft: &DraftRecord,
    record_revision: &w::Revision,
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    publications: &Publications,
) -> Result<(DraftView, Vec<SourceEntry>, Vec<u8>), PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "draft.source-observation");
    let entry = path(&draft.working_source.entry.0).ok_or_else(invalid)?;
    let mut remaining = call
        .budget
        .limits
        .iter()
        .find(|(key, _)| key.as_str() == "source.read_bytes")
        .map_or(0, |(_, value)| *value);
    let mut observe = |path: SourcePath, role: SourceRole| {
        let fail = |cause: migra_platform::PlatformError| {
            publications.error(
                crate::local_errors::native(&cause.code),
                "draft.source-file",
            )
        };
        let mut native = local_initialization::native(call);
        native.max_read_bytes = remaining;
        native.max_write_bytes = 0;
        let file = roots
            .source()
            .read(
                RelativePath {
                    segments: path
                        .segments
                        .iter()
                        .map(|part| NativePath::Unix {
                            bytes: part.as_bytes().to_vec(),
                        })
                        .collect(),
                },
                if role == SourceRole::Change {
                    remaining.min(ENTRY_LIMIT)
                } else {
                    remaining
                },
                native,
            )
            .map_err(fail)?;
        let mut bytes = Vec::new();
        let digest = if role == SourceRole::Change {
            loop {
                let chunk = file
                    .read_chunk(NativeReadRange {
                        offset: bytes.len() as u64,
                        max_bytes: 65_536,
                    })
                    .map_err(fail)?;
                if chunk.offset != bytes.len() as u64
                    || (chunk.bytes.is_empty() && !chunk.end)
                    || chunk.bytes.len() as u64
                        > file.byte_length().saturating_sub(bytes.len() as u64)
                {
                    return Err(invalid());
                }
                bytes.extend_from_slice(&chunk.bytes);
                if chunk.end {
                    break;
                }
            }
            if bytes.len() as u64 != file.byte_length() {
                return Err(invalid());
            }
            let digest = w::codec::sha256(&bytes);
            // The opened source identity is rechecked by observe after the read.
            let raw = file.digest().map_err(fail)?;
            if digest != bytes_digest(&raw) {
                return Err(invalid());
            }
            raw
        } else {
            file.digest().map_err(fail)?
        };
        let observed = file
            .observe(roots.source_id().as_str().as_bytes(), digest)
            .map_err(fail)?;
        let charge = if role == SourceRole::Change { 2 } else { 1 };
        remaining = remaining
            .checked_sub(observed.byte_length.saturating_mul(charge))
            .ok_or_else(|| {
                publications.error(c::ErrorCode::BudgetExceeded, "draft.source-bytes")
            })?;
        Ok((
            SourceEntry {
                path,
                role,
                blob: w::BlobRef {
                    digest: bytes_digest(&digest),
                    byte_length: w::UInt64Decimal(observed.byte_length.to_string()),
                },
                source_revision: w::Revision(format!(
                    "source:{}",
                    &bytes_digest(&observed.revision).0[7..]
                )),
            },
            bytes,
        ))
    };
    let (original, bytes) = observe(entry.clone(), SourceRole::Change)?;
    let paths = asset_paths(&entry, &bytes, publications)?;
    if paths.len() >= 128 {
        return Err(publications.error(c::ErrorCode::BudgetExceeded, "draft.source-entries"));
    }
    let mut entries = Vec::with_capacity(paths.len() + 1);
    entries.push(original);
    for path in paths {
        entries.push(observe(path, SourceRole::NativeAsset)?.0);
    }
    let source_digest = fingerprint(&mut entries, publications)?;
    let view = DraftView {
        id: draft.draft_id.clone(),
        name: draft.name.clone(),
        revision: w::management_result::draft_view_revision(record_revision, &source_digest)
            .map_err(|_| invalid())?,
        source: SourceInput::File {
            source_file: PathInput(draft.working_source.entry.0.clone()),
        },
        source_digest,
        graph_ids: draft.graphs.clone(),
        candidate_refs: vec![],
        base_candidate: draft.base_candidate.clone(),
    };
    Ok((view, entries, bytes))
}

fn child(operation: &c::OperationId, phase: &str) -> c::OperationId {
    let mut key = operation.as_str().as_bytes().to_vec();
    key.push(0);
    key.extend_from_slice(phase.as_bytes());
    let digest = w::codec::sha256(&key);
    StandardScalars
        .identity(format!("draft:{}:{}", phase, &digest.0[7..]))
        .expect("bounded draft operation identity")
}

pub(crate) fn request(
    path: SourcePath,
    role: SourceRole,
    digest: Option<w::Digest>,
) -> SourceEntryRequest {
    SourceEntryRequest {
        path,
        role,
        expected_digest: digest,
        max_bytes: w::UInt64Decimal(ENTRY_LIMIT.to_string()),
    }
}

pub(crate) async fn capture(
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    operation_id: c::OperationId,
    entries: Vec<SourceEntryRequest>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<CapturedSourceSnapshot, PortError> {
    let snapshots = stores
        .sources
        .as_ref()
        .ok_or_else(|| publications.error(c::ErrorCode::Unavailable, "draft.snapshots"))?;
    let outcome = snapshots
        .capture(SourceSnapshotRequest {
            operation_id,
            project_id: stores.project_id().clone(),
            worktree_id: roots.worktree_id(),
            root_locator: roots.source_id().clone(),
            entries,
            ctx: call.clone(),
        })
        .await;
    committed(outcome, publications, progress)
}

fn committed<T>(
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
            Err(publications.error(c::ErrorCode::Unavailable, "draft.source-operation"))
        }
    }
}

pub(crate) async fn read_entry(
    stores: &LocalManagementStore,
    entry: &SourceEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<u8>, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "draft.original-source");
    let blob = w::raw_core::blob(&entry.blob).map_err(|_| invalid())?;
    let length = blob.byte_length;
    if length == 0 || length > ENTRY_LIMIT {
        return Err(invalid());
    }
    let mut reader = stores
        .artifacts
        .open_blob(BlobReadRequest {
            blob,
            ctx: call.clone(),
        })
        .await?;
    let captured = async {
        let mut bytes = Vec::new();
        while (bytes.len() as u64) < length {
            let offset = bytes.len() as u64;
            let max_bytes = (length - offset).min(65_536);
            let chunk = reader.read(ReadRange { offset, max_bytes }).await?;
            if chunk.offset != offset
                || chunk.bytes.is_empty()
                || chunk.bytes.len() as u64 > max_bytes
                || chunk.end != (offset + chunk.bytes.len() as u64 == length)
            {
                return Err(invalid());
            }
            bytes.extend(chunk.bytes);
        }
        if w::codec::sha256(&bytes) != entry.blob.digest {
            return Err(invalid());
        }
        Ok(bytes)
    }
    .await;
    match (captured, reader.close().await) {
        (Ok(bytes), Ok(())) => Ok(bytes),
        (Err(mut error), Err(close)) => {
            error.diagnostics.extend(close.diagnostics);
            Err(error)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

pub(crate) async fn freeze_for_build(
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    operation: &c::OperationId,
    source_path: &VirtualPath,
    values_path: Option<&str>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<(CapturedSourceSnapshot, w::Digest), PortError> {
    let invalid = || publications.error(c::ErrorCode::InvalidInput, "build.source-path");
    let entry = path(&source_path.0).ok_or_else(invalid)?;
    let first = capture(
        stores,
        roots,
        call,
        child(operation, "build-entry"),
        vec![request(entry.clone(), SourceRole::Change, None)],
        publications,
        progress,
    )
    .await?;
    let [original] = first.entries.as_slice() else {
        return Err(publications.error(c::ErrorCode::IntegrityFailed, "build.original-entry"));
    };
    if original.path != entry || original.role != SourceRole::Change {
        return Err(publications.error(c::ErrorCode::IntegrityFailed, "build.original-entry"));
    }
    let bytes = read_entry(stores, original, call, publications).await?;
    let assets = asset_paths(&entry, &bytes, publications)?;
    let entry_digest = w::codec::domain_digest(SourceRole::Change.digest_domain(), &bytes)
        .expect("fixed change digest domain");
    let config = SourcePath {
        segments: vec!["migra.toml".into()],
    };
    let lock = SourcePath {
        segments: vec!["migra.lock.json".into()],
    };
    let mut requests = vec![
        request(entry, SourceRole::Change, Some(entry_digest)),
        request(config, SourceRole::ProjectConfig, None),
        request(lock, SourceRole::Lock, None),
    ];
    requests.extend(
        assets
            .into_iter()
            .map(|asset| request(asset, SourceRole::NativeAsset, None)),
    );
    if let Some(values_path) = values_path {
        requests.push(request(
            path(values_path).ok_or_else(invalid)?,
            SourceRole::Values,
            None,
        ));
    }
    let snapshot = capture(
        stores,
        roots,
        call,
        child(operation, "build-input"),
        requests,
        publications,
        progress,
    )
    .await?;
    if snapshot.source_root.0 != roots.source_id().as_str() {
        return Err(publications.error(c::ErrorCode::IntegrityFailed, "build.source-root"));
    }
    let mut draft_entries = snapshot
        .entries
        .iter()
        .filter(|entry| matches!(entry.role, SourceRole::Change | SourceRole::NativeAsset))
        .cloned()
        .collect::<Vec<_>>();
    let digest = fingerprint(&mut draft_entries, publications)?;
    Ok((snapshot, digest))
}

async fn scaffold(
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    operation: &c::OperationId,
    entry: SourcePath,
    change_id: &str,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<w::Digest, PortError> {
    let writer = stores
        .source_writes
        .as_ref()
        .ok_or_else(|| publications.error(c::ErrorCode::Unavailable, "draft.source-writer"))?;
    let bytes = format!(
        "kind = \"migra.change\"\ndsl_version = 1\nchange_id = \"{change_id}\"\nresources = []\ninputs = []\nsteps = []\nobligations = []\n"
    ).into_bytes();
    let source_digest = w::codec::domain_digest(SourceRole::Change.digest_domain(), &bytes)
        .expect("fixed change digest domain");
    let expected = w::BlobRef {
        digest: w::codec::sha256(&bytes),
        byte_length: w::UInt64Decimal(bytes.len().to_string()),
    };
    let mut upload = stores
        .artifacts
        .begin_blob(UploadBegin {
            operation_id: child(operation, "scaffold-bytes"),
            expected: w::raw_core::blob(&expected)
                .map_err(|_| publications.error(c::ErrorCode::Internal, "draft.scaffold-bytes"))?,
            ctx: call.clone(),
        })
        .await?;
    let offset = upload.progress().accepted_length;
    if offset > bytes.len() as u64 {
        let _ = upload.abort().await;
        return Err(publications.error(c::ErrorCode::IntegrityFailed, "draft.scaffold-bytes"));
    }
    if offset < bytes.len() as u64 {
        if let Err(mut error) = upload
            .append(UploadChunk {
                offset,
                bytes: bytes[offset as usize..].to_vec(),
            })
            .await
        {
            if let MutationOutcome::Rejected { error: close } = upload.abort().await {
                error.diagnostics.extend(close.diagnostics);
            }
            return Err(error);
        }
    }
    let blob = committed(upload.finish().await, publications, progress)?;
    if blob.blob != expected {
        return Err(publications.error(c::ErrorCode::IntegrityFailed, "draft.scaffold-bytes"));
    }
    let report = committed(
        writer
            .compare_write(SourceWriteRequest {
                operation_id: child(operation, "scaffold-file"),
                root_locator: roots.source_id().clone(),
                files: vec![SourceFileWrite {
                    path: entry.clone(),
                    content: expected.clone(),
                    expected: ExpectedRevision::Absent {},
                }],
                view: None,
                runtime_pin_ids: vec![],
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )?;
    match report.items.as_slice() {
        [item] if item.path == entry && item.content == expected => match &item.outcome {
            SourceFileWriteOutcome::Written { .. } | SourceFileWriteOutcome::Unchanged { .. } => {
                Ok(source_digest)
            }
            SourceFileWriteOutcome::Rejected { error }
                if error.code == w::foundation::ProviderErrorCode::Conflict =>
            {
                Err(publications.error(c::ErrorCode::Conflict, "draft.scaffold-path"))
            }
            _ => Err(publications.error(c::ErrorCode::Unavailable, "draft.scaffold-file")),
        },
        _ => Err(publications.error(c::ErrorCode::IntegrityFailed, "draft.scaffold-file")),
    }
}

pub async fn register(
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    operation: &c::OperationId,
    input: &ChangeNewInput,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<DraftRecord, PortError> {
    let invalid = || publications.error(c::ErrorCode::InvalidInput, "draft.registration");
    let id = child(operation, "record");
    let suffix = id.as_str().rsplit(':').next().expect("digest suffix");
    let (entry, generated_digest) = match &input.source_file {
        Some(file) => (path(&file.0).ok_or_else(invalid)?, None),
        None => {
            let entry = SourcePath {
                segments: vec![format!("migra-change-{suffix}.toml")],
            };
            let digest = scaffold(
                stores,
                roots,
                call,
                operation,
                entry.clone(),
                &format!("change_{suffix}"),
                publications,
                progress,
            )
            .await?;
            (entry, Some(digest))
        }
    };
    let first = capture(
        stores,
        roots,
        call,
        child(operation, "entry"),
        vec![request(entry.clone(), SourceRole::Change, generated_digest)],
        publications,
        progress,
    )
    .await?;
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "draft.original-source");
    let [original] = first.entries.as_slice() else {
        return Err(invalid());
    };
    if original.path != entry
        || original.role != SourceRole::Change
        || first.source_root.0 != roots.source_id().as_str()
    {
        return Err(invalid());
    }
    let bytes = read_entry(stores, original, call, publications).await?;
    let assets = asset_paths(&entry, &bytes, publications)?;
    let mut snapshot = if assets.is_empty() {
        first
    } else {
        let mut entries = vec![request(
            entry.clone(),
            SourceRole::Change,
            Some(
                w::codec::domain_digest(SourceRole::Change.digest_domain(), &bytes)
                    .expect("fixed change digest domain"),
            ),
        )];
        entries.extend(
            assets
                .into_iter()
                .map(|asset| request(asset, SourceRole::NativeAsset, None)),
        );
        capture(
            stores,
            roots,
            call,
            child(operation, "closure"),
            entries,
            publications,
            progress,
        )
        .await?
    };
    if snapshot.source_root.0 != roots.source_id().as_str() {
        return Err(invalid());
    }
    let original_source_digest = fingerprint(&mut snapshot.entries, publications)?;
    Ok(DraftRecord {
        kind: DraftKind::MigraDraft,
        format_version: 1,
        draft_id: w::OpaqueId(id.as_str().into()),
        project_id: w::OpaqueId(stores.project_id().as_str().into()),
        name: input.name.clone(),
        original_source_digest,
        graphs: vec![],
        working_source: WorkingSource {
            root_ref: snapshot.manifest,
            entry: VirtualPath(entry.segments.join("/")),
        },
        status: DraftStatus::Active,
        owning_worktree: Some(w::OpaqueId(roots.worktree_id().as_str().into())),
        base_candidate: None,
    })
}
