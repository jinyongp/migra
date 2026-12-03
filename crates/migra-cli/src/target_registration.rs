//! Capture the selected project's declarations under the original registration.
use crate::{environment_outcome::Progress, initialization_command::Publications};
use migra_app::{
    foundation::{MutationOutcome, PortError, UseCaseContext},
    management::{
        target_lifecycle::TargetChange,
        target_plan::TargetRegistration,
        target_read::{TargetLookup, TargetObservation, TargetReader},
    },
    storage::{
        BlobReadRequest, ProjectNameRead, ProjectStorePort, ReadRange, SourceSnapshotRequest,
    },
};
use migra_contracts::{
    self as w, EffectStatus,
    cli::{TargetRegisterInput, TargetState, TargetUpdateInput},
    codec::CodecFailure,
    commands::CodecError,
    documents::{AuthoredDocument, PROJECT_FILENAME},
    management_result::ManagementExpectedRevision,
    registry::BuiltinRegistry,
    storage::*,
};
use migra_core as c;
use migra_store::management::LocalManagementStore;

pub async fn current_target<E: Fn(CodecFailure) -> CodecError>(
    project: &dyn ProjectStorePort,
    artifacts: &dyn migra_app::storage::ArtifactStorePort,
    registry: &BuiltinRegistry<E>,
    authorization: &dyn migra_app::execution::AuthorizationPort,
    context: &UseCaseContext,
    scope: &c::ProjectId,
    target: &w::OpaqueId,
    expected: &w::Revision,
    publications: &Publications,
) -> Result<TargetObservation, PortError> {
    let target = w::raw_core::identity(target)
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "target.selector"))?;
    let found = TargetReader {
        project,
        artifacts,
        registry,
        authorization,
    }
    .lookup(context, scope, target)
    .await
    .map_err(|failure| crate::environment_command::read_failure(publications, failure))?;
    match found {
        TargetLookup::Found(observed) if &observed.revision == expected => Ok(observed),
        TargetLookup::Found(_) => {
            Err(publications.error(c::ErrorCode::Conflict, "target.revision"))
        }
        _ => Err(publications.error(c::ErrorCode::NotFound, "target.missing")),
    }
}

pub async fn update(
    stores: &LocalManagementStore,
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    context: &UseCaseContext,
    operation: &c::OperationId,
    observed: &TargetObservation,
    input: &TargetUpdateInput,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<TargetChange, PortError> {
    let TargetState::Active {
        name,
        adapter_id,
        connection_ref,
        scope_snapshots,
        ..
    } = &observed.record.state
    else {
        return Err(publications.error(c::ErrorCode::Conflict, "target.removed"));
    };
    let updated_name = input.name.clone().unwrap_or_else(|| name.clone());
    if updated_name.is_empty()
        || updated_name.len() > 4096
        || updated_name.chars().any(char::is_control)
    {
        return Err(publications.error(c::ErrorCode::InvalidInput, "target.name"));
    }
    let new_name_expected = if &updated_name == name {
        None
    } else {
        let selected = stores
            .projects
            .read_by_name(ProjectNameRead {
                project_id: stores.project_id().clone(),
                selector: ProjectUniqueSelector::TargetName {
                    name: updated_name.clone(),
                },
                ctx: context.call.clone(),
            })
            .await?;
        Some(match selected {
            ProjectNameLookup::Absent { .. } => ManagementExpectedRevision::Absent {},
            ProjectNameLookup::Available { index, .. } => ManagementExpectedRevision::Exact {
                revision: index.revision,
            },
            ProjectNameLookup::Bound { .. } => {
                return Err(publications.error(c::ErrorCode::Conflict, "target.name-in-use"));
            }
        })
    };
    let declarations = if input.connection_ref.is_some() || input.scope_refs.is_some() {
        let mut declared = capture(
            stores,
            roots,
            context,
            operation,
            &TargetRegisterInput {
                name: updated_name.clone(),
                adapter: adapter_id.clone(),
                connection_ref: input
                    .connection_ref
                    .clone()
                    .unwrap_or_else(|| connection_ref.clone()),
                scope_refs: input.scope_refs.clone().unwrap_or_else(|| {
                    scope_snapshots
                        .iter()
                        .map(|scope| scope.id.clone())
                        .collect()
                }),
            },
            publications,
            progress,
        )
        .await?;
        for current in &mut declared.scope_snapshots {
            if let Some(prior) = scope_snapshots
                .iter()
                .find(|prior| prior.id == current.id && prior.digest == current.digest)
            {
                current.revision = prior.revision.clone();
            }
        }
        Some(Box::new(declared))
    } else {
        None
    };
    Ok(TargetChange::Update {
        name: updated_name,
        declarations,
        new_name_expected,
    })
}

pub async fn check_name(
    project: &dyn ProjectStorePort,
    scope: &c::ProjectId,
    context: &UseCaseContext,
    input: &TargetRegisterInput,
    publications: &Publications,
) -> Result<ManagementExpectedRevision, PortError> {
    if [&input.name, &input.adapter, &input.connection_ref]
        .iter()
        .any(|value| value.is_empty() || value.len() > 4096 || value.contains('\0'))
        || input.scope_refs.len() > 128
        || (input.adapter == "postgresql" && input.scope_refs.is_empty())
    {
        return Err(publications.error(c::ErrorCode::InvalidInput, "target.registration"));
    }
    let observation = project
        .read_by_name(ProjectNameRead {
            project_id: scope.clone(),
            selector: ProjectUniqueSelector::TargetName {
                name: input.name.clone(),
            },
            ctx: context.call.clone(),
        })
        .await?;
    match observation {
        ProjectNameLookup::Absent { .. } => Ok(ManagementExpectedRevision::Absent {}),
        ProjectNameLookup::Available { index, .. } => Ok(ManagementExpectedRevision::Exact {
            revision: index.revision,
        }),
        _ => Err(publications.error(c::ErrorCode::Conflict, "target.name-in-use")),
    }
}

pub async fn capture(
    stores: &LocalManagementStore,
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    context: &UseCaseContext,
    operation: &c::OperationId,
    input: &TargetRegisterInput,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<TargetRegistration, PortError> {
    let snapshots = stores
        .sources
        .as_ref()
        .ok_or_else(|| publications.error(c::ErrorCode::Unavailable, "target.source-snapshot"))?;
    let key = w::codec::canonical_json(
        "migra/target-registration/1/jcs-rfc8785-v1",
        &serde_json::json!({"project":stores.project_id().as_str(), "operation":operation.as_str()}),
    ).map_err(|_| publications.error(c::ErrorCode::Internal, "target.registration-identity"))?;
    let short = &key.digest.0[7..];
    let snapshot_operation = w::raw_core::identity(&w::OpaqueId(format!("target-capture:{short}")))
        .map_err(|_| publications.error(c::ErrorCode::Internal, "target.registration-identity"))?;
    let path = SourcePath {
        segments: vec![PROJECT_FILENAME.into()],
    };
    const MAXIMUM: u64 = 1_048_576;
    let original = match snapshots
        .capture(SourceSnapshotRequest {
            operation_id: snapshot_operation,
            project_id: stores.project_id().clone(),
            worktree_id: roots.worktree_id(),
            root_locator: roots.source_id().clone(),
            entries: vec![SourceEntryRequest {
                path: path.clone(),
                role: SourceRole::ProjectConfig,
                expected_digest: None,
                max_bytes: w::UInt64Decimal(MAXIMUM.to_string()),
            }],
            ctx: context.call.clone(),
        })
        .await
    {
        MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
            progress.effect = Some(EffectStatus::Partial);
            value
        }
        MutationOutcome::Rejected { error } => {
            if error.retry == c::Retry::ReconcileFirst {
                progress.effect = Some(EffectStatus::Unknown);
            }
            return Err(error);
        }
        MutationOutcome::Unknown { .. } => {
            progress.effect = Some(EffectStatus::Unknown);
            return Err(
                publications.error(c::ErrorCode::Unavailable, "target.original-source-snapshot")
            );
        }
    };
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "target.source-snapshot");
    let manifest = w::raw_core::artifact(&original.manifest).map_err(|_| invalid())?;
    let stored = snapshots.read(manifest, context.call.clone()).await?;
    if stored.source_root.0 != roots.source_id().as_str()
        || stored.entries != original.entries
        || stored.manifest != original.manifest
    {
        return Err(invalid());
    }
    let [entry] = stored.entries.as_slice() else {
        return Err(invalid());
    };
    if entry.path != path || entry.role != SourceRole::ProjectConfig {
        return Err(invalid());
    }
    let blob = w::raw_core::blob(&entry.blob).map_err(|_| invalid())?;
    let length = blob.byte_length;
    if length == 0 || length > MAXIMUM {
        return Err(invalid());
    }
    let mut reader = stores
        .artifacts
        .open_blob(BlobReadRequest {
            blob,
            ctx: context.call.clone(),
        })
        .await?;
    let capture = async {
        let mut bytes = Vec::new();
        while (bytes.len() as u64) < length {
            let offset = bytes.len() as u64;
            let max_bytes = (length - offset).min(65536);
            let part = reader.read(ReadRange { offset, max_bytes }).await?;
            if part.offset != offset
                || part.bytes.is_empty()
                || part.bytes.len() as u64 > max_bytes
                || part.end != (offset + part.bytes.len() as u64 == length)
            {
                return Err(invalid());
            }
            bytes.extend(part.bytes);
        }
        Ok::<_, PortError>(bytes)
    }
    .await;
    let close = reader.close().await;
    let bytes = match (capture, close) {
        (Err(mut error), Err(close)) => {
            error.diagnostics.extend(close.diagnostics);
            return Err(error);
        }
        (Err(error), _) | (_, Err(error)) => return Err(error),
        (Ok(bytes), Ok(())) => bytes,
    };
    if w::codec::sha256(&bytes) != entry.blob.digest {
        return Err(invalid());
    }
    let parsed = migra_authoring::toml::read(&bytes, Default::default())
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "target.project-config"))?;
    let AuthoredDocument::Project(document) = parsed.document else {
        return Err(publications.error(c::ErrorCode::InvalidInput, "target.project-config"));
    };
    if document.project_id.0 != stores.project_id().as_str() || document.store_ref.0 != "local" {
        return Err(publications.error(c::ErrorCode::Conflict, "target.project-config-identity"));
    }
    if !migra_authoring::project::check(&document).is_empty() {
        return Err(publications.error(c::ErrorCode::InvalidInput, "target.project-declarations"));
    }
    let scope_snapshots =
        migra_authoring::project::target_scopes(&document, input, &entry.source_revision).map_err(
            |_| publications.error(c::ErrorCode::InvalidInput, "target.connection-or-scope"),
        )?;
    Ok(TargetRegistration {
        id: w::OpaqueId(format!("target:{short}")),
        name: input.name.clone(),
        adapter_id: input.adapter.clone(),
        connection_ref: input.connection_ref.clone(),
        connection_snapshot: stored.manifest,
        connection_revision: entry.source_revision.clone(),
        scope_snapshots,
    })
}
