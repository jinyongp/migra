//! Read, export and restore verified project artifacts without invoking a target.
use crate::{
    archive_file, build_artifacts as objects, build_command, environment_outcome::Progress,
    initialization_command::Publications, local_project::LocalProjectOwner,
};
use migra_app::{
    foundation::{CallContext, PortError, UseCaseContext},
    storage::{ProjectRecordRead, ProjectRecordScan, ProjectRecordWrite},
};
use migra_contracts::{
    self as w, ArtifactRef, Nullable, OpaqueId,
    cli::{
        ArtifactInput, ArtifactLocation, ArtifactOrigin, ArtifactPublishInput, ArtifactPublishView,
        ArtifactView, Availability, FileResult, FormatRevisionOne, LocationKind,
        MutationDisposition, MutationResult, Page, PageInput,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    protocol::{FrozenProtocolArtifact, ProtocolCodec},
    registry::BuiltinRegistry,
    storage::{
        ArtifactIndexKind, ArtifactIndexRecord, NamedArtifactRefKind, NamedArtifactRefRecord,
        ProjectRecord, ProjectRecordFilter, ProjectRecordKey, ProjectRecordNamespace,
        ResourceState, ResourceSubject,
    },
};
use migra_core::{self as c, ErrorCode};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::LocalManagementStore;
use std::path::Path;

fn damaged(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "artifact.retained-record")
}

pub(crate) async fn resolve<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    artifact: &ArtifactInput,
    call: &CallContext,
    publications: &Publications,
) -> Result<(ArtifactRef, Option<ProjectRecord>), PortError> {
    match artifact {
        ArtifactInput::Exact { artifact } => Ok((artifact.clone(), None)),
        ArtifactInput::Registered {
            id,
            expected_revision,
        } => {
            w::raw_core::name(&w::domain::Name(id.clone())).map_err(|_| {
                publications.error(ErrorCode::InvalidInput, "artifact.reference-name")
            })?;
            let row = lookup(
                stores,
                ProjectRecordKey::ArtifactNamedRef { name: id.clone() },
                call,
            )
            .await?
            .ok_or_else(|| publications.error(ErrorCode::NotFound, "artifact.reference"))?;
            if expected_revision
                .as_ref()
                .is_some_and(|revision| revision != &row.revision)
            {
                return Err(publications.error(ErrorCode::Conflict, "artifact.reference-revision"));
            }
            let artifact = if row.payload.kind == "migra.artifact_ref" {
                let ArtifactDocument::NamedArtifactRef(named) =
                    objects::document(stores, registry, &row.payload, call, publications).await?
                else {
                    return Err(damaged(publications));
                };
                if named.name != *id {
                    return Err(damaged(publications));
                }
                named.artifact.clone()
            } else {
                row.payload.clone()
            };
            Ok((artifact, Some(row)))
        }
    }
}

pub(crate) async fn show<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    artifact: &ArtifactInput,
    call: &CallContext,
    publications: &Publications,
) -> Result<ArtifactView, PortError> {
    let (artifact, alias) = resolve(registry, stores, artifact, call, publications).await?;
    let index = index_row(stores, &artifact, call)
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "artifact.index"))?;
    let alias = alias.and_then(|row| match row.key {
        ProjectRecordKey::ArtifactNamedRef { name } => Some(name),
        _ => None,
    });
    view(registry, stores, index, alias, call, publications).await
}

pub(crate) async fn list<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    page: &PageInput,
    call: &CallContext,
    publications: &Publications,
) -> Result<Page<ArtifactView>, PortError> {
    let listed = stores
        .projects
        .scan(ProjectRecordScan {
            project_id: stores.project_id().clone(),
            filter: ProjectRecordFilter {
                namespace: ProjectRecordNamespace::ArtifactIndex,
                ids: vec![],
                kind: Some("migra.artifact_index".into()),
            },
            page_size: crate::history_query::limit(page, call, publications)?,
            cursor: page
                .cursor
                .as_ref()
                .map(w::raw_core::identity)
                .transpose()
                .map_err(|_| publications.error(ErrorCode::InvalidInput, "artifact.cursor"))?,
            ctx: call.clone(),
        })
        .await?;
    let mut items = Vec::with_capacity(listed.items.len());
    for row in listed.items {
        items.push(view(registry, stores, row, None, call, publications).await?);
    }
    crate::history_query::page(
        stores,
        items,
        listed.generation,
        listed.next_cursor,
        "artifact_key",
        publications,
    )
}

pub(crate) async fn export<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    artifact: &ArtifactInput,
    destination: &Path,
    request_id: &mut Option<OpaqueId>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<FileResult, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let call = &context.call;
    let operation = operation(stores, "artifact-export", request_id, call, publications)?;
    let (root, _) = resolve(registry, stores, artifact, call, publications).await?;
    let bytes = archive_file::capture(registry, stores, &root, call, publications).await?;
    crate::report_command::write_output(
        host,
        stores,
        context,
        destination,
        operation,
        "migra.export_bundle",
        &root,
        &bytes,
        publications,
        progress,
    )
    .await
}

pub(crate) async fn import<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    content: &[u8],
    request_id: &mut Option<OpaqueId>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<MutationResult<ArtifactView>, PortError> {
    let call = &context.call;
    let archive = archive_file::read(registry, content, publications)?;
    let operation = operation(stores, "artifact-import", request_id, call, publications)?;
    for requirement in &archive.manifest.closure.runtimes {
        if !stores
            .observe_resource(
                &ResourceSubject::RuntimeBytes {
                    requirement: requirement.clone(),
                },
                call,
            )?
            .is_some_and(|entry| matches!(entry.state, ResourceState::Available {}))
        {
            return Err(publications.error(ErrorCode::NotFound, "artifact.required-runtime"));
        }
    }
    for artifact in &archive.manifest.closure.protected_dependencies {
        if !stores
            .observe_resource(
                &ResourceSubject::Artifact {
                    artifact: artifact.clone(),
                },
                call,
            )?
            .is_some_and(|entry| matches!(entry.state, ResourceState::Available {}))
        {
            return Err(publications.error(ErrorCode::NotFound, "artifact.required-release"));
        }
    }
    let root = &archive.manifest.root;
    let was_indexed = index_row(stores, root, call).await?.is_some();
    let intent_key = ProjectRecordKey::ArtifactNamedRef {
        name: format!(
            "migra.artifact-import.{}",
            &w::codec::sha256(operation.as_str().as_bytes()).0[7..]
        ),
    };
    let saved = lookup(stores, intent_key.clone(), call).await?;
    let digest = w::codec::sha256(content);
    let initially_indexed = if let Some(saved) = &saved {
        let ArtifactDocument::Data(data) =
            objects::document(stores, registry, &saved.payload, call, publications).await?
        else {
            return Err(damaged(publications));
        };
        let raw = serde_json::to_value(data).map_err(|_| damaged(publications))?;
        if raw["input"] != digest.0 {
            return Err(publications.error(ErrorCode::Conflict, "artifact.original-import"));
        }
        raw["already_indexed"]
            .as_bool()
            .ok_or_else(|| damaged(publications))?
    } else {
        let intent = objects::freeze(
            registry,
            "migra.data",
            serde_json::json!({
                "input": digest, "already_indexed": was_indexed,
            }),
            publications,
        )?;
        put(
            registry,
            stores,
            &operation,
            intent_key,
            &intent,
            c::ExpectedRevision::Absent,
            call,
            publications,
            progress,
        )
        .await?;
        was_indexed
    };
    for (blob, bytes) in &archive.blobs {
        crate::documents::mutation::upload(
            stores,
            &operation,
            blob,
            bytes,
            call,
            publications,
            progress,
        )
        .await?;
    }
    for object in &archive.artifacts {
        match objects::read(stores, object.artifact(), call, publications).await {
            Ok(bytes) if bytes == object.bytes() => {}
            Ok(_) => return Err(damaged(publications)),
            Err(error) if error.code == ErrorCode::NotFound => {
                objects::publish(
                    stores,
                    registry,
                    &operation,
                    object,
                    call,
                    publications,
                    progress,
                )
                .await?;
            }
            Err(error) => return Err(error),
        }
    }
    let row = index(
        registry,
        stores,
        &operation,
        root,
        ArtifactOrigin::Imported,
        call,
        publications,
        progress,
    )
    .await?;
    let revision = row.revision.clone();
    let artifact = view(registry, stores, row, None, call, publications).await?;
    progress.replayed = saved.is_some() && was_indexed;
    progress.completed = true;
    progress.effect = Some(if progress.replayed || initially_indexed {
        w::EffectStatus::None
    } else {
        w::EffectStatus::Complete
    });
    Ok(MutationResult {
        resource: Nullable::Value(artifact),
        revision: Nullable::Value(revision),
        disposition: if initially_indexed {
            MutationDisposition::Unchanged
        } else {
            MutationDisposition::Committed
        },
        replayed: progress.replayed,
        receipt_ref: Nullable::Null,
        recovery: Nullable::Null,
    })
}

pub(crate) async fn publish<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    input: &ArtifactPublishInput,
    request_id: &mut Option<OpaqueId>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<MutationResult<ArtifactPublishView>, PortError> {
    let call = &context.call;
    if input.ref_name.starts_with("migra.")
        || w::raw_core::name(&w::domain::Name(input.ref_name.clone())).is_err()
    {
        return Err(publications.error(ErrorCode::InvalidInput, "artifact.reference-name"));
    }
    let operation = operation(stores, "artifact-publish", request_id, call, publications)?;
    let key = ProjectRecordKey::ArtifactNamedRef {
        name: input.ref_name.clone(),
    };
    if lookup(stores, key.clone(), call)
        .await?
        .is_some_and(|entry| entry.payload.kind != "migra.artifact_ref")
    {
        return Err(publications.error(ErrorCode::Conflict, "artifact.reference-reserved"));
    }
    let (artifact, _) = resolve(registry, stores, &input.artifact, call, publications).await?;
    if index_row(stores, &artifact, call).await?.is_none() {
        return Err(publications.error(ErrorCode::NotFound, "artifact.index"));
    }
    let expected = input
        .if_revision
        .as_ref()
        .map(w::raw_core::revision)
        .transpose()
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "artifact.reference-revision"))?
        .map_or(c::ExpectedRevision::Absent, |revision| {
            c::ExpectedRevision::Exact { revision }
        });
    let reference = objects::freeze(
        registry,
        "migra.artifact_ref",
        serde_json::to_value(NamedArtifactRefRecord {
            kind: NamedArtifactRefKind::ArtifactRef,
            format_version: 1,
            name: input.ref_name.clone(),
            artifact: artifact.clone(),
        })
        .map_err(|_| damaged(publications))?,
        publications,
    )?;
    let row = put(
        registry,
        stores,
        &operation,
        key,
        &reference,
        expected,
        call,
        publications,
        progress,
    )
    .await?;
    if row.payload != *reference.artifact() {
        return Err(damaged(publications));
    }
    progress.completed = true;
    progress.effect = Some(w::EffectStatus::Complete);
    Ok(MutationResult {
        resource: Nullable::Value(ArtifactPublishView {
            ref_name: input.ref_name.clone(),
            artifact,
            revision: row.revision.clone(),
        }),
        revision: Nullable::Value(row.revision),
        disposition: MutationDisposition::Committed,
        replayed: false,
        receipt_ref: Nullable::Null,
        recovery: Nullable::Null,
    })
}

pub(crate) async fn index<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    operation: &c::OperationId,
    artifact: &ArtifactRef,
    origin: ArtifactOrigin,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<ProjectRecord, PortError> {
    let key = ProjectRecordKey::ArtifactIndex {
        artifact: artifact.clone(),
    };
    if let Some(existing) = lookup(stores, key.clone(), call).await? {
        return Ok(existing);
    }
    let now = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "artifact.clock"))?;
    let pin =
        build_command::retain(stores, operation, artifact, call, publications, progress).await?;
    let doc = objects::freeze(
        registry,
        "migra.artifact_index",
        serde_json::to_value(ArtifactIndexRecord {
            kind: ArtifactIndexKind::ArtifactIndex,
            format_revision: FormatRevisionOne(1),
            artifact: artifact.clone(),
            origin,
            created_at: w::domain::Timestamp(now.utc.as_str().into()),
            project_pin: OpaqueId(pin.as_str().into()),
        })
        .map_err(|_| damaged(publications))?,
        publications,
    )?;
    match put(
        registry,
        stores,
        operation,
        key.clone(),
        &doc,
        c::ExpectedRevision::Absent,
        call,
        publications,
        progress,
    )
    .await
    {
        Err(error) if error.code == ErrorCode::Conflict => {
            lookup(stores, key, call).await?.ok_or(error)
        }
        result => result,
    }
}

async fn lookup(
    stores: &LocalManagementStore,
    key: ProjectRecordKey,
    call: &CallContext,
) -> Result<Option<ProjectRecord>, PortError> {
    stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key,
            ctx: call.clone(),
        })
        .await
}

async fn index_row(
    stores: &LocalManagementStore,
    artifact: &ArtifactRef,
    call: &CallContext,
) -> Result<Option<ProjectRecord>, PortError> {
    lookup(
        stores,
        ProjectRecordKey::ArtifactIndex {
            artifact: artifact.clone(),
        },
        call,
    )
    .await
}

async fn view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    row: ProjectRecord,
    alias: Option<String>,
    call: &CallContext,
    publications: &Publications,
) -> Result<ArtifactView, PortError> {
    let ArtifactDocument::ArtifactIndex(index) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(damaged(publications));
    };
    if row.key
        != (ProjectRecordKey::ArtifactIndex {
            artifact: index.artifact.clone(),
        })
    {
        return Err(damaged(publications));
    }
    let state = stores.observe_resource(
        &ResourceSubject::Artifact {
            artifact: index.artifact.clone(),
        },
        call,
    )?;
    let available = state
        .as_ref()
        .is_some_and(|state| matches!(state.state, ResourceState::Available {}));
    let mut closure = state
        .into_iter()
        .flat_map(|row| row.closure_members)
        .filter_map(|item| match item {
            ResourceSubject::Artifact { artifact } if artifact != index.artifact => Some(artifact),
            _ => None,
        })
        .collect::<Vec<_>>();
    closure.sort_by(|left, right| left.digest.0.cmp(&right.digest.0));
    let pin = stores
        .pins
        .read(
            w::raw_core::identity(&index.project_pin).map_err(|_| damaged(publications))?,
            call.clone(),
        )
        .await?
        .ok_or_else(|| damaged(publications))?;
    if pin.subject
        != (ResourceSubject::Artifact {
            artifact: index.artifact.clone(),
        })
        || !matches!(pin.owner, w::storage::PinOwner::ProjectLock { ref project_id, .. } if project_id.0 == stores.project_id().as_str())
    {
        return Err(damaged(publications));
    }
    let pin_state = match pin.state {
        w::storage::PinState::Pending { .. } => w::release::PinState::Pending,
        w::storage::PinState::Active { .. } => w::release::PinState::Active,
        w::storage::PinState::Held { .. } => w::release::PinState::Held,
        w::storage::PinState::Released { .. } => w::release::PinState::Released,
    };
    Ok(ArtifactView {
        r#ref: index.artifact,
        display_name: alias.map_or(Nullable::Null, Nullable::Value),
        created_at: index.created_at,
        origin: index.origin,
        closure,
        locations: vec![ArtifactLocation {
            id: "project.objects".into(),
            kind: LocationKind::Hot,
            availability: if available {
                Availability::Available
            } else {
                Availability::Unavailable
            },
        }],
        pins: vec![w::release::PinSummary {
            id: pin.id,
            state: pin_state,
            owner_kind: w::release::PinOwnerKind::ProjectLock,
            revision: pin.revision,
        }],
    })
}

pub(crate) async fn put<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    operation: &c::OperationId,
    key: ProjectRecordKey,
    artifact: &FrozenProtocolArtifact,
    expected: c::ExpectedRevision,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<ProjectRecord, PortError> {
    objects::publish(
        stores,
        registry,
        operation,
        artifact,
        call,
        publications,
        progress,
    )
    .await?;
    let pin = build_command::retain(
        stores,
        operation,
        artifact.artifact(),
        call,
        publications,
        progress,
    )
    .await?;
    let references = ProtocolCodec::new(registry)
        .artifact_references(artifact.artifact(), artifact.bytes(), objects::limits())
        .map_err(|_| damaged(publications))?;
    let subject = match &key {
        ProjectRecordKey::ArtifactIndex { artifact } => &artifact.digest.0,
        ProjectRecordKey::ArtifactNamedRef { name } => name,
        ProjectRecordKey::RequestReceipt { id } => &id.0,
        _ => return Err(damaged(publications)),
    };
    let write_operation = objects::address(operation, "artifact-project-record", subject);
    build_command::effect(
        stores
            .projects
            .compare_put(ProjectRecordWrite {
                project_id: stores.project_id().clone(),
                key,
                schema: w::raw_core::schema(artifact.schema())
                    .map_err(|_| damaged(publications))?,
                payload: w::raw_core::artifact(artifact.artifact())
                    .map_err(|_| damaged(publications))?,
                operation_id: write_operation,
                references,
                expected,
                runtime_pin_ids: vec![pin],
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )
}

pub(crate) fn operation(
    stores: &LocalManagementStore,
    kind: &str,
    request_id: &mut Option<OpaqueId>,
    call: &CallContext,
    publications: &Publications,
) -> Result<c::OperationId, PortError> {
    let request = request_id
        .get_or_insert_with(|| OpaqueId(format!("{kind}:{}", call.correlation_id.as_str())));
    let encoded = w::codec::canonical_json(
        "migra/artifact-operation/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "project": stores.project_id().as_str(), "request": request, "operation": kind,
        }),
    )
    .map_err(|_| damaged(publications))?;
    w::raw_core::identity(&OpaqueId(format!("{kind}:{}", &encoded.digest.0[7..])))
        .map_err(|_| damaged(publications))
}
