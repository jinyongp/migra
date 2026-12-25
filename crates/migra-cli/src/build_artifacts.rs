//! Exact artifact reads and dependency-first publication for static builds.
use crate::{environment_outcome::Progress, initialization_command::Publications};
use migra_app::{
    foundation::{CallContext, MutationOutcome, PortError},
    management::publication::{RecordPublicationOutcome, RecordPublicationPlan},
    storage::{ArtifactReadRequest, ArtifactReader, ReadRange, StoreOperationObservation},
};
use migra_contracts::{
    self as w,
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, CodecErrorCode, CodecLimits},
    protocol::{FrozenProtocolArtifact, ProtocolCodec},
    registry::BuiltinRegistry,
    storage::{ArtifactPublication, ResourceSubject, StoreOperationResult, StoredClosure},
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_store::management::LocalManagementStore;
use std::collections::{BTreeMap, BTreeSet};

/// The largest document that one artifact holds.
pub(crate) const MAX_BYTES: u64 = 1_048_576;

pub fn limits() -> CodecLimits {
    CodecLimits {
        max_bytes: w::UInt64Decimal(MAX_BYTES.to_string()),
        max_depth: 64,
        max_items: w::UInt64Decimal("10000".into()),
    }
}

pub fn address(parent: &c::OperationId, phase: &str, subject: &str) -> c::OperationId {
    let mut key = parent.as_str().as_bytes().to_vec();
    key.extend_from_slice(b"\0");
    key.extend_from_slice(phase.as_bytes());
    key.extend_from_slice(b"\0");
    key.extend_from_slice(subject.as_bytes());
    let digest = w::codec::sha256(&key);
    StandardScalars
        .identity(format!("build:{phase}:{}", &digest.0[7..]))
        .expect("fixed build operation identity")
}

/// All projects of one home share the catalog of artifacts, and may use the
/// same request ID. A name in that catalog says whose it is.
pub(crate) fn shared(project: &c::ProjectId, operation: &c::OperationId) -> c::OperationId {
    address(operation, "project", project.as_str())
}

pub(crate) fn publication(
    stores: &LocalManagementStore,
    operation: &c::OperationId,
    artifact: &w::ArtifactRef,
) -> c::OperationId {
    address(
        &shared(stores.project_id(), operation),
        "publish",
        &artifact.digest.0,
    )
}

/// All `length` bytes, or none if the reader does not deliver them in order.
pub(crate) async fn capture(
    reader: &mut dyn ArtifactReader,
    length: u64,
) -> Result<Option<Vec<u8>>, PortError> {
    let mut bytes = Vec::with_capacity(length as usize);
    while (bytes.len() as u64) < length {
        let offset = bytes.len() as u64;
        let max_bytes = 65_536.min(length - offset);
        let chunk = reader.read(ReadRange { offset, max_bytes }).await?;
        if chunk.offset != offset
            || chunk.bytes.is_empty()
            || chunk.bytes.len() as u64 > max_bytes
            || chunk.end != (offset + chunk.bytes.len() as u64 == length)
        {
            return Ok(None);
        }
        bytes.extend(chunk.bytes);
    }
    Ok(Some(bytes))
}

pub async fn read(
    stores: &LocalManagementStore,
    reference: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<u8>, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "build.artifact-read");
    let artifact = w::raw_core::artifact(reference).map_err(|_| invalid())?;
    let length = artifact.byte_length;
    if length == 0 || length > MAX_BYTES {
        return Err(publications.error(c::ErrorCode::BudgetExceeded, "build.artifact-bytes"));
    }
    let mut reader = stores
        .artifacts
        .open_artifact(ArtifactReadRequest {
            artifact,
            ctx: call.clone(),
        })
        .await?;
    let captured = capture(reader.as_mut(), length)
        .await
        .and_then(|bytes| bytes.ok_or_else(invalid));
    match (captured, reader.close().await) {
        (Ok(bytes), Ok(())) => Ok(bytes),
        (Err(mut error), Err(close)) => {
            error.diagnostics.extend(close.diagnostics);
            Err(error)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

pub async fn document<E: Fn(CodecFailure) -> CodecError>(
    stores: &LocalManagementStore,
    registry: &BuiltinRegistry<E>,
    reference: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<ArtifactDocument, PortError> {
    let bytes = read(stores, reference, call, publications).await?;
    ProtocolCodec::new(registry)
        .verify_artifact(reference, &bytes, limits())
        .map(|doc| doc.value)
        .map_err(|cause| refused(cause, "build.artifact-format", publications))
}

/// A record over the artifact limits is too large, not damaged.
fn refused(cause: CodecError, record: &'static str, publications: &Publications) -> PortError {
    match cause.code {
        CodecErrorCode::ResourceLimit => {
            publications.error(c::ErrorCode::BudgetExceeded, "build.artifact-size")
        }
        _ => publications.error(c::ErrorCode::IntegrityFailed, record),
    }
}

pub fn freeze<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    kind: &str,
    value: serde_json::Value,
    publications: &Publications,
) -> Result<FrozenProtocolArtifact, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "build.artifact-format");
    let domain = format!(
        "migra/{}/1/jcs-rfc8785-v1",
        kind.strip_prefix("migra.").ok_or_else(invalid)?
    );
    let doc = w::codec::canonical_json(&domain, &value).map_err(|_| invalid())?;
    ProtocolCodec::new(registry)
        .freeze_artifact(
            &w::ArtifactRef {
                kind: kind.into(),
                format_revision: 1,
                digest: doc.digest,
                byte_length: w::UInt64Decimal(doc.bytes.len().to_string()),
            },
            &doc.bytes,
            limits(),
        )
        .map_err(|cause| refused(cause, "build.artifact-format", publications))
}

pub async fn publish<E: Fn(CodecFailure) -> CodecError>(
    stores: &LocalManagementStore,
    registry: &BuiltinRegistry<E>,
    operation: &c::OperationId,
    record: &FrozenProtocolArtifact,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<ArtifactPublication, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "build.artifact-closure");
    let refs = ProtocolCodec::new(registry)
        .artifact_references(record.artifact(), record.bytes(), limits())
        .map_err(|cause| refused(cause, "build.artifact-closure", publications))?;
    let mut closure = StoredClosure {
        root: record.artifact().clone(),
        artifacts: vec![],
        blobs: vec![w::BlobRef {
            digest: w::codec::sha256(record.bytes()),
            byte_length: record.artifact().byte_length.clone(),
        }],
        runtimes: vec![],
        protected_dependencies: vec![],
        digest: w::codec::sha256(b""),
    };
    for dependency in refs {
        match dependency {
            ResourceSubject::Artifact { artifact } => closure.protected_dependencies.push(artifact),
            ResourceSubject::Blob { blob } => {
                if !closure.blobs.contains(&blob) {
                    closure.blobs.push(blob);
                }
            }
            ResourceSubject::RuntimeBytes { requirement } => closure.runtimes.push(requirement),
            _ => return Err(invalid()),
        }
    }
    let closure = w::storage_codec::seal_stored_closure(closure).map_err(|_| invalid())?;
    let plan = RecordPublicationPlan {
        upload_operation: address(
            &shared(stores.project_id(), operation),
            "upload",
            &record.artifact().digest.0,
        ),
        publication_operation: publication(stores, operation, record.artifact()),
        record,
        closure: closure.clone(),
    };
    let expected = stores.publication_expected(&closure, call)?;
    progress.effect = Some(w::EffectStatus::Unknown);
    let published = match plan
        .execute_expected(stores.artifacts.as_ref(), call, expected)
        .await
    {
        RecordPublicationOutcome::Original(StoreOperationObservation::Committed {
            result: StoreOperationResult::ArtifactPublished { publication },
            ..
        })
        | RecordPublicationOutcome::ArtifactSubmitted {
            original:
                MutationOutcome::Committed {
                    value: publication, ..
                }
                | MutationOutcome::Unchanged {
                    value: publication, ..
                },
            ..
        } => publication,
        RecordPublicationOutcome::Failed { original, .. }
        | RecordPublicationOutcome::ArtifactSubmitted {
            original: MutationOutcome::Rejected { error: original },
            ..
        } => {
            if original.retry != c::Retry::ReconcileFirst {
                progress.effect = Some(w::EffectStatus::Partial);
            }
            return Err(original);
        }
        _ => {
            return Err(publications.error(c::ErrorCode::Unavailable, "build.artifact-publication"));
        }
    };
    if published.artifact != *record.artifact() || published.closure != closure {
        return Err(invalid());
    }
    progress.effect = Some(w::EffectStatus::Partial);
    Ok(published)
}

pub async fn publish_candidate<E: Fn(CodecFailure) -> CodecError>(
    stores: &LocalManagementStore,
    registry: &BuiltinRegistry<E>,
    operation: &c::OperationId,
    candidate: migra_authoring::static_compile::StaticCandidate,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<(w::ArtifactRef, w::ArtifactRef), PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "build.candidate-closure");
    let root =
        w::semantic_json::artifact_ref(&candidate.bundle.candidate).map_err(|_| invalid())?;
    let compilation =
        w::semantic_json::artifact_ref(&candidate.compilation).map_err(|_| invalid())?;
    for blob in &candidate.bundle.blobs {
        crate::documents::mutation::upload(
            stores,
            operation,
            &w::semantic_json::blob_ref(&blob.reference).map_err(|_| invalid())?,
            &blob.bytes,
            call,
            publications,
            progress,
        )
        .await?;
    }
    publish_fixed(
        stores,
        registry,
        operation,
        &candidate.objects,
        vec![candidate.bundle.candidate.clone(), candidate.compilation],
        progress.reporting(call, publications),
    )
    .await?;
    Ok((root, compilation))
}

pub(crate) async fn publish_fixed<E: Fn(CodecFailure) -> CodecError>(
    stores: &LocalManagementStore,
    registry: &BuiltinRegistry<E>,
    operation: &c::OperationId,
    fixed: &[migra_authoring::SchemaValidationBytes],
    mut queue: Vec<c::ArtifactRef>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<(), PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "build.candidate-closure");
    let refuse = |cause| refused(cause, "build.candidate-closure", publications);
    let objects: BTreeMap<_, _> = fixed
        .iter()
        .map(|object| (&object.reference, object.bytes.as_slice()))
        .collect();
    let mut reachable = BTreeMap::new();
    let protocol = ProtocolCodec::new(registry);
    while let Some(reference) = queue.pop() {
        if reachable.contains_key(&reference) {
            continue;
        }
        let bytes = objects.get(&reference).ok_or_else(invalid)?;
        let wire = w::semantic_json::artifact_ref(&reference).map_err(|_| invalid())?;
        let object = protocol
            .freeze_artifact(&wire, bytes, limits())
            .map_err(refuse)?;
        let mut dependencies = BTreeSet::new();
        for subject in protocol
            .artifact_references(&wire, bytes, limits())
            .map_err(refuse)?
        {
            if let ResourceSubject::Artifact { artifact } = subject {
                let dependency = w::raw_core::artifact(&artifact).map_err(|_| invalid())?;
                if objects.contains_key(&dependency) {
                    dependencies.insert(dependency);
                }
            }
        }
        queue.extend(dependencies.iter().cloned());
        reachable.insert(reference, (object, dependencies));
    }
    let mut published = BTreeSet::new();
    while !reachable.is_empty() {
        let next = reachable
            .iter()
            .find(|(_, (_, dependencies))| dependencies.is_subset(&published))
            .map(|(reference, _)| reference.clone())
            .ok_or_else(invalid)?;
        let (record, _) = reachable.remove(&next).expect("observed next artifact");
        match read(stores, record.artifact(), call, publications).await {
            Ok(existing) if existing == record.bytes() => {}
            Ok(_) => return Err(invalid()),
            Err(error) if error.code == c::ErrorCode::NotFound => {
                publish(
                    stores,
                    registry,
                    operation,
                    &record,
                    call,
                    publications,
                    progress,
                )
                .await?;
            }
            Err(error) => return Err(error),
        }
        published.insert(next);
    }
    Ok(())
}
