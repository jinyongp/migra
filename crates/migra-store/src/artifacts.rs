//! Artifact publication composes fixed byte admission, retention closure,
//! immutable native materialization and one authoritative catalog commit.
use crate::{
    admission::ArtifactAdmission,
    blobs::{LocalBlobs, complete},
    bridge,
    catalog::CatalogChanges,
    closure,
    diagnostics::*,
    errors::ObjectValidationError,
    objects::ObjectPublication,
};
use migra_app::{
    foundation::*,
    storage::{
        ArtifactPublishRequest, ArtifactReadRequest, ArtifactReader, ArtifactStorePort,
        BlobReadRequest, BlobUpload, ReadRange, StoreOperationObservation, UploadBegin,
    },
};
use migra_catalog::CatalogView;
use migra_contracts::{self as wire, codec, storage::*};
use migra_core::{self as core, ScalarSemantics, StandardScalars};
use migra_platform::NativeDurability;
use std::sync::Arc;

mod evidence;

pub struct LocalArtifacts<V, E: StoreDiagnostics, A> {
    pub(crate) blobs: Arc<LocalBlobs<V, E>>,
    admission: A,
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static, A: ArtifactAdmission>
    LocalArtifacts<V, E, A>
{
    pub fn new(blobs: Arc<LocalBlobs<V, E>>, admission: A) -> Self {
        Self { blobs, admission }
    }
    fn validation(
        &self,
        reason: ObjectValidationError,
        operation: &core::OperationId,
        subject: &ResourceSubject,
        call: &CallContext,
    ) -> PortError {
        self.blobs
            .coordinator
            .diagnostics
            .issue(StoreDiagnosticRequest {
                source: StoreFailureSource::Validation(reason),
                scope: StoreDiagnosticScope::DescriptorAdmission,
                phase: core::Phase::BeforeDispatch,
                operation_id: Some(operation.clone()),
                subject: Some(subject.clone()),
                call: call.clone(),
            })
    }
    async fn publish_inner(
        &self,
        request: ArtifactPublishRequest,
    ) -> MutationOutcome<ArtifactPublication> {
        let subject = ResourceSubject::Artifact {
            artifact: bridge::artifact(&request.artifact),
        };
        let closed = match closure::verify(&request.closure) {
            Ok(closure)
                if closure.root == bridge::artifact(&request.artifact)
                    && closure.blobs.contains(&bridge::blob(&request.content)) =>
            {
                closure
            }
            Ok(_) => {
                return MutationOutcome::Rejected {
                    error: self.validation(
                        ObjectValidationError::SubjectMismatch,
                        &request.operation_id,
                        &subject,
                        &request.ctx,
                    ),
                };
            }
            Err(reason) => {
                return MutationOutcome::Rejected {
                    error: self.validation(reason, &request.operation_id, &subject, &request.ctx),
                };
            }
        };
        let meaning = match codec::canonical_json(
            "migra/artifact-publication/1/jcs-rfc8785-v1",
            &serde_json::json!({
                "artifact": bridge::artifact(&request.artifact), "content": bridge::blob(&request.content),
                "closure": closed, "expected": bridge::expected(request.expected.clone()),
            }),
        ) {
            Ok(document) => document.digest,
            Err(_) => {
                return MutationOutcome::Rejected {
                    error: self.validation(
                        ObjectValidationError::InvalidDescriptor,
                        &request.operation_id,
                        &subject,
                        &request.ctx,
                    ),
                };
            }
        };
        let coordinator = &self.blobs.coordinator;
        let original = coordinator.lookup(request.operation_id.clone(), &request.ctx);
        // The expected revision is what the first attempt saw. Until it ends, a
        // retry sees what that attempt or another publication left behind.
        let repeated = matches!(original, Ok(CatalogOperationObservation::NotRecorded {}))
            && match coordinator
                .lookup(bridge::child(&request.operation_id, "intent"), &request.ctx)
            {
                Ok(CatalogOperationObservation::Committed { commit, .. }) => matches!(
                    commit.store_result.as_deref(),
                    Some(StoreOperationResult::RequestReserved { request: recorded })
                        if matches!(recorded.as_ref(), StorageRequestDocument::ArtifactPublication { artifact, content, closure, .. }
                            if *artifact == bridge::artifact(&request.artifact)
                                && *content == bridge::blob(&request.content)
                                && *closure == closed)
                ),
                Ok(_) => false,
                Err(error) => return MutationOutcome::Rejected { error },
            };
        if !repeated
            && let Err(error) = coordinator.reserve_document(
                &request.operation_id,
                meaning.clone(),
                StorageRequestDocument::ArtifactPublication {
                    operation_id: migra_contracts::OpaqueId(request.operation_id.as_str().into()),
                    artifact: bridge::artifact(&request.artifact),
                    content: bridge::blob(&request.content),
                    closure: closed.clone(),
                    expected: bridge::expected(request.expected.clone()),
                },
                &request.ctx,
            )
        {
            return MutationOutcome::Rejected { error };
        }
        match original {
            Ok(CatalogOperationObservation::Committed { commit, .. }) => {
                let Some(StoreOperationResult::ArtifactPublished { publication }) =
                    commit.store_result.map(|result| *result)
                else {
                    return MutationOutcome::Rejected {
                        error: self.blobs.coordinator.invalid(
                            CatalogErrorCode::Conflict,
                            "The original operation belongs to another storage workflow.",
                            Some(request.operation_id),
                            &request.ctx,
                        ),
                    };
                };
                let revision = match StandardScalars.revision(commit.generation.0) {
                    Ok(revision) => revision,
                    Err(_) => {
                        return MutationOutcome::Rejected {
                            error: self.blobs.coordinator.invalid(
                                CatalogErrorCode::Corrupt,
                                "The original artifact receipt contains an invalid revision.",
                                Some(request.operation_id),
                                &request.ctx,
                            ),
                        };
                    }
                };
                return MutationOutcome::Unchanged {
                    value: publication,
                    revision,
                };
            }
            Ok(CatalogOperationObservation::NotRecorded {}) => {}
            Ok(_) => {
                return self.blobs.coordinator.unknown_with_domain(
                    request.operation_id,
                    &meaning,
                    "migra/artifact-publication/1/jcs-rfc8785-v1",
                );
            }
            Err(error) => return MutationOutcome::Rejected { error },
        }
        let max_bytes = request
            .ctx
            .budget
            .limits
            .iter()
            .find(|(key, _)| key.as_str() == "store.artifact_bytes")
            .map(|(_, value)| *value)
            .unwrap_or(0);
        if request.content.byte_length != request.artifact.byte_length {
            return MutationOutcome::Rejected {
                error: self.validation(
                    ObjectValidationError::LengthMismatch {
                        expected: request.artifact.byte_length,
                        observed: request.content.byte_length,
                    },
                    &request.operation_id,
                    &subject,
                    &request.ctx,
                ),
            };
        }
        if request.content.byte_length > max_bytes || max_bytes == 0 {
            return MutationOutcome::Rejected {
                error: self.validation(
                    ObjectValidationError::BudgetExceeded,
                    &request.operation_id,
                    &subject,
                    &request.ctx,
                ),
            };
        }
        let mut reader = match self
            .blobs
            .open_blob(BlobReadRequest {
                blob: request.content.clone(),
                ctx: request.ctx.clone(),
            })
            .await
        {
            Ok(reader) => reader,
            Err(error) => return MutationOutcome::Rejected { error },
        };
        let mut data = Vec::new();
        if usize::try_from(request.content.byte_length)
            .ok()
            .is_none_or(|length| data.try_reserve_exact(length).is_err())
        {
            return MutationOutcome::Rejected {
                error: self.validation(
                    ObjectValidationError::BudgetExceeded,
                    &request.operation_id,
                    &subject,
                    &request.ctx,
                ),
            };
        }
        while (data.len() as u64) < request.content.byte_length {
            let chunk = match reader
                .read(ReadRange {
                    offset: data.len() as u64,
                    max_bytes: (request.content.byte_length - data.len() as u64).min(1024 * 1024),
                })
                .await
            {
                Ok(chunk) => chunk,
                Err(error) => return MutationOutcome::Rejected { error },
            };
            if chunk.offset != data.len() as u64
                || chunk.bytes.is_empty()
                || chunk.bytes.len() as u64 > request.content.byte_length - data.len() as u64
            {
                return MutationOutcome::Rejected {
                    error: self.validation(
                        ObjectValidationError::InvalidChunkRange,
                        &request.operation_id,
                        &subject,
                        &request.ctx,
                    ),
                };
            }
            data.extend_from_slice(&chunk.bytes);
        }
        if let Err(error) = reader.close().await {
            return MutationOutcome::Rejected { error };
        }
        if let Err(error) = self
            .admission
            .verify(&request.artifact, &data, &closed, &request.ctx)
        {
            return MutationOutcome::Rejected { error };
        }
        let destination = match self.blobs.destination(
            &request.operation_id,
            subject.clone(),
            closure::members(&closed),
            Some(bridge::expected(request.expected)),
            &request.ctx,
        ) {
            Ok(destination) => destination,
            Err(error) => return MutationOutcome::Rejected { error },
        };
        let mut pending = match self.blobs.bytes.begin(
            MaterializationMarker {
                kind: MaterializationMarkerKind::MaterializationMarker,
                format_version: 1,
                subject,
                materialization_generation: destination
                    .resource()
                    .materialization_generation
                    .clone(),
                content: bridge::blob(&request.content),
                fs_profile: wire::OpaqueId(self.blobs.bytes.profile_id().into()),
            },
            request.operation_id.clone(),
            request.ctx.clone(),
        ) {
            Ok(pending) => pending,
            Err(error) => return MutationOutcome::Rejected { error },
        };
        let offset = pending.accepted_length();
        // The stage bounds accepted bytes by the length already verified above.
        if offset < request.content.byte_length
            && let Err(error) = pending.append(offset, &data[offset as usize..])
        {
            return MutationOutcome::Rejected { error };
        }
        let marker = pending.marker_ref().clone();
        let object = match self.blobs.bytes.finish_and_resync(pending) {
            ObjectPublication::Published { object } | ObjectPublication::Existing { object }
                if matches!(object.durability, NativeDurability::Confirmed { .. }) =>
            {
                object
            }
            ObjectPublication::Rejected { error } => return MutationOutcome::Rejected { error },
            _ => {
                return self.blobs.coordinator.unknown_with_domain(
                    request.operation_id,
                    &meaning,
                    "migra/artifact-publication/1/jcs-rfc8785-v1",
                );
            }
        };
        let reservation =
            match self
                .blobs
                .settle(&request.operation_id, destination, &marker, &request.ctx)
            {
                Ok(reservation) => reservation,
                Err(error) => return MutationOutcome::Rejected { error },
            };
        let mut changes = CatalogChanges {
            pins: vec![PinCommand::Transition {
                request: PinTransitionRequestBody {
                    operation_id: wire::OpaqueId(request.operation_id.as_str().into()),
                    pin_id: reservation.pin.id.clone(),
                    expected: reservation.pin.revision,
                    next: PinState::Active {
                        binding_evidence: vec![marker.clone()],
                    },
                    evidence_refs: vec![marker.clone()],
                },
            }],
            store_result: Some(CatalogResultTemplate::ArtifactPublished {
                publication_pin: reservation.pin.id,
                artifact: bridge::artifact(&request.artifact),
                closure: closed,
            }),
            ..Default::default()
        };
        complete(&mut changes, &reservation.resource, marker);
        let outcome =
            self.blobs
                .coordinator
                .run(
                    request.operation_id,
                    changes,
                    &request.ctx,
                    |result| match result {
                        StoreOperationResult::ArtifactPublished { publication } => {
                            Some(publication)
                        }
                        _ => None,
                    },
                );
        drop(object);
        outcome
    }
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static, A: ArtifactAdmission>
    ArtifactStorePort for LocalArtifacts<V, E, A>
{
    fn open_artifact(
        &self,
        request: ArtifactReadRequest,
    ) -> PortFuture<'_, Result<Box<dyn ArtifactReader>, PortError>> {
        Box::pin(async move {
            let subject = ResourceSubject::Artifact {
                artifact: bridge::artifact(&request.artifact),
            };
            let row = self
                .blobs
                .current(&subject, &request.ctx)?
                .filter(|row| matches!(row.state, ResourceState::Available {}))
                .ok_or_else(|| {
                    self.blobs.coordinator.invalid(
                        CatalogErrorCode::Missing,
                        "The requested artifact is not available in this catalog.",
                        None,
                        &request.ctx,
                    )
                })?;
            let marker = row
                .materialization_evidence
                .iter()
                .find(|reference| reference.kind == "migra.materialization_marker")
                .cloned()
                .ok_or_else(|| {
                    self.blobs.coordinator.invalid(
                        CatalogErrorCode::Corrupt,
                        "The artifact has no original materialization marker.",
                        None,
                        &request.ctx,
                    )
                })?;
            Ok(Box::new(self.blobs.bytes.open(
                subject,
                row.materialization_generation,
                marker,
                request.ctx,
            )?) as Box<dyn ArtifactReader>)
        })
    }
    fn open_blob(
        &self,
        request: BlobReadRequest,
    ) -> PortFuture<'_, Result<Box<dyn ArtifactReader>, PortError>> {
        self.blobs.open_blob(request)
    }
    fn begin_blob(
        &self,
        request: UploadBegin,
    ) -> PortFuture<'_, Result<Box<dyn BlobUpload>, PortError>> {
        self.blobs.begin_blob(request)
    }
    fn publish(
        &self,
        request: ArtifactPublishRequest,
    ) -> PortFuture<'_, MutationOutcome<ArtifactPublication>> {
        Box::pin(self.publish_inner(request))
    }
    fn resolve_operation(
        &self,
        operation_id: core::OperationId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>> {
        self.blobs.resolve_operation(operation_id, ctx)
    }
}
