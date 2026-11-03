//! Durable blob workflow over native immutable bytes and catalog transactions.
//! Publication pins become active at commit and remain explicit retention
//! obligations until adoption/recovery or an authorized prune releases them.
use crate::{
    bridge,
    catalog::{self, CatalogChanges},
    coordinator::StoreCoordinator,
    diagnostics::StoreDiagnostics,
    objects::*,
};
use migra_app::{
    foundation::*,
    storage::{
        ArtifactReader, BlobReadRequest, BlobUpload, StoreOperationObservation, UploadBegin,
        UploadChunk, UploadProgress,
    },
};
use migra_catalog::CatalogView;
use migra_contracts::{self as wire, storage::*};
use migra_core::{self as core, ScalarSemantics, StandardScalars};
use migra_platform::NativeDurability;
use std::sync::Arc;

pub struct LocalBlobs<V, E: StoreDiagnostics> {
    pub(crate) coordinator: Arc<StoreCoordinator<V, E>>,
    pub(crate) bytes: Arc<ObjectBytes<E>>,
}
pub(crate) struct Reservation {
    pub(crate) resource: ResourceRecord,
    pub(crate) pin: PinRecord,
}
struct Upload<V, E: StoreDiagnostics> {
    coordinator: Arc<StoreCoordinator<V, E>>,
    bytes: Arc<ObjectBytes<E>>,
    pending: PendingObject<E>,
    reservation: Reservation,
    operation: core::OperationId,
    call: CallContext,
}
struct CompletedUpload<V, E> {
    coordinator: Arc<StoreCoordinator<V, E>>,
    operation: core::OperationId,
    call: CallContext,
    publication: BlobPublish,
    revision: core::Revision,
}
fn id(operation: &core::OperationId) -> wire::OpaqueId {
    wire::OpaqueId(operation.as_str().into())
}
fn resource(commit: &CatalogCommit, subject: &ResourceSubject) -> Option<ResourceRecord> {
    commit
        .observed
        .iter()
        .chain(&commit.changed)
        .find_map(|record| match &record.body {
            CatalogBody::Resource { value }
                if value.subject == *subject && value.revision == record.revision =>
            {
                Some(value.clone())
            }
            _ => None,
        })
}

impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static> LocalBlobs<V, E> {
    pub fn new(
        coordinator: Arc<StoreCoordinator<V, E>>,
        bytes: Arc<ObjectBytes<E>>,
    ) -> Result<Self, CatalogError> {
        if !matches!(coordinator.catalog.scope(), CatalogViewKind::Runtime { .. }) {
            return Err(catalog::failure(
                CatalogErrorCode::Invalid,
                "Blob materialization requires the opened runtime catalog.",
            ));
        }
        Ok(Self { coordinator, bytes })
    }
    fn fail(
        &self,
        code: CatalogErrorCode,
        message: &str,
        operation: &core::OperationId,
        call: &CallContext,
    ) -> PortError {
        self.coordinator
            .invalid(code, message, Some(operation.clone()), call)
    }
    fn uncertain(&self, operation: &core::OperationId, call: &CallContext) -> PortError {
        let mut error = catalog::failure(
            CatalogErrorCode::StorageUnavailable,
            "The original upload must be reconciled before another attempt.",
        );
        error.phase = CatalogPhase::Recovery;
        error.retry = CatalogRetry::ReconcileOriginal;
        self.coordinator.error(error, Some(operation.clone()), call)
    }
    pub(crate) fn current(
        &self,
        subject: &ResourceSubject,
        call: &CallContext,
    ) -> Result<Option<ResourceRecord>, PortError> {
        let Some(record) = self.coordinator.read(
            CatalogKey::Resource {
                subject: subject.clone(),
            },
            call,
        )?
        else {
            return Ok(None);
        };
        match record.body {
            CatalogBody::Resource { value }
                if value.subject == *subject && value.revision == record.revision =>
            {
                Ok(Some(value))
            }
            _ => Err(self.coordinator.invalid(
                CatalogErrorCode::Corrupt,
                "The blob resource identity or body is invalid.",
                None,
                call,
            )),
        }
    }
    pub(crate) fn reserve_resource(
        &self,
        operation: &core::OperationId,
        subject: ResourceSubject,
        members: Vec<ResourceSubject>,
        expected: Option<ExpectedRevision>,
        call: &CallContext,
    ) -> Result<Reservation, PortError> {
        let child = bridge::child(operation, "reserve");
        let commit = match self.coordinator.lookup(child.clone(), call)? {
            CatalogOperationObservation::Committed { commit, .. } => commit,
            CatalogOperationObservation::NotRecorded {} => {
                let current = self.current(&subject, call)?;
                let pin = PinAcquireRequestBody {
                    operation_id: id(&child),
                    pin_id: id(&child),
                    subject: subject.clone(),
                    owner: PinOwner::Publication {
                        operation_id: id(operation),
                    },
                    expected: ExpectedRevision::Absent {},
                    evidence_refs: vec![],
                };
                let mut changes = CatalogChanges::default();
                match current {
                    Some(row) if matches!(row.state, ResourceState::Available {}) => {
                        changes.checks.push(CatalogReadCondition {
                            key: CatalogKey::Resource {
                                subject: subject.clone(),
                            },
                            expected: expected.clone().unwrap_or(ExpectedRevision::Exact {
                                revision: row.revision,
                            }),
                        });
                        changes.pins.push(PinCommand::Acquire { request: pin });
                    }
                    Some(row)
                        if matches!(
                            row.state,
                            ResourceState::NotMaterialized { .. } | ResourceState::Deleted { .. }
                        ) =>
                    {
                        changes.resources.push(ResourceCommand::BeginPublication {
                            subject: subject.clone(),
                            original_operation_id: id(operation),
                            expected: expected.clone().unwrap_or(ExpectedRevision::Exact {
                                revision: row.revision,
                            }),
                            closure_members: members.clone(),
                            publication_pin: Box::new(pin),
                        });
                    }
                    None => changes.resources.push(ResourceCommand::BeginPublication {
                        subject: subject.clone(),
                        original_operation_id: id(operation),
                        expected: expected.clone().unwrap_or(ExpectedRevision::Absent {}),
                        closure_members: members.clone(),
                        publication_pin: Box::new(pin),
                    }),
                    _ => {
                        return Err(self.fail(
                            CatalogErrorCode::Conflict,
                            "Another original publication still owns this blob.",
                            operation,
                            call,
                        ));
                    }
                }
                match self
                    .coordinator
                    .catalog
                    .execute(child.clone(), changes, call)
                {
                    CatalogCommitOutcome::Committed { value, .. }
                    | CatalogCommitOutcome::Unchanged { value, .. } => value,
                    CatalogCommitOutcome::Rejected { error } => {
                        return Err(self.coordinator.error(error, Some(operation.clone()), call));
                    }
                    CatalogCommitOutcome::Unknown { .. } => {
                        return Err(self.uncertain(operation, call));
                    }
                }
            }
            _ => return Err(self.uncertain(operation, call)),
        };
        let pin = commit
            .observed
            .iter()
            .chain(&commit.changed)
            .find_map(|record| match &record.body {
                CatalogBody::Pin { value }
                    if value.id == id(&child)
                        && value.subject == subject
                        && value.owner
                            == (PinOwner::Publication {
                                operation_id: id(operation),
                            })
                        && value.revision == record.revision =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .ok_or_else(|| {
                self.fail(
                    CatalogErrorCode::Conflict,
                    "The original reservation belongs to another blob or publisher.",
                    operation,
                    call,
                )
            })?;
        let row = resource(&commit, &subject).ok_or_else(|| self.uncertain(operation, call))?;
        if row.closure_members != members {
            return Err(self.fail(
                CatalogErrorCode::Conflict,
                "The original materialization belongs to a different closure.",
                operation,
                call,
            ));
        }
        let current_pin = self
            .coordinator
            .read(CatalogKey::Pin { id: pin.id.clone() }, call)?;
        if !matches!(current_pin, Some(CatalogRecord { body: CatalogBody::Pin { value }, .. }) if value == pin)
            || !matches!(&pin.state, PinState::Pending { operation_id } if *operation_id == id(&child))
        {
            return Err(self.fail(
                CatalogErrorCode::Conflict,
                "The original upload retention pin changed.",
                operation,
                call,
            ));
        }
        let current = self
            .current(&subject, call)?
            .ok_or_else(|| self.uncertain(operation, call))?;
        if current.materialization_generation != row.materialization_generation
            || current.revision != row.revision
            || !matches!(&current.state, ResourceState::Available {})
                && !matches!(&current.state, ResourceState::Reserved { operation_id } if *operation_id == id(operation))
        {
            return Err(self.fail(
                CatalogErrorCode::Conflict,
                "The original blob reservation changed.",
                operation,
                call,
            ));
        }
        Ok(Reservation {
            resource: current,
            pin,
        })
    }
    pub fn begin_blob(
        &self,
        request: UploadBegin,
    ) -> PortFuture<'_, Result<Box<dyn BlobUpload>, PortError>> {
        Box::pin(async move {
            let expected = bridge::blob(&request.expected);
            match self
                .coordinator
                .lookup(request.operation_id.clone(), &request.ctx)?
            {
                CatalogOperationObservation::Committed { commit, .. } => {
                    let Some(StoreOperationResult::BlobPublished { publication }) =
                        commit.store_result
                    else {
                        return Err(self.fail(
                            CatalogErrorCode::Conflict,
                            "The original operation is not a successful blob upload.",
                            &request.operation_id,
                            &request.ctx,
                        ));
                    };
                    if publication.blob != expected {
                        return Err(self.fail(
                            CatalogErrorCode::Conflict,
                            "The original operation belongs to different blob bytes.",
                            &request.operation_id,
                            &request.ctx,
                        ));
                    }
                    let revision = StandardScalars
                        .revision(commit.generation.0)
                        .map_err(|_| self.uncertain(&request.operation_id, &request.ctx))?;
                    return Ok(Box::new(CompletedUpload {
                        coordinator: self.coordinator.clone(),
                        operation: request.operation_id,
                        call: request.ctx,
                        publication,
                        revision,
                    }) as Box<dyn BlobUpload>);
                }
                CatalogOperationObservation::NotRecorded {} => {}
                _ => return Err(self.uncertain(&request.operation_id, &request.ctx)),
            }
            let reservation = self.reserve_resource(
                &request.operation_id,
                ResourceSubject::Blob {
                    blob: expected.clone(),
                },
                vec![],
                None,
                &request.ctx,
            )?;
            let marker = MaterializationMarker {
                kind: MaterializationMarkerKind::MaterializationMarker,
                format_version: 1,
                subject: reservation.resource.subject.clone(),
                materialization_generation: reservation.resource.materialization_generation.clone(),
                content: expected,
                fs_profile: wire::OpaqueId(self.bytes.profile_id().into()),
            };
            let pending =
                self.bytes
                    .begin(marker, request.operation_id.clone(), request.ctx.clone())?;
            Ok(Box::new(Upload {
                coordinator: self.coordinator.clone(),
                bytes: self.bytes.clone(),
                pending,
                reservation,
                operation: request.operation_id,
                call: request.ctx,
            }) as Box<dyn BlobUpload>)
        })
    }
    pub fn open_blob(
        &self,
        request: BlobReadRequest,
    ) -> PortFuture<'_, Result<Box<dyn ArtifactReader>, PortError>> {
        Box::pin(async move {
            let subject = ResourceSubject::Blob {
                blob: bridge::blob(&request.blob),
            };
            let row = self
                .current(&subject, &request.ctx)?
                .filter(|row| matches!(row.state, ResourceState::Available {}))
                .ok_or_else(|| {
                    self.coordinator.invalid(
                        CatalogErrorCode::Missing,
                        "The requested blob is not available in this catalog.",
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
                    self.coordinator.invalid(
                        CatalogErrorCode::Corrupt,
                        "The available blob has no original materialization marker.",
                        None,
                        &request.ctx,
                    )
                })?;
            Ok(Box::new(self.bytes.open(
                subject,
                row.materialization_generation,
                marker,
                request.ctx,
            )?) as Box<dyn ArtifactReader>)
        })
    }
    pub fn resolve_operation(
        &self,
        operation: core::OperationId,
        call: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>> {
        Box::pin(async move { self.coordinator.resolve(operation, &call) })
    }
}

impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static> Upload<V, E> {
    fn finish_changes(&self) -> CatalogChanges {
        let marker = self.pending.marker_ref().clone();
        let mut changes = CatalogChanges {
            pins: vec![PinCommand::Transition {
                request: PinTransitionRequestBody {
                    operation_id: id(&self.operation),
                    pin_id: self.reservation.pin.id.clone(),
                    expected: self.reservation.pin.revision.clone(),
                    next: PinState::Active {
                        binding_evidence: vec![marker.clone()],
                    },
                    evidence_refs: vec![marker.clone()],
                },
            }],
            store_result: Some(CatalogResultTemplate::BlobPublished {
                publication_pin: self.reservation.pin.id.clone(),
                blob: match &self.reservation.resource.subject {
                    ResourceSubject::Blob { blob } => blob.clone(),
                    _ => unreachable!("blob reservation"),
                },
                durability: DurableCommitEvidence::Confirmed {
                    profile: wire::OpaqueId(self.bytes.profile_id().into()),
                    evidence_refs: vec![marker.clone()],
                },
            }),
            ..Default::default()
        };
        if matches!(
            self.reservation.resource.state,
            ResourceState::Reserved { .. }
        ) {
            changes.resources.push(ResourceCommand::ConfirmPublication {
                subject: self.reservation.resource.subject.clone(),
                original_operation_id: id(&self.operation),
                expected: self.reservation.resource.revision.clone(),
                materialization_evidence: vec![marker],
            });
        } else {
            changes.checks.push(CatalogReadCondition {
                key: CatalogKey::Resource {
                    subject: self.reservation.resource.subject.clone(),
                },
                expected: ExpectedRevision::Exact {
                    revision: self.reservation.resource.revision.clone(),
                },
            });
        }
        changes
    }
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static> BlobUpload for Upload<V, E> {
    fn append(&mut self, chunk: UploadChunk) -> PortFuture<'_, Result<UploadProgress, PortError>> {
        Box::pin(async move {
            self.pending
                .append(chunk.offset, &chunk.bytes)
                .map(|accepted_length| UploadProgress { accepted_length })
        })
    }
    fn finish(self: Box<Self>) -> PortFuture<'static, MutationOutcome<BlobPublish>> {
        Box::pin(async move {
            let changes = self.finish_changes();
            let meaning = match self.coordinator.catalog.meaning(&self.operation, &changes) {
                Ok(meaning) => meaning,
                Err(error) => {
                    return MutationOutcome::Rejected {
                        error: self
                            .coordinator
                            .error(error, Some(self.operation), &self.call),
                    };
                }
            };
            let marker = self.pending.marker_ref().clone();
            let object = match self.pending.finish() {
                ObjectPublication::Published { object }
                    if matches!(object.durability, NativeDurability::Confirmed { .. }) =>
                {
                    object
                }
                ObjectPublication::Published { object }
                | ObjectPublication::Existing { object } => {
                    drop(object);
                    match self.bytes.resync_existing(
                        self.reservation.resource.subject.clone(),
                        self.reservation.resource.materialization_generation.clone(),
                        marker,
                        self.operation.clone(),
                        self.call.clone(),
                    ) {
                        Ok(object) => object,
                        Err(_) => return self.coordinator.unknown(self.operation, &meaning),
                    }
                }
                ObjectPublication::Unknown { .. } => match self.bytes.resync_existing(
                    self.reservation.resource.subject.clone(),
                    self.reservation.resource.materialization_generation.clone(),
                    marker,
                    self.operation.clone(),
                    self.call.clone(),
                ) {
                    Ok(object) => object,
                    Err(_) => return self.coordinator.unknown(self.operation, &meaning),
                },
                ObjectPublication::Rejected { error } => {
                    return MutationOutcome::Rejected { error };
                }
            };
            if !matches!(object.durability, NativeDurability::Confirmed { .. }) {
                return self.coordinator.unknown(self.operation, &meaning);
            }
            let result = self
                .coordinator
                .run(self.operation, changes, &self.call, |result| match result {
                    StoreOperationResult::BlobPublished { publication } => Some(publication),
                    _ => None,
                });
            // Keep the actual native writer barrier through catalog completion.
            drop(object);
            result
        })
    }
    fn abort(self: Box<Self>) -> PortFuture<'static, MutationOutcome<StagingDisposition>> {
        Box::pin(async move {
            let disposition = StagingDisposition::Retained {
                operation_id: id(&self.operation),
                reason_code: "original-upload-retained".into(),
            };
            let changes = CatalogChanges {
                checks: vec![CatalogReadCondition {
                    key: CatalogKey::Pin {
                        id: self.reservation.pin.id.clone(),
                    },
                    expected: ExpectedRevision::Exact {
                        revision: self.reservation.pin.revision.clone(),
                    },
                }],
                store_result: Some(CatalogResultTemplate::Fixed {
                    result: Box::new(StoreOperationResult::StagingAborted { disposition }),
                }),
                ..Default::default()
            };
            // Retention is deliberate: Drop/abort cannot assert final-name absence.
            self.coordinator
                .run(self.operation, changes, &self.call, |result| match result {
                    StoreOperationResult::StagingAborted { disposition } => Some(disposition),
                    _ => None,
                })
        })
    }
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static> BlobUpload
    for CompletedUpload<V, E>
{
    fn append(&mut self, _: UploadChunk) -> PortFuture<'_, Result<UploadProgress, PortError>> {
        Box::pin(async move {
            Err(self.coordinator.invalid(CatalogErrorCode::Conflict,
            "The original upload already completed; finish or resolve it without resending bytes.", Some(self.operation.clone()), &self.call))
        })
    }
    fn finish(self: Box<Self>) -> PortFuture<'static, MutationOutcome<BlobPublish>> {
        Box::pin(async move {
            MutationOutcome::Unchanged {
                value: self.publication,
                revision: self.revision,
            }
        })
    }
    fn abort(self: Box<Self>) -> PortFuture<'static, MutationOutcome<StagingDisposition>> {
        Box::pin(async move {
            MutationOutcome::Rejected {
                error: self.coordinator.invalid(
                    CatalogErrorCode::Conflict,
                    "A completed original upload cannot be aborted.",
                    Some(self.operation),
                    &self.call,
                ),
            }
        })
    }
}
