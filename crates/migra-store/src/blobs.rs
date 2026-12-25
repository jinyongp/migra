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
/// The reservation a publication writes its bytes for.
pub(crate) enum Destination {
    Own(Box<Reservation>),
    /// Another operation reserved the resource and has not finished.
    Left(Box<ResourceRecord>),
}
impl Destination {
    pub(crate) fn resource(&self) -> &ResourceRecord {
        match self {
            Self::Own(reservation) => &reservation.resource,
            Self::Left(resource) => resource,
        }
    }
}
/// The catalog keeps the name of the operation that made the reservation.
fn confirmation(resource: &ResourceRecord, marker: wire::ArtifactRef) -> Option<ResourceCommand> {
    let ResourceState::Reserved { operation_id } = &resource.state else {
        return None;
    };
    Some(ResourceCommand::ConfirmPublication {
        subject: resource.subject.clone(),
        original_operation_id: operation_id.clone(),
        expected: resource.revision.clone(),
        materialization_evidence: vec![marker],
    })
}
/// Records the published bytes: the operation's reservation ends, or the bytes
/// it reused are still the ones it saw.
pub(crate) fn complete(
    changes: &mut CatalogChanges,
    resource: &ResourceRecord,
    marker: wire::ArtifactRef,
) {
    match confirmation(resource, marker) {
        Some(command) => changes.resources.push(command),
        None => changes.checks.push(CatalogReadCondition {
            key: CatalogKey::Resource {
                subject: resource.subject.clone(),
            },
            expected: ExpectedRevision::Exact {
                revision: resource.revision.clone(),
            },
        }),
    }
}
struct Upload<V, E: StoreDiagnostics> {
    blobs: LocalBlobs<V, E>,
    pending: PendingObject<E>,
    destination: Destination,
    operation: core::OperationId,
    call: CallContext,
}
struct CompletedUpload<V, E> {
    coordinator: Arc<StoreCoordinator<V, E>>,
    operation: core::OperationId,
    call: CallContext,
    publication: BlobPublish,
    revision: core::Revision,
    accepted_length: u64,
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
        self.coordinator.current_resource(subject, call)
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
            CatalogOperationObservation::Committed { commit, .. } => *commit,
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
                    // Another command can have published the same content with
                    // the same members since this one looked. That is what this
                    // one wants, so it needs no other revision.
                    Some(row)
                        if matches!(row.state, ResourceState::Available {})
                            && row.closure_members == members =>
                    {
                        changes.checks.push(CatalogReadCondition {
                            key: CatalogKey::Resource {
                                subject: subject.clone(),
                            },
                            expected: ExpectedRevision::Exact {
                                revision: row.revision,
                            },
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
                            "The stored content has other members, or another publication owns it.",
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
        // Another operation may have finished this reservation with the same bytes.
        let usable = match &current.state {
            ResourceState::Available {} => true,
            ResourceState::Reserved { operation_id } => {
                *operation_id == id(operation) && current.revision == row.revision
            }
            _ => false,
        };
        if !usable || current.materialization_generation != row.materialization_generation {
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
    /// Reserves the resource, or accepts the reservation an interrupted
    /// operation left: whoever has the same bytes can finish it.
    pub(crate) fn destination(
        &self,
        operation: &core::OperationId,
        subject: ResourceSubject,
        members: Vec<ResourceSubject>,
        expected: Option<ExpectedRevision>,
        call: &CallContext,
    ) -> Result<Destination, PortError> {
        let left = self.current(&subject, call)?.filter(|row| {
            matches!(&row.state, ResourceState::Reserved { operation_id } if *operation_id != id(operation))
        });
        match left {
            Some(row) if row.closure_members != members => Err(self.fail(
                CatalogErrorCode::Conflict,
                "The original materialization belongs to a different closure.",
                operation,
                call,
            )),
            Some(row) => Ok(Destination::Left(Box::new(row))),
            None => self
                .reserve_resource(operation, subject, members, expected, call)
                .map(|reservation| Destination::Own(Box::new(reservation))),
        }
    }
    /// The operation's own reservation once the bytes are published. A
    /// reservation left by another operation is confirmed first, so that
    /// operation finds the bytes available when it returns.
    pub(crate) fn settle(
        &self,
        operation: &core::OperationId,
        destination: Destination,
        marker: &wire::ArtifactRef,
        call: &CallContext,
    ) -> Result<Reservation, PortError> {
        let row = match destination {
            Destination::Own(reservation) => return Ok(*reservation),
            Destination::Left(row) => *row,
        };
        let phase = format!("finish-left:{}", row.materialization_generation.0);
        let changes = CatalogChanges {
            resources: confirmation(&row, marker.clone()).into_iter().collect(),
            ..Default::default()
        };
        match self
            .coordinator
            .catalog
            .execute(bridge::child(operation, &phase), changes, call)
        {
            CatalogCommitOutcome::Committed { .. } | CatalogCommitOutcome::Unchanged { .. } => {}
            CatalogCommitOutcome::Rejected { error } => {
                return Err(self.coordinator.error(error, Some(operation.clone()), call));
            }
            CatalogCommitOutcome::Unknown { .. } => return Err(self.uncertain(operation, call)),
        }
        self.reserve_resource(operation, row.subject, row.closure_members, None, call)
    }
    /// Reconcile already published original bytes. This explicit mutating
    /// recovery path never asks the producer to run again and never creates a
    /// new reservation when the original reservation cannot be observed.
    pub fn recover_blob(
        &self,
        operation: core::OperationId,
        call: CallContext,
    ) -> Result<MutationOutcome<BlobPublish>, PortError> {
        match self.coordinator.lookup(operation.clone(), &call)? {
            CatalogOperationObservation::Committed { commit, .. } => {
                if let Some(StoreOperationResult::BlobPublished { publication }) =
                    commit.store_result.map(|result| *result)
                {
                    let revision = StandardScalars
                        .revision(commit.generation.0)
                        .map_err(|_| self.uncertain(&operation, &call))?;
                    return Ok(MutationOutcome::Unchanged {
                        value: publication,
                        revision,
                    });
                }
                return Err(self.fail(
                    CatalogErrorCode::Conflict,
                    "The operation belongs to another storage workflow.",
                    &operation,
                    &call,
                ));
            }
            CatalogOperationObservation::NotRecorded {} => {}
            _ => return Err(self.uncertain(&operation, &call)),
        }
        let original = match self
            .coordinator
            .lookup(bridge::child(&operation, "reserve"), &call)?
        {
            CatalogOperationObservation::Committed { commit, .. } => commit,
            _ => return Err(self.uncertain(&operation, &call)),
        };
        let mut roots = original
            .observed
            .iter()
            .chain(&original.changed)
            .filter_map(|record| match &record.body {
                CatalogBody::Resource { value }
                    if matches!(value.subject, ResourceSubject::Blob { .. }) =>
                {
                    Some(value.subject.clone())
                }
                _ => None,
            });
        let subject = roots
            .next()
            .ok_or_else(|| self.uncertain(&operation, &call))?;
        if roots.any(|other| other != subject) {
            return Err(self.uncertain(&operation, &call));
        }
        let reservation =
            self.reserve_resource(&operation, subject.clone(), vec![], None, &call)?;
        let ResourceSubject::Blob { blob } = &subject else {
            unreachable!("original blob reservation")
        };
        let marker = MaterializationMarker {
            kind: MaterializationMarkerKind::MaterializationMarker,
            format_version: 1,
            subject: subject.clone(),
            materialization_generation: reservation.resource.materialization_generation.clone(),
            content: blob.clone(),
            fs_profile: wire::OpaqueId(self.bytes.profile_id().into()),
        };
        let (_, marker_ref) = crate::objects::marker_document(&marker).map_err(|_| {
            self.fail(
                CatalogErrorCode::Corrupt,
                "The original blob reservation cannot describe a valid materialization marker.",
                &operation,
                &call,
            )
        })?;
        let changes = Upload::<V, E>::completion_changes(
            &operation,
            &reservation,
            marker_ref.clone(),
            self.bytes.profile_id(),
        );
        let meaning = self
            .coordinator
            .catalog
            .meaning(&operation, &changes)
            .map_err(|error| {
                self.coordinator
                    .error(error, Some(operation.clone()), &call)
            })?;
        let physical = self.bytes.resync_existing(
            subject,
            marker.materialization_generation.clone(),
            marker_ref,
            operation.clone(),
            call.clone(),
        );
        let object = match physical {
            Ok(object) if matches!(object.durability, NativeDurability::Confirmed { .. }) => object,
            _ => match self
                .bytes
                .recover_original_stage(marker, operation.clone(), call.clone())
            {
                ObjectPublication::Published { object }
                    if matches!(object.durability, NativeDurability::Confirmed { .. }) =>
                {
                    object
                }
                _ => return Ok(self.coordinator.unknown(operation, &meaning)),
            },
        };
        let result = self
            .coordinator
            .run(operation, changes, &call, |result| match result {
                StoreOperationResult::BlobPublished { publication } => Some(publication),
                _ => None,
            });
        drop(object);
        Ok(result)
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
                        commit.store_result.map(|result| *result)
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
                        accepted_length: request.expected.byte_length,
                    }) as Box<dyn BlobUpload>);
                }
                CatalogOperationObservation::NotRecorded {} => {}
                _ => return Err(self.uncertain(&request.operation_id, &request.ctx)),
            }
            let subject = ResourceSubject::Blob {
                blob: expected.clone(),
            };
            let guard = (self.bytes).lock(&subject, &request.operation_id, &request.ctx)?;
            let destination =
                self.destination(&request.operation_id, subject, vec![], None, &request.ctx)?;
            let resource = destination.resource();
            let marker = MaterializationMarker {
                kind: MaterializationMarkerKind::MaterializationMarker,
                format_version: 1,
                subject: resource.subject.clone(),
                materialization_generation: resource.materialization_generation.clone(),
                content: expected,
                fs_profile: wire::OpaqueId(self.bytes.profile_id().into()),
            };
            let pending = self.bytes.begin_locked(
                guard,
                marker,
                request.operation_id.clone(),
                request.ctx.clone(),
            )?;
            Ok(Box::new(Upload {
                blobs: LocalBlobs {
                    coordinator: self.coordinator.clone(),
                    bytes: self.bytes.clone(),
                },
                pending,
                destination,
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
            let missing = "The requested blob is not available in this catalog.";
            self.open_resource(subject, missing, request.ctx)
                .map(|reader| Box::new(reader) as Box<dyn ArtifactReader>)
        })
    }
    /// The bytes of an artifact. Whoever reads them checks them against it.
    pub fn open_artifact(
        &self,
        artifact: &core::ArtifactRef,
        call: CallContext,
    ) -> Result<ObjectReader<E>, PortError> {
        let subject = ResourceSubject::Artifact {
            artifact: bridge::artifact(artifact),
        };
        let missing = "The requested artifact is not available in this catalog.";
        self.open_resource(subject, missing, call)
    }
    fn open_resource(
        &self,
        subject: ResourceSubject,
        missing: &'static str,
        call: CallContext,
    ) -> Result<ObjectReader<E>, PortError> {
        let row = self
            .current(&subject, &call)?
            .filter(|row| matches!(row.state, ResourceState::Available {}))
            .ok_or_else(|| {
                self.coordinator
                    .invalid(CatalogErrorCode::Missing, missing, None, &call)
            })?;
        let marker = row
            .materialization_evidence
            .iter()
            .find(|reference| reference.kind == "migra.materialization_marker")
            .cloned()
            .ok_or_else(|| {
                self.coordinator.invalid(
                    CatalogErrorCode::Corrupt,
                    "The available resource has no original materialization marker.",
                    None,
                    &call,
                )
            })?;
        self.bytes
            .open(subject, row.materialization_generation, marker, call)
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
    fn completion_changes(
        operation: &core::OperationId,
        reservation: &Reservation,
        marker: wire::ArtifactRef,
        profile: &str,
    ) -> CatalogChanges {
        let mut changes = CatalogChanges {
            pins: vec![PinCommand::Transition {
                request: PinTransitionRequestBody {
                    operation_id: id(operation),
                    pin_id: reservation.pin.id.clone(),
                    expected: reservation.pin.revision.clone(),
                    next: PinState::Active {
                        binding_evidence: vec![marker.clone()],
                    },
                    evidence_refs: vec![marker.clone()],
                },
            }],
            store_result: Some(CatalogResultTemplate::BlobPublished {
                publication_pin: reservation.pin.id.clone(),
                blob: match &reservation.resource.subject {
                    ResourceSubject::Blob { blob } => blob.clone(),
                    _ => unreachable!("blob reservation"),
                },
                durability: DurableCommitEvidence::Confirmed {
                    profile: wire::OpaqueId(profile.into()),
                    evidence_refs: vec![marker.clone()],
                },
            }),
            ..Default::default()
        };
        complete(&mut changes, &reservation.resource, marker);
        changes
    }
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static> BlobUpload for Upload<V, E> {
    fn progress(&self) -> UploadProgress {
        UploadProgress {
            accepted_length: self.pending.accepted_length(),
        }
    }
    fn append(&mut self, chunk: UploadChunk) -> PortFuture<'_, Result<UploadProgress, PortError>> {
        Box::pin(async move {
            self.pending
                .append(chunk.offset, &chunk.bytes)
                .map(|accepted_length| UploadProgress { accepted_length })
        })
    }
    fn finish(self: Box<Self>) -> PortFuture<'static, MutationOutcome<BlobPublish>> {
        Box::pin(async move {
            let Self {
                blobs,
                pending,
                destination,
                operation,
                call,
            } = *self;
            let coordinator = &blobs.coordinator;
            let marker = pending.marker_ref().clone();
            let mut intended = CatalogChanges::default();
            complete(&mut intended, destination.resource(), marker.clone());
            let meaning = match coordinator.catalog.meaning(&operation, &intended) {
                Ok(meaning) => meaning,
                Err(error) => {
                    return MutationOutcome::Rejected {
                        error: coordinator.error(error, Some(operation), &call),
                    };
                }
            };
            let object = match blobs.bytes.finish_and_resync(pending) {
                ObjectPublication::Published { object }
                | ObjectPublication::Existing { object }
                    if matches!(object.durability, NativeDurability::Confirmed { .. }) =>
                {
                    object
                }
                ObjectPublication::Rejected { error } => {
                    return MutationOutcome::Rejected { error };
                }
                _ => return coordinator.unknown(operation, &meaning),
            };
            let reservation = match blobs.settle(&operation, destination, &marker, &call) {
                Ok(reservation) => reservation,
                Err(error) => return MutationOutcome::Rejected { error },
            };
            let changes = Self::completion_changes(
                &operation,
                &reservation,
                marker,
                blobs.bytes.profile_id(),
            );
            let result = coordinator.run(operation, changes, &call, |result| match result {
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
            let checks = match &self.destination {
                Destination::Own(reservation) => vec![CatalogReadCondition {
                    key: CatalogKey::Pin {
                        id: reservation.pin.id.clone(),
                    },
                    expected: ExpectedRevision::Exact {
                        revision: reservation.pin.revision.clone(),
                    },
                }],
                // Nothing of this operation is in the catalog yet.
                Destination::Left(_) => vec![],
            };
            let changes = CatalogChanges {
                checks,
                store_result: Some(CatalogResultTemplate::Fixed {
                    result: Box::new(StoreOperationResult::StagingAborted { disposition }),
                }),
                ..Default::default()
            };
            // Retention is deliberate: Drop/abort cannot assert final-name absence.
            self.blobs
                .coordinator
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
    fn progress(&self) -> UploadProgress {
        UploadProgress {
            accepted_length: self.accepted_length,
        }
    }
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
