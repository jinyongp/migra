//! Durable input borrows shared by concrete source/output workflows. Acquiring
//! and activating the original pin are separate journaled phases; replay never
//! substitutes another pin or silently resurrects a released obligation.
use crate::{
    bridge, catalog::CatalogChanges, coordinator::StoreCoordinator, diagnostics::StoreDiagnostics,
};
use migra_app::foundation::{CallContext, MutationOutcome, PortError};
use migra_catalog::CatalogView;
use migra_contracts::{OpaqueId, storage::*};
use migra_core::OperationId;

pub(crate) struct ActiveBorrow {
    pub pin: PinRecord,
    pub resource: ResourceRecord,
}
impl ActiveBorrow {
    pub fn acquire<V: CatalogView + Send, E: StoreDiagnostics>(
        coordinator: &StoreCoordinator<V, E>,
        original: &OperationId,
        phase: &str,
        subject: ResourceSubject,
        call: &CallContext,
    ) -> Result<Self, PortError> {
        let unavailable = || {
            coordinator.invalid(
                CatalogErrorCode::StorageUnavailable,
                "The original input retention must be reconciled.",
                Some(original.clone()),
                call,
            )
        };
        if !matches!(coordinator.catalog.scope(), CatalogViewKind::Runtime { .. }) {
            return Err(unavailable());
        }
        let key = CatalogKey::Resource {
            subject: subject.clone(),
        };
        let row = coordinator
            .read(key.clone(), call)?
            .ok_or_else(unavailable)?;
        let resource = match row.body {
            CatalogBody::Resource { value }
                if value.subject == subject
                    && value.revision == row.revision
                    && matches!(value.state, ResourceState::Available {})
                    && !value.materialization_evidence.is_empty() =>
            {
                value
            }
            _ => return Err(unavailable()),
        };
        let acquire = bridge::child(original, phase);
        let id = OpaqueId(acquire.as_str().into());
        let result = coordinator.run(
            acquire,
            CatalogChanges {
                checks: vec![CatalogReadCondition {
                    key: key.clone(),
                    expected: ExpectedRevision::Exact {
                        revision: resource.revision.clone(),
                    },
                }],
                pins: vec![PinCommand::Acquire {
                    request: PinAcquireRequestBody {
                        operation_id: id.clone(),
                        pin_id: id.clone(),
                        subject,
                        owner: PinOwner::Publication {
                            operation_id: OpaqueId(original.as_str().into()),
                        },
                        expected: ExpectedRevision::Absent {},
                        evidence_refs: resource.materialization_evidence.clone(),
                    },
                }],
                store_result: Some(CatalogResultTemplate::PinChanged { id: id.clone() }),
                ..Default::default()
            },
            call,
            |result| match result {
                StoreOperationResult::PinChanged { pin } => Some(pin),
                _ => None,
            },
        );
        let pending = match result {
            MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
                value
            }
            _ => return Err(unavailable()),
        };
        let activate = bridge::child(original, &format!("{phase}-active"));
        let result = coordinator.run(
            activate.clone(),
            CatalogChanges {
                checks: vec![CatalogReadCondition {
                    key,
                    expected: ExpectedRevision::Exact {
                        revision: resource.revision.clone(),
                    },
                }],
                pins: vec![PinCommand::Transition {
                    request: PinTransitionRequestBody {
                        operation_id: OpaqueId(activate.as_str().into()),
                        pin_id: id.clone(),
                        expected: pending.revision,
                        next: PinState::Active {
                            binding_evidence: resource.materialization_evidence.clone(),
                        },
                        evidence_refs: resource.materialization_evidence.clone(),
                    },
                }],
                store_result: Some(CatalogResultTemplate::PinChanged { id }),
                ..Default::default()
            },
            call,
            |result| match result {
                StoreOperationResult::PinChanged { pin } => Some(pin),
                _ => None,
            },
        );
        let pin = match result {
            MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
                value
            }
            _ => return Err(unavailable()),
        };
        if !matches!(coordinator.read(CatalogKey::Pin { id: pin.id.clone() }, call)?, Some(CatalogRecord { body: CatalogBody::Pin { value }, .. }) if value == pin && matches!(value.state, PinState::Active { .. }))
        {
            return Err(unavailable());
        }
        Ok(Self { pin, resource })
    }
    pub fn release(&self, operation: &OperationId) -> PinCommand {
        PinCommand::Transition {
            request: PinTransitionRequestBody {
                operation_id: OpaqueId(operation.as_str().into()),
                pin_id: self.pin.id.clone(),
                expected: self.pin.revision.clone(),
                next: PinState::Released {
                    release_evidence: self.resource.materialization_evidence.clone(),
                },
                evidence_refs: self.resource.materialization_evidence.clone(),
            },
        }
    }
}
