//! Registered target metadata only. Reading a declaration never probes a target
//! or promotes its connection/scope references into execution authority.
pub use super::record_read::RecordReadFailure as TargetReadFailure;
use super::record_read::{self, budget, live};
use crate::{
    execution::AuthorizationPort,
    foundation::{CallContext, UseCaseContext},
    storage::{
        ArtifactStorePort, ProjectNameRead, ProjectRecordRead, ProjectRecordScan, ProjectStorePort,
    },
};
use migra_contracts::{
    self as w,
    cli::{TargetRecord, TargetState, TargetView},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    registry::BuiltinRegistry,
    storage::*,
};
use migra_core::{ProjectId, RegisteredTargetId};
use std::collections::BTreeSet;

pub struct TargetObservation {
    pub record: TargetRecord,
    pub revision: w::Revision,
    pub payload: w::ArtifactRef,
    pub name_index: TargetNameIndexRecord,
    pub name_index_revision: w::Revision,
}
pub enum TargetLookup {
    Missing,
    Removed {
        original: TargetRecord,
        row: ProjectRecord,
    },
    Found(TargetObservation),
}
pub struct TargetPage {
    pub items: Vec<TargetView>,
    pub generation: w::Revision,
    pub next_cursor: Option<w::OpaqueId>,
    pub coverage: w::ArtifactRef,
}
pub struct TargetReader<'a, E> {
    pub project: &'a dyn ProjectStorePort,
    pub artifacts: &'a dyn ArtifactStorePort,
    pub authorization: &'a dyn AuthorizationPort,
    pub registry: &'a BuiltinRegistry<E>,
}
fn text(value: &str, call: &CallContext) -> Result<(), TargetReadFailure> {
    if value.is_empty() || value.contains('\0') {
        return Err(TargetReadFailure::InvalidObservation);
    }
    if value.len() as u64 > budget(call, "store.artifact_bytes").min(1_048_576) {
        return Err(TargetReadFailure::BudgetExceeded);
    }
    Ok(())
}
fn shape(record: &TargetRecord, call: &CallContext) -> Result<(), TargetReadFailure> {
    text(&record.id.0, call)?;
    if let TargetState::Active {
        name,
        adapter_id,
        connection_ref,
        connection_revision,
        scope_snapshots,
        ..
    } = &record.state
    {
        for value in [name, adapter_id, connection_ref] {
            text(value, call)?;
        }
        w::raw_core::revision(connection_revision).map_err(TargetReadFailure::Scalar)?;
        if scope_snapshots.len() as u64 > budget(call, "store.entries").min(4096) {
            return Err(TargetReadFailure::BudgetExceeded);
        }
        let mut ids = BTreeSet::new();
        for scope in scope_snapshots {
            text(&scope.id.0, call)?;
            w::raw_core::revision(&scope.revision).map_err(TargetReadFailure::Scalar)?;
            if !ids.insert(scope.id.clone()) {
                return Err(TargetReadFailure::InvalidObservation);
            }
        }
    }
    Ok(())
}
fn view(observed: TargetObservation) -> Result<TargetView, TargetReadFailure> {
    let TargetObservation {
        record,
        revision,
        payload,
        ..
    } = observed;
    let TargetState::Active {
        name,
        adapter_id,
        connection_ref,
        connection_revision,
        scope_snapshots,
        identity_observation,
        ..
    } = record.state
    else {
        return Err(TargetReadFailure::InvalidObservation);
    };
    // A stored identity reference requires its exact observation reader; it
    // cannot silently become a fabricated empty/current identity observation.
    if identity_observation.is_some() {
        return Err(TargetReadFailure::UnsupportedObservation);
    }
    Ok(TargetView {
        id: record.id,
        name,
        adapter_id,
        connection_ref,
        connection_revision,
        scope_refs: scope_snapshots
            .iter()
            .map(|scope| scope.id.clone())
            .collect(),
        revision,
        scope_snapshots,
        observed_identity: w::Nullable::Null,
        // The `target_binding` that a registered connection policy pins.
        record_ref: Some(payload),
    })
}
impl<E: Fn(CodecFailure) -> CodecError> TargetReader<'_, E> {
    async fn document(
        &self,
        call: &CallContext,
        row: &ProjectRecord,
        remaining: &mut u64,
    ) -> Result<TargetRecord, TargetReadFailure> {
        let ArtifactDocument::TargetRecord(record) =
            record_read::document(self.artifacts, self.registry, call, row, remaining).await?
        else {
            return Err(TargetReadFailure::InvalidObservation);
        };
        if row.key
            != (ProjectRecordKey::Target {
                id: record.id.clone(),
            })
        {
            return Err(TargetReadFailure::InvalidObservation);
        }
        shape(&record, call)?;
        Ok(*record)
    }
    async fn join(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
        row: ProjectRecord,
        record: TargetRecord,
        generation: Option<&w::Revision>,
        remaining: &mut u64,
    ) -> Result<TargetObservation, TargetReadFailure> {
        use TargetReadFailure as F;
        let TargetState::Active { name, .. } = &record.state else {
            return Err(F::InvalidObservation);
        };
        live(&context.call)?;
        let lookup = self
            .project
            .read_by_name(ProjectNameRead {
                project_id: project_id.clone(),
                selector: ProjectUniqueSelector::TargetName { name: name.clone() },
                ctx: context.call.clone(),
            })
            .await
            .map_err(F::Port)?;
        live(&context.call)?;
        let ProjectNameLookup::Bound {
            index,
            record: current,
            generation: actual,
        } = lookup
        else {
            return Err(F::ObservationChanged);
        };
        if generation.is_some_and(|expected| expected != &actual) || *current != row {
            return Err(F::ObservationChanged);
        }
        w::raw_core::revision(&actual).map_err(F::Scalar)?;
        let ArtifactDocument::TargetName(claim) = record_read::document(
            self.artifacts,
            self.registry,
            &context.call,
            &index,
            remaining,
        )
        .await?
        else {
            return Err(F::InvalidObservation);
        };
        if index.key != (ProjectRecordKey::TargetName { name: name.clone() })
            || claim.name != *name
            || claim.target_id != record.id
            || !matches!(claim.state, UniqueIndexState::Bound {})
        {
            return Err(F::InvalidObservation);
        }
        Ok(TargetObservation {
            record,
            revision: row.revision,
            payload: row.payload,
            name_index: *claim,
            name_index_revision: index.revision,
        })
    }
    pub async fn lookup(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
        target: RegisteredTargetId,
    ) -> Result<TargetLookup, TargetReadFailure> {
        use TargetReadFailure as F;
        record_read::authorize(self.authorization, context, project_id).await?;
        if budget(&context.call, "store.entries") < 3 {
            return Err(F::BudgetExceeded);
        }
        let mut remaining = budget(&context.call, "store.read_bytes").min(16 * 1024 * 1024);
        let row = self
            .project
            .read(ProjectRecordRead {
                project_id: project_id.clone(),
                key: ProjectRecordKey::Target {
                    id: w::OpaqueId(target.as_str().into()),
                },
                ctx: context.call.clone(),
            })
            .await
            .map_err(F::Port)?;
        live(&context.call)?;
        let Some(row) = row else {
            return Ok(TargetLookup::Missing);
        };
        if row.key
            != (ProjectRecordKey::Target {
                id: w::OpaqueId(target.as_str().into()),
            })
        {
            return Err(F::InvalidObservation);
        }
        let record = self.document(&context.call, &row, &mut remaining).await?;
        if matches!(record.state, TargetState::Removed { .. }) {
            return Ok(TargetLookup::Removed {
                original: record,
                row,
            });
        }
        self.join(context, project_id, row, record, None, &mut remaining)
            .await
            .map(TargetLookup::Found)
    }
    pub async fn lookup_view(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
        target: RegisteredTargetId,
    ) -> Result<Option<TargetView>, TargetReadFailure> {
        match self.lookup(context, project_id, target).await? {
            TargetLookup::Found(observed) => view(observed).map(Some),
            TargetLookup::Missing | TargetLookup::Removed { .. } => Ok(None),
        }
    }
    pub async fn list(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
        size: u32,
        cursor: Option<migra_core::CursorId>,
    ) -> Result<TargetPage, TargetReadFailure> {
        use TargetReadFailure as F;
        record_read::authorize(self.authorization, context, project_id).await?;
        if size == 0 || u64::from(size) > budget(&context.call, "store.entries").min(1000) {
            return Err(F::BudgetExceeded);
        }
        let page = self
            .project
            .scan(ProjectRecordScan {
                project_id: project_id.clone(),
                filter: ProjectRecordFilter {
                    namespace: ProjectRecordNamespace::Target,
                    ids: vec![],
                    kind: None,
                },
                page_size: size,
                cursor,
                ctx: context.call.clone(),
            })
            .await
            .map_err(F::Port)?;
        live(&context.call)?;
        if page.items.len() > size as usize {
            return Err(F::InvalidObservation);
        }
        w::raw_core::revision(&page.generation).map_err(F::Scalar)?;
        if let Some(cursor) = &page.next_cursor {
            text(&cursor.0, &context.call)?;
        }
        let mut remaining = budget(&context.call, "store.read_bytes").min(16 * 1024 * 1024);
        let mut entries = budget(&context.call, "store.entries")
            .checked_sub(page.items.len() as u64)
            .ok_or(F::BudgetExceeded)?;
        let mut ids = BTreeSet::new();
        let mut items = Vec::new();
        for row in page.items {
            let record = self.document(&context.call, &row, &mut remaining).await?;
            if !ids.insert(record.id.clone()) {
                return Err(F::InvalidObservation);
            }
            if matches!(record.state, TargetState::Removed { .. }) {
                continue;
            }
            entries = entries.checked_sub(2).ok_or(F::BudgetExceeded)?;
            let observed = self
                .join(
                    context,
                    project_id,
                    row,
                    record,
                    Some(&page.generation),
                    &mut remaining,
                )
                .await?;
            items.push(view(observed)?);
        }
        Ok(TargetPage {
            items,
            generation: page.generation,
            next_cursor: page.next_cursor,
            coverage: page.coverage,
        })
    }
}
