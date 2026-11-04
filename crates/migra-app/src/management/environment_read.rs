//! Current authorized environment lookup over exact retained documents. Literal
//! names are delegated to the store's single-snapshot name/entity lookup.
use super::environments::{EnvironmentObservation, NameObservation};
use crate::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationRecheck, DeniedVerdict,
        PermitVerdict,
    },
    foundation::{CallContext, PortError, UseCaseContext},
    storage::{
        ArtifactReadRequest, ArtifactStorePort, ProjectNameRead, ProjectRecordRead,
        ProjectRecordScan, ProjectStorePort, ReadRange,
    },
};
use migra_contracts::{
    self as w,
    cli::{
        BindingState, BindingView, EnvironmentRecord, EnvironmentState, EnvironmentView,
        PersistentBinding,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, CodecLimits},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{
        EnvironmentNameIndexRecord, ProjectNameLookup, ProjectRecord, ProjectRecordFilter,
        ProjectRecordKey, ProjectRecordNamespace, ProjectUniqueSelector, UniqueIndexState,
    },
};
use migra_core::{
    AuthorizationAction, AuthorizationScope, AuthorizationSnapshot, EnvironmentId, ProjectId,
};
use std::collections::BTreeSet;

#[cfg(test)]
mod tests;

pub enum EnvironmentSelector {
    Id(EnvironmentId),
    Name(String),
}
pub enum EnvironmentLookup {
    Missing {
        generation: Option<w::Revision>,
    },
    Released {
        original: NameObservation,
        generation: w::Revision,
    },
    Found {
        original: EnvironmentObservation,
        generation: w::Revision,
    },
    Removed {
        original: EnvironmentRecord,
        record: ProjectRecord,
    },
}
pub struct EnvironmentPage {
    pub items: Vec<EnvironmentObservation>,
    pub generation: w::Revision,
    pub next_cursor: Option<w::OpaqueId>,
    pub coverage: w::ArtifactRef,
    remaining_read_bytes: u64,
    remaining_entries: u64,
}
pub struct EnvironmentViewPage {
    pub items: Vec<EnvironmentView>,
    pub generation: w::Revision,
    pub next_cursor: Option<w::OpaqueId>,
    pub coverage: w::ArtifactRef,
}
pub enum EnvironmentViewLookup {
    Missing,
    Found(EnvironmentView),
}
pub enum EnvironmentReadFailure {
    Port(PortError),
    Codec(CodecError),
    Scalar(CodecFailure),
    Boundary(w::codec::JsonBoundaryError),
    Deadline,
    BudgetExceeded,
    InvalidObservation,
    InvalidSelector,
    ObservationChanged,
    CloseAfterFailure {
        original: Box<Self>,
        close: PortError,
    },
    AuthorizationDenied {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: DeniedVerdict,
    },
    InvalidAuthorization {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: Box<PermitVerdict>,
    },
}
pub struct EnvironmentReader<'a, E> {
    pub project: &'a dyn ProjectStorePort,
    pub artifacts: &'a dyn ArtifactStorePort,
    pub authorization: &'a dyn AuthorizationPort,
    pub registry: &'a BuiltinRegistry<E>,
}
fn live(call: &CallContext) -> Result<(), EnvironmentReadFailure> {
    if call
        .deadline
        .is_some_and(|deadline| deadline <= std::time::Instant::now())
    {
        Err(EnvironmentReadFailure::Deadline)
    } else {
        Ok(())
    }
}
fn budget(call: &CallContext, key: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == key)
        .map(|(_, value)| *value)
        .unwrap_or(0)
}
fn limits(call: &CallContext) -> Result<CodecLimits, EnvironmentReadFailure> {
    let bytes = budget(call, "store.artifact_bytes").min(1_048_576);
    let items = budget(call, "store.document_items").min(65_536);
    let depth = budget(call, "store.document_depth").min(64);
    if bytes == 0 || items == 0 || depth == 0 {
        return Err(EnvironmentReadFailure::BudgetExceeded);
    }
    Ok(CodecLimits {
        max_bytes: w::UInt64Decimal(bytes.to_string()),
        max_depth: depth as u32,
        max_items: w::UInt64Decimal(items.to_string()),
    })
}
impl<E: Fn(CodecFailure) -> CodecError> EnvironmentReader<'_, E> {
    async fn authorize_read(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
    ) -> Result<(), EnvironmentReadFailure> {
        use EnvironmentReadFailure as F;
        live(&context.call)?;
        let scope = AuthorizationScope::Project {
            project_id: project_id.clone(),
        };
        let actions = vec![AuthorizationAction::Read];
        match self
            .authorization
            .revalidate(AuthorizationRecheck {
                ctx: &context.call,
                handle: &context.auth,
                scope: scope.clone(),
                actions: actions.clone(),
            })
            .await
            .map_err(F::Port)?
        {
            AuthorizationDecision::Denied { snapshot, verdict } => {
                Err(F::AuthorizationDenied { snapshot, verdict })
            }
            AuthorizationDecision::Allowed {
                snapshot, verdict, ..
            } => {
                if verdict.scope != scope
                    || verdict.actions != actions
                    || snapshot.scope != scope
                    || snapshot.actions != actions
                    || snapshot.actor != context.actor
                {
                    Err(F::InvalidAuthorization { snapshot, verdict })
                } else {
                    Ok(())
                }
            }
        }
    }
    /// Bounded active-environment page. Removed rows may make a page shorter;
    /// the original native cursor is preserved rather than silently draining
    /// additional pages. Every name/entity pair must match the scan generation.
    pub async fn list(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
        page_size: u32,
        cursor: Option<migra_core::CursorId>,
    ) -> Result<EnvironmentPage, EnvironmentReadFailure> {
        use EnvironmentReadFailure as F;
        live(&context.call)?;
        limits(&context.call)?;
        if page_size == 0 || u64::from(page_size) > budget(&context.call, "store.entries").min(1000)
        {
            return Err(F::BudgetExceeded);
        }
        self.authorize_read(context, project_id).await?;
        let page = self
            .project
            .scan(ProjectRecordScan {
                project_id: project_id.clone(),
                filter: ProjectRecordFilter {
                    namespace: ProjectRecordNamespace::Environment,
                    ids: vec![],
                    kind: None,
                },
                page_size,
                cursor,
                ctx: context.call.clone(),
            })
            .await
            .map_err(F::Port)?;
        live(&context.call)?;
        if page.items.len() > page_size as usize {
            return Err(F::InvalidObservation);
        }
        let mut remaining_entries =
            budget(&context.call, "store.entries").saturating_sub(page.items.len() as u64);
        w::raw_core::revision(&page.generation).map_err(F::Scalar)?;
        w::raw_core::artifact(&page.coverage).map_err(F::Scalar)?;
        if let Some(cursor) = &page.next_cursor {
            w::raw_core::identity::<migra_core::identity::Cursor>(cursor).map_err(F::Scalar)?;
        }
        let mut remaining = budget(&context.call, "store.read_bytes").min(16 * 1024 * 1024);
        let mut seen = BTreeSet::new();
        let mut items = Vec::new();
        for row in page.items {
            live(&context.call)?;
            let record = self
                .environment(&context.call, &row, &mut remaining)
                .await?;
            if !seen.insert(record.id.clone()) {
                return Err(F::InvalidObservation);
            }
            let EnvironmentState::Active { name, .. } = &record.state else {
                continue;
            };
            if name.is_empty() || name.contains('\0') {
                return Err(F::InvalidObservation);
            }
            if name.len() as u64 > budget(&context.call, "store.artifact_bytes").min(1_048_576) {
                return Err(F::BudgetExceeded);
            }
            remaining_entries = remaining_entries.checked_sub(2).ok_or(F::BudgetExceeded)?;
            let lookup = self
                .project
                .read_by_name(ProjectNameRead {
                    project_id: project_id.clone(),
                    selector: ProjectUniqueSelector::EnvironmentName { name: name.clone() },
                    ctx: context.call.clone(),
                })
                .await
                .map_err(F::Port)?;
            live(&context.call)?;
            let ProjectNameLookup::Bound {
                index,
                record: current,
                generation,
            } = lookup
            else {
                return Err(F::ObservationChanged);
            };
            if generation != page.generation || *current != row {
                return Err(F::ObservationChanged);
            }
            let claim = self
                .name(&context.call, &index, name, &mut remaining)
                .await?;
            if claim.environment_id != record.id
                || !matches!(claim.state, UniqueIndexState::Bound {})
            {
                return Err(F::InvalidObservation);
            }
            items.push(EnvironmentObservation {
                record,
                revision: row.revision,
                payload: row.payload,
                name_index: claim,
                name_index_revision: index.revision,
            });
        }
        Ok(EnvironmentPage {
            items,
            generation: page.generation,
            next_cursor: page.next_cursor,
            coverage: page.coverage,
            remaining_read_bytes: remaining,
            remaining_entries,
        })
    }
    /// Project registered binding metadata at the same generation; no target
    /// probe or execution readiness is inferred from these retained links.
    pub async fn list_views(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
        page_size: u32,
        cursor: Option<migra_core::CursorId>,
    ) -> Result<EnvironmentViewPage, EnvironmentReadFailure> {
        let page = self.list(context, project_id, page_size, cursor).await?;
        let items = self
            .views(
                context,
                project_id,
                page.items,
                &page.generation,
                page.remaining_read_bytes,
                page.remaining_entries,
            )
            .await?;
        Ok(EnvironmentViewPage {
            items,
            generation: page.generation,
            next_cursor: page.next_cursor,
            coverage: page.coverage,
        })
    }
    /// A literal name lookup and every binding must agree on one generation.
    /// The same aggregate byte budget spans both environment and binding reads.
    pub async fn lookup_view(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
        name: String,
    ) -> Result<EnvironmentViewLookup, EnvironmentReadFailure> {
        let entries = budget(&context.call, "store.entries")
            .checked_sub(2)
            .ok_or(EnvironmentReadFailure::BudgetExceeded)?;
        let mut remaining = budget(&context.call, "store.read_bytes").min(16 * 1024 * 1024);
        let found = self
            .lookup_budgeted(
                context,
                project_id,
                EnvironmentSelector::Name(name),
                &mut remaining,
            )
            .await?;
        match found {
            EnvironmentLookup::Found {
                original,
                generation,
            } => {
                let mut items = self
                    .views(
                        context,
                        project_id,
                        vec![original],
                        &generation,
                        remaining,
                        entries,
                    )
                    .await?;
                Ok(EnvironmentViewLookup::Found(items.remove(0)))
            }
            EnvironmentLookup::Missing { .. }
            | EnvironmentLookup::Released { .. }
            | EnvironmentLookup::Removed { .. } => Ok(EnvironmentViewLookup::Missing),
        }
    }
    async fn views(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
        observed: Vec<EnvironmentObservation>,
        expected_generation: &w::Revision,
        mut remaining: u64,
        mut entries: u64,
    ) -> Result<Vec<EnvironmentView>, EnvironmentReadFailure> {
        use EnvironmentReadFailure as F;
        let mut items = Vec::new();
        for observed in observed {
            let EnvironmentState::Active { name, binding_ids } = observed.record.state else {
                return Err(F::InvalidObservation);
            };
            let mut bindings = Vec::new();
            let mut ids = BTreeSet::new();
            let mut resources = BTreeSet::new();
            for id in binding_ids {
                if !ids.insert(id.clone()) {
                    return Err(F::InvalidObservation);
                }
                entries = entries.checked_sub(3).ok_or(F::BudgetExceeded)?;
                live(&context.call)?;
                let row = self
                    .project
                    .read(ProjectRecordRead {
                        project_id: project_id.clone(),
                        key: ProjectRecordKey::Binding { id: id.clone() },
                        ctx: context.call.clone(),
                    })
                    .await
                    .map_err(F::Port)?
                    .ok_or(F::ObservationChanged)?;
                let ArtifactDocument::BindingRecord(binding) =
                    self.document(&context.call, &row, &mut remaining).await?
                else {
                    return Err(F::InvalidObservation);
                };
                if row.key != (ProjectRecordKey::Binding { id: id.clone() })
                    || binding.id != id
                    || binding.environment_id != observed.record.id
                    || binding.resource.is_empty()
                    || binding.resource.contains('\0')
                    || !resources.insert(binding.resource.clone())
                {
                    return Err(F::InvalidObservation);
                }
                let BindingState::Active { binding: body } = binding.state else {
                    return Err(F::ObservationChanged);
                };
                live(&context.call)?;
                let lookup = self
                    .project
                    .read_by_name(ProjectNameRead {
                        project_id: project_id.clone(),
                        selector: ProjectUniqueSelector::BindingName {
                            environment_id: observed.record.id.clone(),
                            resource: binding.resource.clone(),
                        },
                        ctx: context.call.clone(),
                    })
                    .await
                    .map_err(F::Port)?;
                live(&context.call)?;
                let ProjectNameLookup::Bound {
                    index,
                    record: current,
                    generation,
                } = lookup
                else {
                    return Err(F::ObservationChanged);
                };
                if &generation != expected_generation || *current != row {
                    return Err(F::ObservationChanged);
                }
                let ArtifactDocument::BindingName(claim) =
                    self.document(&context.call, &index, &mut remaining).await?
                else {
                    return Err(F::InvalidObservation);
                };
                if index.key
                    != (ProjectRecordKey::BindingName {
                        environment_id: observed.record.id.clone(),
                        resource: binding.resource.clone(),
                    })
                    || claim.environment_id != observed.record.id
                    || claim.resource != binding.resource
                    || claim.binding_id != id
                    || !matches!(claim.state, UniqueIndexState::Bound {})
                {
                    return Err(F::InvalidObservation);
                }
                bindings.push(match *body {
                    PersistentBinding::Database {
                        target_ref,
                        scope_ref,
                        graph_ref,
                        goal_ref,
                    } => BindingView::Database {
                        id,
                        resource: binding.resource,
                        target_ref,
                        scope_ref,
                        graph_ref,
                        goal_ref: goal_ref
                            .map(w::Nullable::Value)
                            .unwrap_or(w::Nullable::Null),
                        revision: row.revision,
                    },
                    PersistentBinding::Resource {
                        binding_ref,
                        binding_revision,
                        profile,
                        goal_ref,
                    } => BindingView::Resource {
                        id,
                        resource: binding.resource,
                        binding_ref,
                        binding_revision,
                        profile,
                        goal_ref: goal_ref
                            .map(w::Nullable::Value)
                            .unwrap_or(w::Nullable::Null),
                        revision: row.revision,
                    },
                });
            }
            items.push(EnvironmentView {
                id: observed.record.id,
                name,
                revision: observed.revision,
                bindings,
            });
        }
        Ok(items)
    }
    async fn document(
        &self,
        call: &CallContext,
        row: &ProjectRecord,
        remaining: &mut u64,
    ) -> Result<ArtifactDocument, EnvironmentReadFailure> {
        use EnvironmentReadFailure as F;
        live(call)?;
        let limits = limits(call)?;
        let cap = limits
            .max_bytes
            .0
            .parse::<u64>()
            .map_err(|_| F::BudgetExceeded)?;
        let length = row
            .payload
            .byte_length
            .0
            .parse::<u64>()
            .map_err(|_| F::InvalidObservation)?;
        if length == 0 || length > cap || length > *remaining {
            return Err(F::BudgetExceeded);
        }
        // Charge the complete requested body once, including failure. No retry
        // can reset this query's aggregate read budget.
        *remaining -= length;
        w::raw_core::revision(&row.revision).map_err(F::Scalar)?;
        let artifact = w::raw_core::artifact(&row.payload).map_err(F::Scalar)?;
        let mut reader = self
            .artifacts
            .open_artifact(ArtifactReadRequest {
                artifact,
                ctx: call.clone(),
            })
            .await
            .map_err(F::Port)?;
        let captured = async {
            let mut bytes = Vec::new();
            while (bytes.len() as u64) < length {
                live(call)?;
                let offset = bytes.len() as u64;
                let maximum = (length - offset).min(65_536);
                let part = reader
                    .read(ReadRange {
                        offset,
                        max_bytes: maximum,
                    })
                    .await
                    .map_err(F::Port)?;
                live(call)?;
                if part.offset != offset
                    || part.bytes.is_empty()
                    || part.bytes.len() as u64 > maximum
                    || part.end != (offset + part.bytes.len() as u64 == length)
                {
                    return Err(F::InvalidObservation);
                }
                bytes.extend(part.bytes);
            }
            Ok(bytes)
        }
        .await;
        let closed = reader.close().await;
        let bytes = match (captured, closed) {
            (Ok(bytes), Ok(())) => bytes,
            (Err(original), Err(close)) => {
                return Err(F::CloseAfterFailure {
                    original: Box::new(original),
                    close,
                });
            }
            (Err(original), Ok(())) => return Err(original),
            (Ok(_), Err(close)) => return Err(F::Port(close)),
        };
        live(call)?;
        let codec = ProtocolCodec::new(self.registry);
        let decoded = codec
            .verify_artifact(&row.payload, &bytes, limits.clone())
            .map_err(F::Codec)?;
        let refs = codec
            .artifact_references(&row.payload, &bytes, limits)
            .map_err(F::Codec)?;
        let identities = |values: &[w::storage::ResourceSubject]| {
            values
                .iter()
                .map(|value| w::storage_codec::resource_identity(value).map(|value| value.bytes))
                .collect::<Result<BTreeSet<_>, _>>()
        };
        let actual = identities(&refs).map_err(F::Boundary)?;
        let declared = identities(&row.references).map_err(F::Boundary)?;
        if decoded.contract != row.schema
            || declared.len() != row.references.len()
            || actual != declared
        {
            return Err(F::InvalidObservation);
        }
        Ok(decoded.value)
    }
    async fn environment(
        &self,
        call: &CallContext,
        row: &ProjectRecord,
        remaining: &mut u64,
    ) -> Result<EnvironmentRecord, EnvironmentReadFailure> {
        let ArtifactDocument::EnvironmentRecord(record) =
            self.document(call, row, remaining).await?
        else {
            return Err(EnvironmentReadFailure::InvalidObservation);
        };
        if row.key
            != (ProjectRecordKey::Environment {
                id: record.id.clone(),
            })
        {
            return Err(EnvironmentReadFailure::InvalidObservation);
        }
        Ok(*record)
    }
    async fn name(
        &self,
        call: &CallContext,
        row: &ProjectRecord,
        name: &str,
        remaining: &mut u64,
    ) -> Result<EnvironmentNameIndexRecord, EnvironmentReadFailure> {
        let ArtifactDocument::EnvironmentName(record) = self.document(call, row, remaining).await?
        else {
            return Err(EnvironmentReadFailure::InvalidObservation);
        };
        if row.key != (ProjectRecordKey::EnvironmentName { name: name.into() })
            || record.name != name
        {
            return Err(EnvironmentReadFailure::InvalidObservation);
        }
        Ok(*record)
    }
    pub async fn lookup(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
        selector: EnvironmentSelector,
    ) -> Result<EnvironmentLookup, EnvironmentReadFailure> {
        let mut remaining = budget(&context.call, "store.read_bytes").min(3_145_728);
        self.lookup_budgeted(context, project_id, selector, &mut remaining)
            .await
    }
    async fn lookup_budgeted(
        &self,
        context: &UseCaseContext,
        project_id: &ProjectId,
        selector: EnvironmentSelector,
        remaining: &mut u64,
    ) -> Result<EnvironmentLookup, EnvironmentReadFailure> {
        use EnvironmentReadFailure as F;
        live(&context.call)?;
        limits(&context.call)?;
        self.authorize_read(context, project_id).await?;
        let (name, selected) = match selector {
            EnvironmentSelector::Name(name) => (name, None),
            EnvironmentSelector::Id(id) => {
                live(&context.call)?;
                let row = self
                    .project
                    .read(ProjectRecordRead {
                        project_id: project_id.clone(),
                        key: ProjectRecordKey::Environment {
                            id: w::OpaqueId(id.as_str().into()),
                        },
                        ctx: context.call.clone(),
                    })
                    .await
                    .map_err(F::Port)?;
                live(&context.call)?;
                let Some(row) = row else {
                    return Ok(EnvironmentLookup::Missing { generation: None });
                };
                if row.key
                    != (ProjectRecordKey::Environment {
                        id: w::OpaqueId(id.as_str().into()),
                    })
                {
                    return Err(F::InvalidObservation);
                }
                let record = self.environment(&context.call, &row, remaining).await?;
                match &record.state {
                    EnvironmentState::Removed { .. } => {
                        return Ok(EnvironmentLookup::Removed {
                            original: record,
                            record: row,
                        });
                    }
                    EnvironmentState::Active { name, .. } => {
                        (name.clone(), Some((record.id, row.revision)))
                    }
                }
            }
        };
        if name.is_empty() || name.contains('\0') {
            return Err(if selected.is_some() {
                F::InvalidObservation
            } else {
                F::InvalidSelector
            });
        }
        if name.len() as u64 > budget(&context.call, "store.artifact_bytes").min(1_048_576) {
            return Err(F::BudgetExceeded);
        }
        live(&context.call)?;
        let lookup = self
            .project
            .read_by_name(ProjectNameRead {
                project_id: project_id.clone(),
                selector: ProjectUniqueSelector::EnvironmentName { name: name.clone() },
                ctx: context.call.clone(),
            })
            .await
            .map_err(F::Port)?;
        live(&context.call)?;
        match lookup {
            ProjectNameLookup::Absent { generation } => {
                if selected.is_some() {
                    return Err(F::ObservationChanged);
                }
                Ok(EnvironmentLookup::Missing {
                    generation: Some(generation),
                })
            }
            ProjectNameLookup::Available { index, generation } => {
                if selected.is_some() {
                    return Err(F::ObservationChanged);
                }
                let record = self.name(&context.call, &index, &name, remaining).await?;
                if !matches!(record.state, UniqueIndexState::Released { .. }) {
                    return Err(F::InvalidObservation);
                }
                Ok(EnvironmentLookup::Released {
                    original: NameObservation {
                        record,
                        revision: index.revision,
                    },
                    generation,
                })
            }
            ProjectNameLookup::Bound {
                index,
                record,
                generation,
            } => {
                let entity = self.environment(&context.call, &record, remaining).await?;
                let claim = self.name(&context.call, &index, &name, remaining).await?;
                if !matches!(claim.state, UniqueIndexState::Bound {})
                    || claim.environment_id != entity.id
                    || !matches!(&entity.state,EnvironmentState::Active{name:actual,..} if actual==&name)
                {
                    return Err(F::InvalidObservation);
                }
                if selected
                    .is_some_and(|(id, revision)| entity.id != id || record.revision != revision)
                {
                    return Err(F::ObservationChanged);
                }
                Ok(EnvironmentLookup::Found {
                    original: EnvironmentObservation {
                        record: entity,
                        revision: record.revision,
                        payload: record.payload,
                        name_index: claim,
                        name_index_revision: index.revision,
                    },
                    generation,
                })
            }
        }
    }
}
