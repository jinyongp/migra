//! Worktree-local selection metadata from one authorized project snapshot.
//! Selections are preferences, never target ownership or execution permission.
use super::record_read::{self, RecordReadFailure as F, budget, live};
use crate::{
    execution::AuthorizationPort,
    foundation::UseCaseContext,
    storage::{ArtifactStorePort, ProjectNameRead, ProjectStorePort},
};
use migra_contracts::{
    self as w,
    cli::{ContextOrigin, ContextState, ContextView, SelectionInput},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    registry::BuiltinRegistry,
    storage::{ProjectNameLookup, ProjectRecordKey, ProjectUniqueSelector, UniqueIndexState},
};
use migra_core::{ProjectId, WorktreeId};

pub struct ContextReader<'a, E> {
    pub project: &'a dyn ProjectStorePort,
    pub artifacts: &'a dyn ArtifactStorePort,
    pub authorization: &'a dyn AuthorizationPort,
    pub registry: &'a BuiltinRegistry<E>,
}
impl<E: Fn(CodecFailure) -> CodecError> ContextReader<'_, E> {
    pub async fn show(
        &self,
        context: &UseCaseContext,
        project: &ProjectId,
        worktree: &WorktreeId,
    ) -> Result<ContextView, F> {
        record_read::authorize(self.authorization, context, project).await?;
        if budget(&context.call, "store.entries") < 2 {
            return Err(F::BudgetExceeded);
        }
        let worktree_id = w::OpaqueId(worktree.as_str().into());
        let lookup = self
            .project
            .read_by_name(ProjectNameRead {
                project_id: project.clone(),
                selector: ProjectUniqueSelector::ContextForWorktree {
                    worktree_id: worktree_id.clone(),
                },
                ctx: context.call.clone(),
            })
            .await
            .map_err(F::Port)?;
        live(&context.call)?;
        let absent = || ContextView {
            worktree_id: worktree_id.clone(),
            selection: SelectionInput::default(),
            revision: w::Nullable::Null,
            origin: ContextOrigin::Absent,
        };
        let (index, record, generation) = match lookup {
            ProjectNameLookup::Absent { generation } => {
                w::raw_core::revision(&generation).map_err(F::Scalar)?;
                return Ok(absent());
            }
            ProjectNameLookup::Available { index, generation } => (index, None, generation),
            ProjectNameLookup::Bound {
                index,
                record,
                generation,
            } => (index, Some(record), generation),
        };
        w::raw_core::revision(&generation).map_err(F::Scalar)?;
        let mut remaining = budget(&context.call, "store.read_bytes").min(16 * 1024 * 1024);
        let ArtifactDocument::WorktreeContext(claim) = record_read::document(
            self.artifacts,
            self.registry,
            &context.call,
            &index,
            &mut remaining,
        )
        .await?
        else {
            return Err(F::InvalidObservation);
        };
        if index.key
            != (ProjectRecordKey::ContextForWorktree {
                worktree_id: worktree_id.clone(),
            })
            || claim.worktree_id != worktree_id
        {
            return Err(F::InvalidObservation);
        }
        let Some(record) = record else {
            if !matches!(claim.state, UniqueIndexState::Released { .. }) {
                return Err(F::InvalidObservation);
            }
            return Ok(absent());
        };
        if !matches!(claim.state, UniqueIndexState::Bound {})
            || record.key
                != (ProjectRecordKey::Context {
                    id: claim.context_id.clone(),
                })
        {
            return Err(F::InvalidObservation);
        }
        let ArtifactDocument::ContextRecord(value) = record_read::document(
            self.artifacts,
            self.registry,
            &context.call,
            &record,
            &mut remaining,
        )
        .await?
        else {
            return Err(F::InvalidObservation);
        };
        if value.worktree_id != worktree_id || value.project_id.0 != project.as_str() {
            return Err(F::InvalidObservation);
        }
        let ContextState::Set { selection } = value.state else {
            return Err(F::InvalidObservation);
        };
        // Validate stored selectors without resolving defaults or probing targets.
        if selection
            .env
            .as_ref()
            .is_some_and(|name| name.is_empty() || name.contains('\0'))
        {
            return Err(F::InvalidObservation);
        }
        for id in [
            &selection.target,
            &selection.scope,
            &selection.graph,
            &selection.binding,
        ]
        .into_iter()
        .flatten()
        {
            w::raw_core::identity::<migra_core::identity::RegisteredTarget>(id)
                .map_err(F::Scalar)?;
        }
        Ok(ContextView {
            worktree_id,
            selection,
            revision: w::Nullable::Value(record.revision),
            origin: ContextOrigin::Worktree,
        })
    }
}
