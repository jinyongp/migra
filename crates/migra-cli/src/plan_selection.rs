//! Resolve explicit database selections against retained project metadata.
use crate::{environment_command::read_failure, initialization_command::Publications};
use migra_app::{
    execution::AuthorizationPort,
    foundation::{PortError, UseCaseContext},
    management::{
        environment_read::{EnvironmentReader, EnvironmentViewLookup},
        target_read::{TargetLookup, TargetObservation, TargetReader},
    },
};
use migra_contracts::{
    self as w, Nullable, OpaqueId,
    cli::{
        BindingView, EnvironmentView, ScopeSnapshot, SelectionInput, TargetRegisterInput,
        TargetState,
    },
    codec::CodecFailure,
    commands::CodecError,
    documents::{ConnectionDeclaration, ScopeDeclaration},
    registry::BuiltinRegistry,
};
use migra_core as c;
use migra_store::management::LocalManagementStore;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DatabaseSelection {
    pub target: OpaqueId,
    pub scope: OpaqueId,
    pub graph: OpaqueId,
    pub environment: Option<(OpaqueId, w::Revision)>,
    pub binding: Option<(OpaqueId, w::Revision)>,
    pub resource: String,
    pub goal: Option<w::ArtifactRef>,
}

fn select(
    requested: &SelectionInput,
    environment: Option<&EnvironmentView>,
) -> Result<DatabaseSelection, c::ErrorCode> {
    use c::ErrorCode as F;
    let Some(environment) = environment else {
        if requested.binding.is_some() || requested.env.is_some() {
            return Err(F::InvalidInput);
        }
        return Ok(DatabaseSelection {
            target: requested.target.clone().ok_or(F::InvalidInput)?,
            scope: requested.scope.clone().ok_or(F::InvalidInput)?,
            graph: requested.graph.clone().ok_or(F::InvalidInput)?,
            environment: None,
            binding: None,
            resource: "database".into(),
            goal: None,
        });
    };
    let mut matches = environment
        .bindings
        .iter()
        .filter_map(|binding| match binding {
            BindingView::Database {
                id,
                resource,
                target_ref,
                scope_ref,
                graph_ref,
                goal_ref,
                revision,
            } if requested.binding.as_ref().is_none_or(|value| value == id)
                && requested
                    .target
                    .as_ref()
                    .is_none_or(|value| value == target_ref)
                && requested
                    .scope
                    .as_ref()
                    .is_none_or(|value| value == scope_ref)
                && requested
                    .graph
                    .as_ref()
                    .is_none_or(|value| value == graph_ref) =>
            {
                Some(DatabaseSelection {
                    target: target_ref.clone(),
                    scope: scope_ref.clone(),
                    graph: graph_ref.clone(),
                    environment: Some((environment.id.clone(), environment.revision.clone())),
                    binding: Some((id.clone(), revision.clone())),
                    resource: resource.clone(),
                    goal: match goal_ref {
                        Nullable::Value(reference) => Some(reference.clone()),
                        Nullable::Null => None,
                    },
                })
            }
            _ => None,
        });
    let selected = matches.next().ok_or(F::Conflict)?;
    if matches.next().is_some() {
        return Err(F::InvalidInput);
    }
    Ok(selected)
}

pub(crate) struct RegisteredSelection {
    pub selected: DatabaseSelection,
    pub target: TargetObservation,
    pub scope: ScopeSnapshot,
    pub declaration: ScopeDeclaration,
    pub connection: ConnectionDeclaration,
}

pub(crate) async fn read<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    authorization: &dyn AuthorizationPort,
    requested: &SelectionInput,
    publications: &Publications,
) -> Result<RegisteredSelection, PortError> {
    use c::ErrorCode as F;
    let project = stores.project_id();
    let environment = if let Some(name) = &requested.env {
        let reader = EnvironmentReader {
            project: stores.projects.as_ref(),
            artifacts: stores.artifacts.as_ref(),
            authorization,
            registry,
        };
        match reader
            .lookup_view(context, project, name.clone())
            .await
            .map_err(|error| read_failure(publications, error))?
        {
            EnvironmentViewLookup::Missing => {
                return Err(publications.error(F::NotFound, "plan.environment"));
            }
            EnvironmentViewLookup::Found(environment) => Some(environment),
        }
    } else {
        None
    };
    let selected = select(requested, environment.as_ref())
        .map_err(|code| publications.error(code, "plan.selection"))?;
    let target = w::raw_core::identity(&selected.target)
        .map_err(|_| publications.error(F::InvalidInput, "plan.target"))?;
    let reader = TargetReader {
        project: stores.projects.as_ref(),
        artifacts: stores.artifacts.as_ref(),
        authorization,
        registry,
    };
    let TargetLookup::Found(target) = reader
        .lookup(context, project, target)
        .await
        .map_err(|error| read_failure(publications, error))?
    else {
        return Err(publications.error(F::NotFound, "plan.target"));
    };
    let malformed = || publications.error(F::IntegrityFailed, "plan.retained-target");
    let TargetState::Active {
        name,
        adapter_id,
        connection_ref,
        connection_snapshot,
        connection_revision,
        scope_snapshots,
        ..
    } = &target.record.state
    else {
        return Err(malformed());
    };
    let scope = scope_snapshots
        .iter()
        .find(|scope| scope.id == selected.scope)
        .ok_or_else(|| publications.error(F::Conflict, "plan.target-scope"))?
        .clone();
    let snapshot = w::raw_core::artifact(connection_snapshot).map_err(|_| malformed())?;
    let snapshot = stores
        .sources
        .as_ref()
        .ok_or_else(|| publications.error(F::Unavailable, "plan.retained-target"))?
        .read(snapshot, context.call.clone())
        .await?;
    let (document, revision) = crate::target_registration::read_declarations(
        stores,
        &snapshot,
        &context.call,
        publications,
    )
    .await?;
    if &snapshot.manifest != connection_snapshot || &revision != connection_revision {
        return Err(malformed());
    }
    let retained_scopes = migra_authoring::project::target_scopes(
        &document,
        &TargetRegisterInput {
            name: name.clone(),
            adapter: adapter_id.clone(),
            connection_ref: connection_ref.clone(),
            scope_refs: vec![selected.scope.clone()],
        },
        &scope.revision,
    )
    .map_err(|_| malformed())?;
    if retained_scopes.as_slice() != [scope.clone()] {
        return Err(malformed());
    }
    let connection = document
        .connections
        .into_iter()
        .find(|entry| &entry.id.0 == connection_ref)
        .ok_or_else(malformed)?;
    let declaration = document
        .scopes
        .into_iter()
        .find(|entry| entry.id == selected.scope)
        .ok_or_else(malformed)?;
    Ok(RegisteredSelection {
        selected,
        target,
        scope,
        declaration,
        connection,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(id: &str, target: &str, scope: &str) -> BindingView {
        BindingView::Database {
            id: OpaqueId(id.into()),
            resource: id.into(),
            target_ref: OpaqueId(target.into()),
            scope_ref: OpaqueId(scope.into()),
            graph_ref: OpaqueId("shared".into()),
            goal_ref: Nullable::Null,
            revision: w::Revision(format!("revision:{id}")),
        }
    }

    #[test]
    fn selects_only_the_explicit_binding_in_an_arbitrarily_named_environment() {
        let environment = EnvironmentView {
            id: OpaqueId("sales:east".into()),
            name: "동부 영업 / first cut".into(),
            revision: w::Revision("environment-revision".into()),
            bindings: vec![
                binding("audit", "archive", "audit"),
                binding("live", "archive", "orders"),
            ],
        };
        let mut requested = SelectionInput {
            env: Some(environment.name.clone()),
            ..Default::default()
        };
        assert_eq!(
            select(&requested, Some(&environment)),
            Err(c::ErrorCode::InvalidInput)
        );
        requested.binding = Some(OpaqueId("live".into()));
        let resolved = select(&requested, Some(&environment)).unwrap();
        assert_eq!(resolved.scope.0, "orders");
        assert_eq!(resolved.binding.unwrap().1.0, "revision:live");
        requested.target = Some(OpaqueId("other".into()));
        assert_eq!(
            select(&requested, Some(&environment)),
            Err(c::ErrorCode::Conflict)
        );
        assert_eq!(select(&requested, None), Err(c::ErrorCode::InvalidInput));
    }

    #[test]
    fn explicit_target_without_scope_and_graph_is_not_a_database_selection() {
        let requested = SelectionInput {
            target: Some(OpaqueId("one".into())),
            ..Default::default()
        };
        assert_eq!(select(&requested, None), Err(c::ErrorCode::InvalidInput));
    }
}
