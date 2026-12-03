use super::*;
use migra_app::{
    management::{
        environment_binding::{self, BindingChange, BindingObservation},
        environments::EnvironmentObservation,
        record_read,
        target_read::{TargetLookup, TargetReader},
    },
    storage::{ArtifactReadRequest, ProjectRecordRead},
};
use w::commands::ArtifactDocument;

pub(super) fn selection(input: &CommandInput) -> Option<(&str, &str, Option<&w::Revision>)> {
    match input {
        CommandInput::EnvBind(request) => match &request.body {
            EnvBindInput::Database {
                env,
                resource,
                if_revision,
                ..
            }
            | EnvBindInput::ExistingResource {
                env,
                resource,
                if_revision,
                ..
            } => Some((env, resource, if_revision.as_ref())),
        },
        CommandInput::EnvUnbind(request) => Some((
            &request.body.env,
            &request.body.resource,
            Some(&request.body.if_revision),
        )),
        _ => None,
    }
}

pub(super) async fn observe<E: Fn(CodecFailure) -> CodecError>(
    reader: &EnvironmentReader<'_, E>,
    context: &UseCaseContext,
    project: &c::ProjectId,
    selected: (&str, &str, Option<&w::Revision>),
    publications: &Publications,
) -> Result<(EnvironmentObservation, BindingObservation), PortError> {
    let (env, resource, expected) = selected;
    let EnvironmentLookup::Found {
        original: environment,
        generation,
    } = lookup(reader, context, project, env, publications).await?
    else {
        return Err(publications.error(c::ErrorCode::NotFound, "binding.environment"));
    };
    let previous = environment_binding::observe(
        reader.project,
        reader.artifacts,
        reader.registry,
        project,
        &environment,
        &generation,
        resource,
        &context.call,
    )
    .await
    .map_err(|failure| crate::environment_command::read_failure(publications, failure))?;
    match (&previous, expected) {
        (BindingObservation::Available { .. }, None) => {}
        (BindingObservation::Bound(binding), Some(revision)) if revision == &binding.revision => {}
        _ => return Err(publications.error(c::ErrorCode::Conflict, "binding.revision")),
    }
    Ok((environment, previous))
}

async fn goal<E: Fn(CodecFailure) -> CodecError>(
    value: Option<&ArtifactInput>,
    reader: &EnvironmentReader<'_, E>,
    project: &c::ProjectId,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<w::ArtifactRef>, PortError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let invalid = || publications.error(c::ErrorCode::InvalidInput, "binding.goal");
    let reference = match value {
        ArtifactInput::Exact { artifact } => artifact.clone(),
        ArtifactInput::Registered {
            id,
            expected_revision,
        } => {
            if id.is_empty() || id.chars().any(char::is_control) {
                return Err(invalid());
            }
            let row = reader
                .project
                .read(ProjectRecordRead {
                    project_id: project.clone(),
                    key: ProjectRecordKey::ArtifactNamedRef { name: id.clone() },
                    ctx: call.clone(),
                })
                .await?
                .ok_or_else(|| publications.error(c::ErrorCode::NotFound, "binding.goal"))?;
            if expected_revision
                .as_ref()
                .is_some_and(|value| value != &row.revision)
            {
                return Err(publications.error(c::ErrorCode::Conflict, "binding.goal-revision"));
            }
            let mut remaining = 1_048_576;
            let ArtifactDocument::NamedArtifactRef(named) = record_read::document(
                reader.artifacts,
                reader.registry,
                call,
                &row,
                &mut remaining,
            )
            .await
            .map_err(|failure| crate::environment_command::read_failure(publications, failure))?
            else {
                return Err(invalid());
            };
            if &named.name != id
                || row.key != (ProjectRecordKey::ArtifactNamedRef { name: id.clone() })
            {
                return Err(invalid());
            }
            named.artifact
        }
    };
    reader
        .artifacts
        .open_artifact(ArtifactReadRequest {
            artifact: w::raw_core::artifact(&reference).map_err(|_| invalid())?,
            ctx: call.clone(),
        })
        .await?
        .close()
        .await?;
    Ok(Some(reference))
}

pub(super) async fn resolve<E: Fn(CodecFailure) -> CodecError>(
    reader: &EnvironmentReader<'_, E>,
    context: &UseCaseContext,
    project: &c::ProjectId,
    input: &CommandInput,
    publications: &Publications,
) -> Result<(EnvironmentObservation, BindingChange), PortError> {
    let selected = selection(input)
        .ok_or_else(|| publications.error(c::ErrorCode::Internal, "binding.command"))?;
    let (_, resource, expected) = selected;
    let (environment, previous) = observe(reader, context, project, selected, publications).await?;
    let (next, target_revision) = match input {
        CommandInput::EnvBind(request) => match &request.body {
            EnvBindInput::Database {
                target,
                scope,
                graph,
                goal: goal_ref,
                ..
            } => {
                let invalid =
                    || publications.error(c::ErrorCode::InvalidInput, "binding.selection");
                let id = w::raw_core::identity(target).map_err(|_| invalid())?;
                let _: c::ScopeId = w::raw_core::identity(scope).map_err(|_| invalid())?;
                let _: c::GraphId = w::raw_core::identity(graph).map_err(|_| invalid())?;
                let targets = TargetReader {
                    project: reader.project,
                    artifacts: reader.artifacts,
                    registry: reader.registry,
                    authorization: reader.authorization,
                };
                let TargetLookup::Found(observed) = targets
                    .lookup(context, project, id)
                    .await
                    .map_err(|failure| {
                        crate::environment_command::read_failure(publications, failure)
                    })?
                else {
                    return Err(publications.error(c::ErrorCode::NotFound, "binding.target"));
                };
                if !matches!(&observed.record.state, TargetState::Active { scope_snapshots, .. }
                    if scope_snapshots.iter().any(|item| item.id == *scope))
                {
                    return Err(invalid());
                }
                let goal_ref = goal(
                    goal_ref.as_ref(),
                    reader,
                    project,
                    &context.call,
                    publications,
                )
                .await?;
                (
                    Some(PersistentBinding::Database {
                        target_ref: target.clone(),
                        scope_ref: scope.clone(),
                        graph_ref: graph.clone(),
                        goal_ref,
                    }),
                    Some(observed.revision),
                )
            }
            EnvBindInput::ExistingResource { .. } => {
                return Err(
                    publications.error(c::ErrorCode::Unsupported, "binding.runtime-profile")
                );
            }
        },
        CommandInput::EnvUnbind(_) => (None, None),
        _ => unreachable!("selected environment binding command"),
    };
    Ok((
        environment,
        BindingChange {
            resource: resource.into(),
            previous,
            expected: expected.cloned(),
            next,
            target_revision,
        },
    ))
}
