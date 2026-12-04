//! Owner-authorized worktree changes over native source identities.
use crate::{
    environment_outcome::Progress,
    initialization_command::Publications,
    local_initialization::{LocalInitializationHost, native},
    local_project::LocalProjectOwner,
    worktree_links::{self, Change},
};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, EffectStatus, Nullable, OpaqueId,
    cli::{
        AbsolutePath, MutationDisposition, MutationResult, WorktreeLinkInput, WorktreeListData,
        WorktreeUnlinkInput, WorktreeView,
    },
    worktree_links::Link,
};
use migra_core::ErrorCode;
use migra_host::{
    authorization::AuthorizationFault,
    local_authorization::LocalAuthorizationFault,
    local_roots::{LocalRootMode, RegisteredLocalRoots},
};
use std::path::Path;

pub(crate) fn list<S, P>(
    owner: &LocalProjectOwner<S, P>,
    source: &Path,
    call: &CallContext,
    publications: &Publications,
) -> Result<WorktreeListData, PortError>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let primary = owner.primary_roots();
    let path = owner
        .linked_root()
        .map(|link| link.primary_root.clone())
        .map_or_else(|| absolute(source, publications), Ok)?;
    let mut worktrees = vec![WorktreeView {
        worktree_id: OpaqueId(primary.worktree_id().as_str().into()),
        source_root: OpaqueId(primary.source_id().as_str().into()),
        path,
        revision: Nullable::Null,
        linked: true,
        primary: true,
    }];
    for link in worktree_links::list(owner.roots(), call)
        .map_err(|error| publications.error(error, "worktree.list"))?
    {
        if link.project.0 == owner.project_id().as_str()
            && link.anchor == *owner.creation().artifact()
        {
            worktrees.push(view(link));
        }
    }
    Ok(WorktreeListData {
        project_id: OpaqueId(owner.project_id().as_str().into()),
        worktrees,
    })
}

pub(crate) struct WorktreePaths<'a> {
    pub source: &'a Path,
    pub state: &'a Path,
    pub candidate: &'a Path,
}

pub(crate) async fn link<S, P>(
    owner: &LocalProjectOwner<S, P>,
    paths: WorktreePaths<'_>,
    call: &CallContext,
    input: &WorktreeLinkInput,
    request: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<MutationResult<WorktreeView>, PortError>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let WorktreePaths {
        source,
        state,
        candidate,
    } = paths;
    let primary = check_primary(owner, publications)?;
    let path = absolute(candidate, publications)?;
    let body = serde_json::json!({"path":path, "if_revision": input.if_revision});
    let (id, meaning) = request_id(owner, call, request, "worktree_link", body, publications)?;
    if let Some(original) = worktree_links::replay(primary, call, &id, &meaning)
        .map_err(|error| publications.error(error, "worktree.original"))?
    {
        return Ok(finish(original, true, progress));
    }
    if candidate.starts_with(state) || state.starts_with(candidate) {
        return Err(publications.error(ErrorCode::InvalidInput, "worktree.source-root"));
    }
    let registered = RegisteredLocalRoots::open(
        crate::initialization_command::native(candidate),
        crate::initialization_command::native(state),
        LocalRootMode::ReadOnly,
        &native(call),
    )
    .map_err(|failure| {
        let code = match failure.original {
            migra_host::local_roots::LocalRootCause::Native(error) => {
                crate::local_errors::native(&error.code)
            }
            _ => ErrorCode::IntegrityFailed,
        };
        publications.error(code, "worktree.source-root")
    })?;
    if registered.source_id() == primary.source_id() || registered.host_id() != primary.host_id() {
        return Err(publications.error(ErrorCode::Conflict, "worktree.source-root"));
    }
    let project = OpaqueId(owner.project_id().as_str().into());
    let link = Link {
        project: project.clone(),
        anchor: owner.creation().artifact().clone(),
        primary_root: absolute(source, publications)?,
        source_root: OpaqueId(registered.source_id().as_str().into()),
        worktree: OpaqueId(registered.worktree_id().as_str().into()),
        path,
        revision: w::Revision(String::new()),
        linked: true,
    };
    let admit = async {
        worktree_links::match_project(&registered, &project, call)?;
        check_uninitialized(candidate, state, &registered, call, publications).await?;
        owner
            .authorize()
            .await
            .map_err(|failure| crate::local_project_session::code(&failure))?;
        Ok(())
    };
    let result = worktree_links::change(
        primary,
        call,
        &id,
        &meaning,
        Change::Link(link),
        input.if_revision.as_ref(),
        admit,
    )
    .await;
    project_result(result, publications, progress)
}

pub(crate) async fn unlink<S, P>(
    owner: &LocalProjectOwner<S, P>,
    call: &CallContext,
    input: &WorktreeUnlinkInput,
    request: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<MutationResult<WorktreeView>, PortError>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let primary = check_primary(owner, publications)?;
    let body = serde_json::to_value(input)
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "worktree.input"))?;
    let (id, meaning) = request_id(owner, call, request, "worktree_unlink", body, publications)?;
    if let Some(original) = worktree_links::replay(primary, call, &id, &meaning)
        .map_err(|error| publications.error(error, "worktree.original"))?
    {
        return Ok(finish(original, true, progress));
    }
    let project = OpaqueId(owner.project_id().as_str().into());
    let current = worktree_links::list(primary, call)
        .map_err(|error| publications.error(error, "worktree.link-catalog"))?
        .into_iter()
        .find(|link| {
            link.worktree == input.worktree_id
                && link.project == project
                && link.anchor == *owner.creation().artifact()
        })
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "worktree.id"))?;
    let result = worktree_links::change(
        primary,
        call,
        &id,
        &meaning,
        Change::Unlink {
            project,
            source: current.source_root,
        },
        Some(&input.if_revision),
        async {
            owner
                .authorize()
                .await
                .map(|_| ())
                .map_err(|failure| crate::local_project_session::code(&failure))
        },
    )
    .await;
    project_result(result, publications, progress)
}

async fn check_uninitialized(
    candidate: &Path,
    state: &Path,
    registered: &RegisteredLocalRoots,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), ErrorCode> {
    let host = LocalInitializationHost::open_history(
        crate::initialization_command::native(candidate),
        crate::initialization_command::native(state),
        call.clone(),
        None,
        |fault, _: &CallContext| {
            publications.error(crate::local_errors::policy(&fault), "worktree.source-owner")
        },
        |fault: AuthorizationFault, _: &CallContext| {
            publications.error(fault.code, "worktree.source-policy")
        },
    )
    .await
    .map_err(|failure| crate::local_errors::host(&failure))?;
    if host.roots().source_id() != registered.source_id()
        || host.roots().host_id() != registered.host_id()
    {
        return Err(ErrorCode::Conflict);
    }
    let context = host
        .authorize()
        .await
        .map_err(|failure| crate::local_errors::host(&failure))?;
    let errors = publications
        .store(&context.actor.policy, call)
        .map_err(|error| error.code)?;
    let history = host
        .history(errors)
        .await
        .map_err(|failure| crate::local_errors::host(&failure))?;
    use migra_store::initialization::InitializationReservationObservation as O;
    match history.observe(call).map_err(|error| error.code)? {
        O::NotRecorded => Ok(()),
        O::Reserved { .. } => Err(ErrorCode::Conflict),
        _ => Err(ErrorCode::Unavailable),
    }
}

fn check_primary<'a, S, P>(
    owner: &'a LocalProjectOwner<S, P>,
    publications: &Publications,
) -> Result<&'a RegisteredLocalRoots, PortError>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    if owner.linked_root().is_some() {
        return Err(publications.error(ErrorCode::Denied, "worktree.primary-owner"));
    }
    Ok(owner.primary_roots())
}

fn request_id<S, P>(
    owner: &LocalProjectOwner<S, P>,
    call: &CallContext,
    request: &mut Option<OpaqueId>,
    command: &str,
    body: serde_json::Value,
    publications: &mut Publications,
) -> Result<(OpaqueId, w::Digest), PortError>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let invalid = || publications.error(ErrorCode::InvalidInput, "worktree.request");
    let id = request
        .get_or_insert_with(|| OpaqueId(format!("worktree:{}", call.correlation_id.as_str())))
        .clone();
    let core_id = w::raw_core::identity(&id).map_err(|_| invalid())?;
    let meaning = w::codec::canonical_json(
        "migra/worktree-request/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "command": command, "project": owner.project_id().as_str(),
            "primary": owner.primary_roots().source_id().as_str(), "input": body,
        }),
    )
    .map_err(|_| invalid())?
    .digest;
    crate::environment_mutation::link(publications, &core_id, None, None);
    Ok((id, meaning))
}

fn view(link: Link) -> WorktreeView {
    WorktreeView {
        path: link.path,
        linked: link.linked,
        primary: false,
        revision: Nullable::Value(link.revision),
        worktree_id: link.worktree,
        source_root: link.source_root,
    }
}

fn absolute(path: &Path, publications: &Publications) -> Result<AbsolutePath, PortError> {
    path.to_str()
        .filter(|_| path.is_absolute())
        .map(|path| AbsolutePath(path.into()))
        .ok_or_else(|| publications.error(ErrorCode::InvalidInput, "worktree.absolute-path"))
}

fn finish(link: Link, replayed: bool, progress: &mut Progress) -> MutationResult<WorktreeView> {
    let revision = Nullable::Value(link.revision.clone());
    progress.completed = true;
    progress.replayed = replayed;
    progress.effect = Some(if replayed {
        EffectStatus::None
    } else {
        EffectStatus::Complete
    });
    MutationResult {
        resource: Nullable::Value(view(link)),
        revision,
        disposition: MutationDisposition::Committed,
        replayed,
        receipt_ref: Nullable::Null,
        recovery: Nullable::Null,
    }
}

fn project_result(
    result: Result<(Link, bool), (ErrorCode, bool)>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<MutationResult<WorktreeView>, PortError> {
    match result {
        Ok((link, replayed)) => Ok(finish(link, replayed, progress)),
        Err((code, unknown)) => {
            let mut error = publications.error(code, "worktree.link-catalog");
            if unknown {
                progress.effect = Some(EffectStatus::Unknown);
                error.retry = migra_core::Retry::ReconcileFirst;
            }
            Err(error)
        }
    }
}
