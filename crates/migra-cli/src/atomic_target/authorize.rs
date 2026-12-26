//! Write what this home may do with one SQLite file or D1 database.
use super::*;
use crate::{
    authorize_command::{Request, new_incarnation, starting_incarnation, write_files},
    environment_outcome::Progress,
    execution_profile::BuiltinProfile,
    local_project_session::ProjectCommand,
};
use migra_adapter_d1::{D1, Database};
use migra_contracts::{
    cli::TargetAuthorizationView,
    codec::CodecFailure,
    commands::CodecError,
    documents::{ConnectionEndpoint, CredentialReference},
};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use zeroize::Zeroizing;

const TOKEN: &str = "d1.token";

pub(crate) async fn write<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    mut request: Request<'_>,
    entry: &BuiltinProfile,
    root: Option<PathBuf>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<TargetAuthorizationView, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let refuse = |reason| publications.error(ErrorCode::InvalidInput, reason);
    let invalid = || corrupt(publications);
    let input = request.input;
    // Creating the history is a write like any other here.
    if input.allow_initialize && !input.allow_apply {
        return Err(refuse("authorize.initialize-needs-apply"));
    }
    let call = &project.context.call;
    let roots = project.host.roots();
    let own = project.stores.project_id();
    let selected = &request.registration.selected;
    let key = policy_key(own, &request.registration).map_err(|_| invalid())?;
    let kept = read_policy_asset(roots.state(), &key, "atomic-policy.json", call, 65_536)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Policy>(&bytes).ok())
        .filter(|policy| request.registered(&policy.target_binding, &policy.target_revision));

    let connection = &request.registration.connection;
    let (endpoint, identity, transport): (_, _, Arc<dyn Transport>) =
        match (entry.provider, &connection.endpoint, &connection.credential) {
            (
                Provider::Sqlite,
                ConnectionEndpoint::LocalDatabase { path, .. },
                CredentialReference::None,
            ) => {
                let root = root
                    .or_else(|| match kept.as_ref().map(|policy| &policy.endpoint) {
                        Some(Endpoint::Sqlite { root, .. }) => Some(root.clone()),
                        _ => None,
                    })
                    .ok_or_else(|| refuse("authorize.root-required"))?;
                let opened = open_sqlite(&root, &path.0, call, publications)?;
                let endpoint = Endpoint::Sqlite {
                    root,
                    file: opened.identity().clone(),
                };
                let identity = sqlite_identity(roots, &opened).ok_or_else(invalid)?;
                (
                    endpoint,
                    identity,
                    Arc::new(migra_adapter_sqlite::Sqlite(opened)),
                )
            }
            (
                Provider::D1,
                ConnectionEndpoint::Registered { payload, .. },
                CredentialReference::Provider {
                    provider,
                    reference,
                },
            ) if payload.file.0 == "d1.json" && payload.bindings.is_empty() => {
                let before = match kept.as_ref().map(|policy| &policy.endpoint) {
                    Some(Endpoint::D1 { database, .. }) => Some(database),
                    _ => None,
                };
                let part =
                    |given: &Option<String>, kept: Option<&String>| given.clone().or(kept.cloned());
                let (Some(account_id), Some(database_id)) = (
                    part(
                        &input.account_id,
                        before.map(|database| &database.account_id),
                    ),
                    part(
                        &input.database_id,
                        before.map(|database| &database.database_id),
                    ),
                ) else {
                    return Err(refuse("authorize.database-required"));
                };
                let database = Database {
                    account_id,
                    database_id,
                };
                if !database.valid() {
                    return Err(refuse("authorize.database-id"));
                }
                let token = match &request.secret {
                    Some(token) => token.clone(),
                    None if kept.is_some() => Zeroizing::new(
                        read_policy_asset(roots.state(), &key, TOKEN, call, 4096)
                            .map_err(|_| refuse("authorize.secret-required"))?,
                    ),
                    None => return Err(refuse("authorize.secret-required")),
                };
                let transport = std::str::from_utf8(&token)
                    .ok()
                    .and_then(|token| D1::new(&database, token))
                    .ok_or_else(|| refuse("authorize.secret-file"))?;
                let identity = d1_identity(&database);
                let endpoint = Endpoint::D1 {
                    database,
                    provider: provider.0.clone(),
                    reference: reference.0.clone(),
                };
                (endpoint, identity, Arc::new(transport))
            }
            _ => return Err(publications.error(ErrorCode::Unsupported, "authorize.connection")),
        };

    let physical = physical(entry.adapter_id, &identity).ok_or_else(invalid)?;
    let recorded = recorded_owner(transport, call, publications).await?;
    if let Some(owner) = &recorded {
        let reason = if owner.project != own.as_str() {
            Some("authorize.other-project")
        } else if owner.scope != selected.scope.0 || owner.graph != selected.graph.0 {
            Some("authorize.other-scope")
        } else if entry.provider == Provider::D1 && owner.physical != physical {
            Some("authorize.other-database")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(conflict(publications, reason));
        }
    }
    let initialize = recorded.is_none() && input.allow_initialize;
    if recorded.is_none() && input.allow_apply && !initialize {
        return Err(conflict(publications, "authorize.no-history"));
    }
    let allowed =
        (kept.filter(|policy| policy.graph_id == selected.graph)).map(|policy| policy.incarnation);
    let incarnation = match (&recorded, allowed) {
        (Some(owner), _) => OpaqueId(owner.incarnation.clone()),
        (None, allowed) if initialize => {
            starting_incarnation(project, &request, &physical, allowed, publications).await?
        }
        // Nothing starts under this name; a history that got lost stays known.
        (None, Some(allowed)) => allowed,
        (None, None) => new_incarnation(call, publications)?,
    };

    let database = match &endpoint {
        Endpoint::D1 { database, .. } => {
            Some(serde_json::to_vec_pretty(database).map_err(|_| invalid())?)
        }
        Endpoint::Sqlite { .. } => None,
    };
    let policy = Policy {
        format_revision: 1,
        profile: request.profile.clone(),
        target_binding: request.registration.target.payload.clone(),
        target_revision: request.registration.target.revision.clone(),
        graph_id: selected.graph.clone(),
        incarnation: incarnation.clone(),
        valid_until: request.valid_until.clone(),
        initialize,
        write: input.allow_apply,
        endpoint,
    };
    let policy = serde_json::to_vec_pretty(&policy).map_err(|_| refuse("authorize.root"))?;
    let mut files = vec![];
    if let Some(token) = &request.secret {
        files.push((TOKEN, Some(token.as_slice())));
    }
    if let Some(database) = &database {
        files.push(("d1.json", Some(database.as_slice())));
    }
    files.push(("atomic-policy.json", Some(policy.as_slice())));
    write_files(project, &request, &files, publications, progress)?;

    request.secret = None;
    let granted = initialize.then(|| incarnation.clone());
    let (physical, history) = match recorded {
        Some(owner) => (owner.physical, Some(incarnation)),
        None => (physical, None),
    };
    Ok(request.view(physical, history, granted))
}

/// Whose history the database has, if it has one.
async fn recorded_owner(
    transport: Arc<dyn Transport>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Owner>, PortError> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let deadline = call.deadline.map_or(deadline, |limit| limit.min(deadline));
    let read = |statement| {
        let transport = Arc::clone(&transport);
        async move {
            let rows = tokio::task::spawn_blocking(move || {
                let left = deadline.saturating_duration_since(Instant::now());
                transport.query(&[statement], false, left)
            });
            rows.await
                .unwrap_or(Err(Failure::Indeterminate))
                .and_then(|mut result| result.pop().ok_or(Failure::InvalidResult))
                .map_err(|failure| fault(publications, failure))
        }
    };
    let unreadable = || conflict(publications, "authorize.history-unreadable");
    let objects = journal::decode::<Object>(read(journal::objects()).await?)
        .map_err(|failure| fault(publications, failure))?;
    match journal::has_authority(&objects) {
        Some(false) => Ok(None),
        Some(true) => (journal::decode::<Head>(read(journal::head()).await?).ok())
            .and_then(|mut heads| heads.pop())
            .and_then(|head| serde_json::from_str(&head.owner).ok())
            .map(Some)
            .ok_or_else(unreadable),
        None => Err(unreadable()),
    }
}
