//! Look at one database with its owner's credential and write the policy files
//! that say what this home may do with it.
use crate::{
    atomic_target, build_artifacts as objects,
    environment_outcome::Progress,
    execution_profile::{POSTGRES_TCP_V1, Provider, Route, route},
    initialization_command::Publications,
    local_project_session::ProjectCommand,
    plan_observation,
    plan_selection::{self, RegisteredSelection},
    text::Detail,
};
use migra_adapter_postgres::{
    PLANNED_POSTGRES_PROFILE,
    crypto::builtin_provider,
    driver::{Endpoint, Password, Protection, TlsTrust},
    inspection::{HistoryIdentity, IdentityRequest, identify},
};
use migra_app::{
    execution::BootstrapContext,
    foundation::{CallContext, PortError},
};
use migra_contracts::{
    self as w, EffectStatus, Nullable, OpaqueId,
    cli::{
        AuthorityState, AuthorizedAction, PathInput, SqlFileTable, TargetAuthorizationView,
        TargetAuthorizeInput,
    },
    codec::CodecFailure,
    commands::CodecError,
    documents::{ConnectionEndpoint, CredentialReference, SourceSelector, TlsPolicy},
    domain::{FixedRuntimeProfileRef, Timestamp},
    execution as x,
};
use migra_core::ErrorCode;
use migra_host::{
    authorization::AuthorizationFault,
    connection_policy::{
        BootstrapGrant, ConnectionPolicy, RegisteredConnectionPolicy, SQL_FILE_POLICY,
        SqlFileLedger, SqlFilePolicy, policy_key, read_policy_asset, write_policy_assets,
    },
    local_authorization::LocalAuthorizationFault,
};
use migra_platform::{PlatformContext, input::ExplicitInputs, startup::random_bytes};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const VALID_FOR: Duration = Duration::from_secs(90 * 86_400);
const CONNECT: Duration = Duration::from_secs(10);
const PASSWORD: &str = "credentials/password";
const CERTIFICATE: &str = "ca.der";

pub(crate) async fn authorize<E, S, P, R>(
    project: &ProjectCommand<'_, E, S, P>,
    inputs: &ExplicitInputs<R>,
    input: &TargetAuthorizeInput,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<TargetAuthorizationView, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    R: Read + Send,
{
    let registration = plan_selection::read(
        project.registry,
        project.stores,
        project.context,
        project.host.authorization(),
        &input.selection,
        publications,
    )
    .await?;
    let route = route(&registration.connection);
    let (adapter, profile, provider) = match route {
        Route::Postgres => (PLANNED_POSTGRES_PROFILE.adapter_id, POSTGRES_TCP_V1, None),
        Route::Atomic(Some(entry)) => (entry.adapter_id, entry.profile_id, Some(entry.provider)),
        Route::Atomic(None) | Route::Stdio => {
            return Err(publications.error(ErrorCode::Unsupported, "authorize.adapter"));
        }
    };
    if let Some(unused) = unused_option(input, provider) {
        return Err(publications.error(ErrorCode::InvalidInput, unused));
    }
    let request = Request {
        input,
        profile: locked_profile(project, adapter, profile, publications).await?,
        secret: (input.secret_file.as_ref())
            .map(|path| secret(inputs, path, publications))
            .transpose()?,
        valid_until: end(input, publications)?,
        registration,
    };
    match route {
        Route::Atomic(Some(entry)) => {
            let root = (input.root.as_ref())
                .map(|root| directory(inputs, root, publications))
                .transpose()?;
            atomic_target::authorize::write(project, request, entry, root, publications, progress)
                .await
        }
        _ => {
            let authority = (input.ca_file.as_ref())
                .map(|path| certificate(inputs, path, publications))
                .transpose()?;
            postgres(project, request, authority, publications, progress).await
        }
    }
}

/// What the owner asked for, checked and read.
pub(crate) struct Request<'a> {
    pub input: &'a TargetAuthorizeInput,
    pub registration: RegisteredSelection,
    pub profile: FixedRuntimeProfileRef,
    pub secret: Option<Zeroizing<Vec<u8>>>,
    pub valid_until: String,
}

impl Request<'_> {
    pub(crate) fn view(
        &self,
        physical: String,
        history: Option<OpaqueId>,
        granted: Option<OpaqueId>,
    ) -> TargetAuthorizationView {
        let selected = &self.registration.selected;
        let initialized = history.is_some();
        let mut allowed = vec![AuthorizedAction::Observe];
        if granted.is_some() {
            allowed.push(AuthorizedAction::Initialize);
        }
        if self.input.allow_apply {
            allowed.push(AuthorizedAction::Apply);
        }
        TargetAuthorizationView {
            target_id: selected.target.clone(),
            scope_id: selected.scope.clone(),
            graph_id: selected.graph.clone(),
            physical_target_id: OpaqueId(physical),
            target_incarnation: history.or(granted).map_or(Nullable::Null, Nullable::Value),
            authority_state: if initialized {
                AuthorityState::Initialized
            } else {
                AuthorityState::Uninitialized
            },
            allowed,
            valid_until: Timestamp(self.valid_until.clone()),
            other_graphs: vec![],
            missing_from_history: false,
            sql_file_table: None,
        }
    }

    /// Whether files written for `binding` still describe this registration.
    /// Nothing carries over from another one, least of all a secret.
    pub(crate) fn registered(&self, binding: &w::ArtifactRef, revision: &w::Revision) -> bool {
        let target = &self.registration.target;
        binding == &target.payload && revision == &target.revision
    }
}

/// The result in words.
pub(crate) fn summary(view: &TargetAuthorizationView) -> Vec<Detail> {
    let actions: Vec<_> = (view.allowed.iter())
        .map(|action| match action {
            AuthorizedAction::Observe => "read it".into(),
            AuthorizedAction::Initialize => "start its Migra history".into(),
            AuthorizedAction::Apply => "apply plans".into(),
            AuthorizedAction::SqlFiles => match &view.sql_file_table {
                Some(table) => {
                    format!("run SQL files recorded in {}.{}", table.schema, table.table)
                }
                None => "run SQL files".into(),
            },
            AuthorizedAction::Roles => "change roles of the server in them".into(),
        })
        .collect();
    let mut lines = vec![
        Detail::exact("Database", view.physical_target_id.0.clone()),
        Detail::Required(format!(
            "Until {}, this machine may {}.",
            view.valid_until.0,
            actions.join(", ")
        )),
    ];
    if !view.other_graphs.is_empty() {
        let graphs: Vec<_> = (view.other_graphs.iter())
            .map(|graph| graph.0.as_str())
            .collect();
        lines.push(Detail::Required(format!(
            "Until then it may also apply plans of {}.",
            graphs.join(", ")
        )));
    }
    if view.missing_from_history {
        lines.push(Detail::Required(
            "The history of this database does not have this scope and graph yet. A plan with --intent scope adds them.".into(),
        ));
    }
    if view.authority_state == AuthorityState::Uninitialized
        && !view.allowed.contains(&AuthorizedAction::Initialize)
    {
        lines.push(Detail::Required(
            "The database has no Migra history yet. Use --allow-initialize to let a plan start one."
                .into(),
        ));
    }
    lines
}

/// The first option that this kind of database, or the command without
/// another option, has no use for.
fn unused_option(input: &TargetAuthorizeInput, provider: Option<Provider>) -> Option<&'static str> {
    let postgres = provider.is_none();
    let sqlite = provider == Some(Provider::Sqlite);
    let d1 = provider == Some(Provider::D1);
    [
        (
            input.allow_sql_files.is_some() && !postgres,
            "authorize.unused-allow-sql-files",
        ),
        (
            input.allow_roles && !postgres,
            "authorize.unused-allow-roles",
        ),
        (
            input.allow_roles && input.allow_sql_files.is_none(),
            "authorize.roles-need-sql-files",
        ),
        (
            input.ca_file.is_some() && !postgres,
            "authorize.unused-ca-file",
        ),
        (
            input.address.is_some() && !postgres,
            "authorize.unused-address",
        ),
        (input.root.is_some() && !sqlite, "authorize.unused-root"),
        (
            input.account_id.is_some() && !d1,
            "authorize.unused-account-id",
        ),
        (
            input.database_id.is_some() && !d1,
            "authorize.unused-database-id",
        ),
        (
            input.secret_file.is_some() && sqlite,
            "authorize.unused-secret-file",
        ),
    ]
    .into_iter()
    .find_map(|(unused, reason)| unused.then_some(reason))
}

fn end(input: &TargetAuthorizeInput, publications: &Publications) -> Result<String, PortError> {
    let invalid = || publications.error(ErrorCode::InvalidInput, "authorize.valid-for");
    let length = match &input.valid_for {
        Some(length) => crate::apply_command::control::duration(length).ok_or_else(invalid)?,
        None => VALID_FOR,
    };
    let length = jiff::SignedDuration::try_from(length).map_err(|_| invalid())?;
    let end = (jiff::Timestamp::now().checked_add(length)).map_err(|_| invalid())?;
    let end = end.round(jiff::Unit::Second).map_err(|_| invalid())?;
    Ok(end.to_string())
}

fn unread(
    failure: migra_platform::input::InputFailure,
    site: &'static str,
    publications: &Publications,
) -> PortError {
    publications.error(crate::local_errors::native(&failure.code), site)
}

/// The secret without the line break that editors and `echo` leave.
fn secret<R: Read + Send>(
    inputs: &ExplicitInputs<R>,
    path: &PathInput,
    publications: &Publications,
) -> Result<Zeroizing<Vec<u8>>, PortError> {
    const MOST: u64 = 32_770;
    let site = "authorize.secret-file";
    let read = if path.0 == "-" {
        inputs.standard_input(MOST)
    } else {
        inputs.file(Path::new(&path.0), MOST)
    };
    let mut bytes = Zeroizing::new(read.map_err(|failure| unread(failure, site, publications))?);
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.is_empty() {
        return Err(publications.error(ErrorCode::InvalidInput, "authorize.secret-empty"));
    }
    Ok(bytes)
}

/// The one certificate of a DER or PEM file, in DER.
fn certificate<R: Read + Send>(
    inputs: &ExplicitInputs<R>,
    path: &PathInput,
    publications: &Publications,
) -> Result<Vec<u8>, PortError> {
    let site = "authorize.ca-file";
    let bytes = inputs
        .file(Path::new(&path.0), 1024 * 1024)
        .map_err(|failure| unread(failure, site, publications))?;
    one_certificate(bytes)
        .map_err(|reason| publications.error(ErrorCode::InvalidInput, reason))
        .and_then(|bytes| {
            (bytes.len() <= 65_536)
                .then_some(bytes)
                .ok_or_else(|| publications.error(ErrorCode::BudgetExceeded, site))
        })
}

fn one_certificate(bytes: Vec<u8>) -> Result<Vec<u8>, &'static str> {
    const PEM: &[u8] = b"-----BEGIN ";
    if !bytes.windows(PEM.len()).any(|part| part == PEM) {
        return Ok(bytes);
    }
    let mut certificates = CertificateDer::pem_slice_iter(&bytes);
    let first = (certificates.next())
        .and_then(Result::ok)
        .ok_or("authorize.ca-file")?;
    if certificates.next().is_some() {
        return Err("authorize.one-certificate");
    }
    Ok(first.to_vec())
}

fn directory<R: Read + Send>(
    inputs: &ExplicitInputs<R>,
    path: &PathInput,
    publications: &Publications,
) -> Result<PathBuf, PortError> {
    let site = "authorize.root";
    let path = inputs
        .path(Path::new(&path.0))
        .map_err(|failure| unread(failure, site, publications))?;
    // A canonical path of Windows starts with a prefix that SQLite refuses.
    std::path::absolute(path).map_err(|_| publications.error(ErrorCode::InvalidInput, site))
}

async fn locked_profile<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    adapter: &str,
    profile: &str,
    publications: &Publications,
) -> Result<FixedRuntimeProfileRef, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *project;
    let (call, roots) = (&context.call, host.roots());
    let lock = crate::lock_command::read_lock(registry, roots, stores, call, publications).await?;
    let locked = &lock.record.payload;
    crate::lock_file::check(registry, stores, roots, locked, call, publications)?;
    let profile = (lock.document.profiles.iter())
        .find(|entry| entry.adapter_id.0 == adapter && entry.profile_id.0 == profile)
        .cloned()
        .ok_or_else(|| publications.error(ErrorCode::Conflict, "authorize.locked-profile"))?;
    let installed =
        crate::adapter_command::inspect(registry, stores, roots, None, call, publications).await?;
    if !installed.admits_reader(&profile) {
        return Err(publications.error(ErrorCode::Denied, "authorize.signed-profile"));
    }
    Ok(profile)
}

/// A name for a history that does not exist yet.
pub(crate) fn new_incarnation(
    call: &CallContext,
    publications: &Publications,
) -> Result<OpaqueId, PortError> {
    let mut entropy = [0; 16];
    let context = PlatformContext {
        max_read_bytes: entropy.len() as u64,
        ..crate::local_initialization::native(call)
    };
    random_bytes(&mut entropy, &context)
        .map_err(|_| publications.error(ErrorCode::Unavailable, "authorize.random"))?;
    let name: String = entropy.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(OpaqueId(format!("incarnation:{name}")))
}

/// The name under which a plan may start the history of a database that has
/// none: the one that the policy already allows, so that a plan made for it
/// stays valid, unless this project knows that history as lost.
pub(crate) async fn starting_incarnation<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    request: &Request<'_>,
    physical: &str,
    allowed: Option<OpaqueId>,
    publications: &Publications,
) -> Result<OpaqueId, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
{
    let call = &project.context.call;
    let selected = &request.registration.selected;
    if let Some(name) = allowed {
        let key = w::HistoryKey {
            physical_target_id: OpaqueId(physical.into()),
            target_incarnation: name.clone(),
            project_id: OpaqueId(project.stores.project_id().as_str().into()),
            scope_id: selected.scope.clone(),
            graph_id: selected.graph.clone(),
        };
        let known = crate::live_status::last_committed_authority(
            project.registry,
            project.stores,
            call,
            &key,
            publications,
        );
        if known.await?.is_none() {
            return Ok(name);
        }
    }
    new_incarnation(call, publications)
}

/// Write the files and keep the outcome of a write that stopped halfway.
pub(crate) fn write_files<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    request: &Request<'_>,
    files: &[(&str, Option<&[u8]>)],
    publications: &Publications,
    progress: &mut Progress,
) -> Result<(), PortError>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let failed = |code| publications.error(code, "authorize.policy-files");
    let selected = &request.registration.selected;
    let own = project.stores.project_id().as_str();
    let key = policy_key(own, &selected.target.0, &selected.scope.0).map_err(failed)?;
    progress.effect = Some(EffectStatus::Partial);
    write_policy_assets(
        project.host.roots().state(),
        &key,
        files,
        &project.context.call,
    )
    .map_err(failed)?;
    progress.effect = Some(EffectStatus::Complete);
    progress.completed = true;
    Ok(())
}

async fn postgres<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    mut request: Request<'_>,
    authority: Option<Vec<u8>>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<TargetAuthorizationView, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let input = request.input;
    let call = &project.context.call;
    let refuse = |reason| publications.error(ErrorCode::InvalidInput, reason);
    let corrupt = || publications.error(ErrorCode::IntegrityFailed, "authorize.registration");
    let registration = &request.registration;
    let selected = &registration.selected;
    let (
        ConnectionEndpoint::TcpDatabase {
            host,
            port,
            database,
            user,
            tls,
        },
        CredentialReference::Provider {
            provider,
            reference,
        },
        SourceSelector::PostgresqlSchemas(selector),
    ) = (
        &registration.connection.endpoint,
        &registration.connection.credential,
        &registration.declaration.selector,
    )
    else {
        return Err(publications.error(ErrorCode::Unsupported, "authorize.connection"));
    };
    let (trust_ref, verified) = match tls {
        TlsPolicy::VerifyFull { trust_ref } => (trust_ref, true),
        TlsPolicy::Disabled { policy_ref } => (policy_ref, false),
        TlsPolicy::VerifyCa { .. } => {
            return Err(publications.error(ErrorCode::Unsupported, "authorize.connection"));
        }
    };
    let table = (input.allow_sql_files.as_deref())
        .map(|name| sql_file_table(name).ok_or_else(|| refuse("authorize.sql-file-table")))
        .transpose()?;

    let target_id = w::raw_core::identity(&selected.target).map_err(|_| corrupt())?;
    let scope_id = w::raw_core::identity(&selected.scope).map_err(|_| corrupt())?;
    let own = project.stores.project_id();
    let state = project.host.roots().state();
    let kept = RegisteredConnectionPolicy::load(state.clone(), own, &target_id, &scope_id, call)
        .ok()
        .filter(|policy| {
            let target = &policy.document().target;
            request.registered(&target.binding, &target.binding_revision)
        });

    let password = match &request.secret {
        Some(password) => password.clone(),
        None if kept.is_some() => {
            let key = policy_key(own.as_str(), &selected.target.0, &selected.scope.0)
                .map_err(|_| corrupt())?;
            let read = read_policy_asset(state, &key, PASSWORD, call, 32_768);
            Zeroizing::new(read.map_err(|_| refuse("authorize.secret-required"))?)
        }
        None => return Err(refuse("authorize.secret-required")),
    };
    let certificate = match (verified, authority, &kept) {
        (false, Some(_), _) => return Err(refuse("authorize.unused-ca-file")),
        (false, None, _) => None,
        (true, Some(given), _) => Some(given),
        (true, None, Some(policy)) => (policy.tls_root(call).ok().flatten())
            .map(Some)
            .ok_or_else(|| refuse("authorize.ca-required"))?,
        (true, None, None) => return Err(refuse("authorize.ca-required")),
    };
    let postgres_error = |failure| {
        crate::apply_command::postgres_error(publications, failure, "authorize.connection")
    };
    let protection = match &certificate {
        Some(root) => Protection::Tls(
            TlsTrust::new(vec![root.clone()], builtin_provider()).map_err(postgres_error)?,
        ),
        None => Protection::Loopback,
    };

    let deadline = Instant::now() + CONNECT;
    let deadline = call.deadline.map_or(deadline, |limit| limit.min(deadline));
    let given = (input.address.as_deref())
        .map(|address| address.parse::<IpAddr>())
        .transpose()
        .map_err(|_| refuse("authorize.address"))?;
    let address = match given {
        Some(address) => address,
        None => plan_observation::look_up(&host.0, *port, deadline)
            .await
            .ok_or_else(|| publications.error(ErrorCode::Unavailable, "connection.address"))?,
    };
    if !verified && !address.is_loopback() {
        return Err(publications.error(ErrorCode::Denied, "authorize.loopback-address"));
    }

    let extent = objects::freeze(
        project.registry,
        "migra.data",
        serde_json::to_value(&registration.declaration.selector).map_err(|_| corrupt())?,
        publications,
    )?;
    let schemas: Vec<_> = selector.names.iter().map(|name| name.0.clone()).collect();
    let found = identify(
        IdentityRequest {
            endpoint: Endpoint {
                address,
                port: *port,
                server_name: host.0.clone(),
                database: database.0.clone(),
                user: user.0.clone(),
                application_name: "migra-authorize".into(),
                connect_timeout: CONNECT,
            },
            password: Password::new(password.to_vec()).map_err(postgres_error)?,
            protection,
            schemas: &schemas,
            context: &BootstrapContext {
                project_id: own.clone(),
                scope_id,
                graph_id: Some(w::raw_core::identity(&selected.graph).map_err(|_| corrupt())?),
            },
            extent: &w::raw_core::artifact(extent.artifact()).map_err(|_| corrupt())?,
            deadline,
        },
        &plan_observation::record_codec().ok_or_else(corrupt)?,
    )
    .await
    .map_err(postgres_error)?;

    let refuse_history = |reason| publications.error(ErrorCode::Conflict, reason);
    let physical = found.physical.as_str().to_owned();
    let (history, covers) = match found.history {
        HistoryIdentity::Absent => (None, true),
        HistoryIdentity::Unreadable => {
            return Err(refuse_history("authorize.history-unreadable"));
        }
        HistoryIdentity::Present { project, .. } if &project != own => {
            return Err(refuse_history("authorize.other-project"));
        }
        HistoryIdentity::Present {
            incarnation,
            covers,
            ..
        } => (Some(OpaqueId(incarnation.as_str().into())), covers),
    };
    let granted = match &history {
        None if input.allow_initialize => {
            let allowed = kept.as_ref().and_then(|policy| {
                let document = policy.document();
                let grant = document.bootstrap.as_ref()?;
                (grant.graph_id == selected.graph && names(document, &physical))
                    .then(|| grant.incarnation.clone())
            });
            Some(starting_incarnation(project, &request, &physical, allowed, publications).await?)
        }
        None if input.allow_apply => return Err(refuse_history("authorize.no-history")),
        _ => None,
    };

    // The other graphs of this scope share the file. They keep what they may do
    // for as long as the file holds, and lose it with the database it named.
    let other_graphs: Vec<_> = kept
        .iter()
        .map(RegisteredConnectionPolicy::document)
        .filter(|document| names(document, &physical) && current(&document.valid_until.0))
        .flat_map(|document| document.dispatch_graphs.clone())
        .filter(|graph| graph != &selected.graph)
        .collect();
    let mut dispatch_graphs = other_graphs.clone();
    if input.allow_apply {
        dispatch_graphs.push(selected.graph.clone());
    }
    let incarnation = history.clone().or_else(|| granted.clone());
    let policy = ConnectionPolicy {
        project_id: OpaqueId(own.as_str().into()),
        scope_id: selected.scope.clone(),
        target: x::InspectionTarget {
            registered_target_id: selected.target.clone(),
            binding: registration.target.payload.clone(),
            binding_revision: registration.target.revision.clone(),
            profile: request.profile.clone(),
            expected_identity: Some(x::ObservedTargetIdentity::Database {
                physical_target_id: OpaqueId(physical.clone()),
                authority_presence: if incarnation.is_some() {
                    x::AuthorityPresence::Present
                } else {
                    x::AuthorityPresence::Absent
                },
                target_incarnation: incarnation,
            }),
            requested_scope: Some(extent.artifact().clone()),
        },
        address: if verified { given } else { Some(address) },
        certificate_authority: certificate.as_ref().map(|bytes| w::BlobRef {
            digest: w::codec::sha256(bytes),
            byte_length: w::UInt64Decimal(bytes.len().to_string()),
        }),
        trust_ref: trust_ref.0.clone(),
        secret_ref: reference.0.clone(),
        credential_provider_id: provider.0.clone(),
        secret_provider: request.profile.runtime_manifest.clone(),
        minimum_server_version: found.server_version / 10_000 * 10_000,
        valid_until: Timestamp(request.valid_until.clone()),
        dispatch_graphs,
        bootstrap: granted.clone().map(|incarnation| BootstrapGrant {
            graph_id: selected.graph.clone(),
            incarnation,
        }),
    };
    let sql_files = table.as_ref().map(|table| SqlFilePolicy {
        format_revision: 1,
        target_binding: registration.target.payload.clone(),
        target_revision: registration.target.revision.clone(),
        graph_id: selected.graph.clone(),
        valid_until: Timestamp(request.valid_until.clone()),
        ledger: table.clone(),
        roles: input.allow_roles,
    });
    let policy = serde_json::to_vec_pretty(&policy).map_err(|_| corrupt())?;
    let sql_files = (sql_files
        .as_ref()
        .map(serde_json::to_vec_pretty)
        .transpose())
    .map_err(|_| corrupt())?;
    let other_sql_files = (kept.as_ref())
        .and_then(|policy| policy.sql_file_graph(call))
        .is_some_and(|graph| graph != selected.graph);

    let mut files = vec![(CERTIFICATE, certificate.as_deref())];
    if request.secret.is_some() {
        files.push((PASSWORD, Some(password.as_slice())));
    }
    if sql_files.is_some() || !other_sql_files {
        files.push((SQL_FILE_POLICY, sql_files.as_deref()));
    }
    files.push(("policy.json", Some(&policy)));
    write_files(project, &request, &files, publications, progress)?;

    request.secret = None;
    let mut view = request.view(physical, history, granted);
    view.other_graphs = other_graphs;
    view.missing_from_history = !covers;
    if let Some(SqlFileLedger { schema, table }) = table {
        view.allowed.push(AuthorizedAction::SqlFiles);
        view.sql_file_table = Some(SqlFileTable { schema, table });
        if input.allow_roles {
            view.allowed.push(AuthorizedAction::Roles);
        }
    }
    Ok(view)
}

/// Whether a policy is about this database.
fn names(policy: &ConnectionPolicy, physical: &str) -> bool {
    matches!(
        &policy.target.expected_identity,
        Some(x::ObservedTargetIdentity::Database { physical_target_id, .. })
            if physical_target_id.0 == physical
    )
}

fn current(valid_until: &str) -> bool {
    (valid_until.parse::<jiff::Timestamp>()).is_ok_and(|end| end > jiff::Timestamp::now())
}

/// `SCHEMA.TABLE`, where the schema ends at the first dot.
fn sql_file_table(name: &str) -> Option<SqlFileLedger> {
    let (schema, table) = name.split_once('.')?;
    let valid = |name: &str| !name.is_empty() && name.len() <= 63 && !name.contains('\0');
    (valid(schema) && valid(table) && schema != "_migra").then(|| SqlFileLedger {
        schema: schema.into(),
        table: table.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_history_table_is_named_with_its_schema() {
        for (name, parts) in [
            ("public.schema_version", Some(("public", "schema_version"))),
            ("ops.versions.v2", Some(("ops", "versions.v2"))),
            ("schema_version", None),
            (".schema_version", None),
            ("public.", None),
            ("_migra.records", None),
        ] {
            let found = sql_file_table(name);
            assert_eq!(
                (found.as_ref()).map(|found| (found.schema.as_str(), found.table.as_str())),
                parts,
                "{name}"
            );
        }
        assert!(sql_file_table(&format!("public.{}", "t".repeat(64))).is_none());
    }

    #[test]
    fn a_certificate_file_holds_one_certificate() {
        let pem = |body: &str| {
            format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
        };
        assert_eq!(one_certificate(vec![0x30, 1, 2]), Ok(vec![0x30, 1, 2]));
        assert_eq!(
            one_certificate(format!("a comment\n{}", pem("MAEC")).into_bytes()),
            Ok(vec![0x30, 1, 2])
        );
        assert_eq!(
            one_certificate(format!("{}{}", pem("MAEC"), pem("MAEC")).into_bytes()),
            Err("authorize.one-certificate")
        );
        for broken in [
            pem("?"),
            "-----BEGIN PRIVATE KEY-----\nMAEC\n-----END PRIVATE KEY-----\n".into(),
        ] {
            assert_eq!(
                one_certificate(broken.into_bytes()),
                Err("authorize.ca-file")
            );
        }
    }

    #[test]
    fn an_option_of_another_kind_of_database_is_named() {
        let given = TargetAuthorizeInput {
            selection: Default::default(),
            allow_initialize: true,
            allow_apply: true,
            allow_roles: false,
            allow_sql_files: None,
            secret_file: None,
            ca_file: None,
            address: None,
            root: None,
            account_id: None,
            database_id: None,
            valid_for: None,
        };
        let kinds = [None, Some(Provider::Sqlite), Some(Provider::D1)];
        for kind in kinds {
            assert_eq!(unused_option(&given, kind), None);
        }
        let secret = TargetAuthorizeInput {
            secret_file: Some(PathInput("-".into())),
            ..given.clone()
        };
        assert_eq!(
            kinds.map(|kind| unused_option(&secret, kind)),
            [None, Some("authorize.unused-secret-file"), None]
        );
        let roles = TargetAuthorizeInput {
            allow_roles: true,
            ..given.clone()
        };
        let foreign = Some("authorize.unused-allow-roles");
        assert_eq!(
            kinds.map(|kind| unused_option(&roles, kind)),
            [Some("authorize.roles-need-sql-files"), foreign, foreign]
        );
        let files = TargetAuthorizeInput {
            allow_sql_files: Some("public.schema_version".into()),
            ..roles
        };
        assert_eq!(unused_option(&files, None), None);
        let root = TargetAuthorizeInput {
            root: Some(PathInput(".".into())),
            ..given
        };
        assert_eq!(
            kinds.map(|kind| unused_option(&root, kind)),
            [
                Some("authorize.unused-root"),
                None,
                Some("authorize.unused-root")
            ]
        );
    }
}
