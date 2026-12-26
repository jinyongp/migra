//! Compose the exact local policy, credential provider and read-only PostgreSQL adapter.
use crate::{
    build_artifacts, initialization_command::Publications, plan_selection::RegisteredSelection,
};
use migra_adapter_postgres::{
    crypto::builtin_provider,
    driver::{
        DriverFailureCode, DriverLimits, DriverStage, Endpoint, Protection, ServerRequirement,
        TlsTrust,
    },
    history::LedgerRefusal,
    inspection::{
        InspectionFailure, InspectionRegistration, PostgresInspector, RegisteredScope,
        SchemaCapture, bootstrap_credential_purpose, credential_purpose,
    },
    record_codec::PostgresRecordCodec,
};
use migra_app::{
    execution::*,
    foundation::{CallContext, PortError, PortFuture},
};
use migra_contracts::{
    self as w,
    documents::{ConnectionEndpoint, CredentialReference, SourceSelector, TlsPolicy},
};
use migra_host::{
    authorization::{AuthorizationSource, PolicyAuthorization},
    connection_policy::{ConnectionAuthorization, RegisteredConnectionPolicy},
    credential_files::{CredentialEvidence, CredentialFileBinding, CredentialFiles},
    secrets::{GatedSecrets, MonotonicSecretClock},
};
use migra_platform::{
    RelativePath, local::private_input::PrivateFileObservation, paths::native_path,
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(crate) struct TargetObservation {
    pub inspection: Inspection,
    pub authority_revision: Option<i64>,
    pub policy: w::ArtifactRef,
    pub credential_observation: serde_json::Value,
    pub relation_columns: Option<serde_json::Value>,
    /// Business schema evidence.
    pub catalog: Option<serde_json::Value>,
}

pub(crate) enum ObservationExtent {
    RegisteredScope,
    PrivateBootstrap,
    Catalog,
    /// The catalog, and the relations with their columns.
    RelationColumns,
    Authority,
    AbsentRelation {
        schema: String,
        table: String,
    },
}

struct CredentialRead {
    observation: Mutex<Option<serde_json::Value>>,
    publications: Publications,
}
impl CredentialEvidence for CredentialRead {
    fn record<'a>(
        &'a self,
        provider: &'a ArtifactRef,
        _: PrivateFileObservation,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<ArtifactRef, PortError>> {
        Box::pin(async move {
            let failed = || {
                self.publications
                    .error(ErrorCode::IntegrityFailed, "plan.credential-evidence")
            };
            let evidence = serde_json::json!({
                "kind": "migra.credential_file_observation",
                "provider": w::semantic_json::artifact_ref(provider).map_err(|_| failed())?,
                "invocation_id": call.correlation_id.as_str(),
            });
            let document = w::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &evidence)
                .map_err(|_| failed())?;
            let reference = w::raw_core::artifact(&w::ArtifactRef {
                kind: "migra.data".into(),
                format_revision: 1,
                digest: document.digest,
                byte_length: w::UInt64Decimal(document.bytes.len().to_string()),
            })
            .map_err(|_| failed())?;
            let mut slot = self.observation.lock().map_err(|_| failed())?;
            if slot.is_some() {
                return Err(failed());
            }
            *slot = Some(evidence);
            Ok(reference)
        })
    }
}

pub(crate) struct PreparedPostgres {
    pub authority: Arc<dyn AuthorizationPort>,
    pub actor: ActorScope,
    pub auth: AuthHandle,
    pub secret_auth: AuthHandle,
    pub purpose: SecretPurpose,
    pub registration: InspectionRegistration,
    pub codec: PostgresRecordCodec,
    pub call: CallContext,
    target: InspectionTarget,
    read: Arc<CredentialRead>,
}

pub(crate) enum Access<'a> {
    Observe,
    Execute(&'a TargetBinding),
    Bootstrap(&'a BootstrapBinding),
}

impl PreparedPostgres {
    pub(crate) async fn revalidate_observation(
        &self,
        publications: &Publications,
    ) -> Result<(), PortError> {
        let permission = self
            .authority
            .revalidate(AuthorizationRecheck {
                ctx: &self.call,
                handle: &self.auth,
                scope: AuthorizationScope::Connection {
                    target: self.target.clone(),
                },
                actions: vec![AuthorizationAction::Observe],
            })
            .await?;
        let code = match permission {
            AuthorizationDecision::Allowed { snapshot, .. } if snapshot.actor == self.actor => {
                return Ok(());
            }
            AuthorizationDecision::Denied {
                verdict: DeniedVerdict::Unknown { .. },
                ..
            } => ErrorCode::Unavailable,
            _ => ErrorCode::Denied,
        };
        Err(publications.error(code, "run.observation-authority"))
    }
}

pub(crate) struct TargetBoundary<'a> {
    pub project: &'a ProjectId,
    pub registration: &'a RegisteredSelection,
    pub scope: &'a w::ArtifactRef,
    pub profile: &'a w::domain::FixedRuntimeProfileRef,
}

pub(crate) async fn prepare<S: AuthorizationSource + 'static>(
    policy: Arc<RegisteredConnectionPolicy>,
    identity: Arc<S>,
    target: TargetBoundary<'_>,
    absent_relations: Vec<(String, String)>,
    access: Access<'_>,
    call: &CallContext,
    publications: &Publications,
) -> Result<(PreparedPostgres, Box<dyn SecretLease>), PortError> {
    let TargetBoundary {
        project,
        registration,
        scope,
        profile,
    } = target;
    let failure = |code| publications.error(code, "plan.connection-policy");
    let corrupt = || failure(ErrorCode::IntegrityFailed);
    let target_id = w::raw_core::identity(&registration.selected.target).map_err(|_| corrupt())?;
    let document = policy.document();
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
        return Err(failure(ErrorCode::Unsupported));
    };
    // The project names the protection; the owner's policy has to give the same.
    let (trust_ref, verified) = match tls {
        TlsPolicy::VerifyFull { trust_ref } => (trust_ref, true),
        TlsPolicy::Disabled { policy_ref } => (policy_ref, false),
        TlsPolicy::VerifyCa { .. } => return Err(failure(ErrorCode::Unsupported)),
    };
    if verified != document.certificate_authority.is_some()
        || trust_ref.0 != document.trust_ref
        || provider.0 != document.credential_provider_id
        || reference.0 != document.secret_ref
    {
        return Err(failure(ErrorCode::Denied));
    }
    // A history starts from the target without one.
    let expected = match access {
        Access::Bootstrap(_) => {
            policy
                .initial_target()
                .ok_or_else(|| failure(ErrorCode::Denied))?
                .expected_identity
        }
        _ => document.target.expected_identity.clone(),
    };
    let expected_identity =
        database_expectation(&expected, matches!(access, Access::Execute(_))).map_err(failure)?;
    let may_initialize = document.bootstrap.is_some();
    let profile = w::raw_core::runtime_profile(profile).map_err(|_| corrupt())?;
    let scope = w::raw_core::artifact(scope).map_err(|_| corrupt())?;
    let target = InspectionTarget {
        registered_target_id: target_id.clone(),
        binding: w::raw_core::artifact(&registration.target.payload).map_err(|_| corrupt())?,
        binding_revision: w::raw_core::revision(&registration.target.revision)
            .map_err(|_| corrupt())?,
        profile: profile.clone(),
        expected_identity: Some(expected_identity),
        requested_scope: Some(scope.clone()),
    };
    let credential_provider =
        w::raw_core::artifact(&document.secret_provider).map_err(|_| corrupt())?;
    let connect_timeout = Duration::from_secs(10);
    let address = match document.address {
        Some(address) => address,
        None => {
            let deadline = Instant::now() + connect_timeout;
            let deadline = call.deadline.map_or(deadline, |call| call.min(deadline));
            look_up(&host.0, *port, deadline)
                .await
                .ok_or_else(|| publications.error(ErrorCode::Unavailable, "connection.address"))?
        }
    };
    let endpoint = Endpoint {
        address,
        port: *port,
        server_name: host.0.clone(),
        database: database.0.clone(),
        user: user.0.clone(),
        application_name: match &access {
            Access::Observe => "migra-plan",
            Access::Execute(_) => "migra-apply",
            Access::Bootstrap(_) => "migra-bootstrap",
        }
        .into(),
        connect_timeout,
    };
    let server = ServerRequirement {
        major: (document.minimum_server_version / 10000) as u16,
        minimum_version_num: document.minimum_server_version,
    };
    let protection = match policy.tls_root(call).map_err(failure)? {
        Some(root) => Protection::Tls(TlsTrust::new(vec![root], builtin_provider()).map_err(
            |error| {
                crate::apply_command::postgres_error(publications, error, "plan.connection-policy")
            },
        )?),
        None => Protection::Loopback,
    };
    let credential_directory = Arc::new(policy.credential_directory(call).map_err(failure)?);
    let credential_path_entries = crate::local_initialization::native(call).max_entries;
    let mut call = call.clone();
    for (name, limit) in [
        ("host.secret_bytes", 32_768),
        ("host.secret_path_entries", credential_path_entries),
        ("host.secret_evidence", 1),
    ] {
        call.budget.limits.insert(standard_name(name), limit);
    }
    let auth_errors = publications.clone();
    let source = ConnectionAuthorization::new(
        identity,
        policy,
        target.clone(),
        call.clone(),
        move |code, _: &CallContext| auth_errors.error(code, "plan.connection-authority"),
    )
    .map_err(failure)?;
    let auth_errors = publications.clone();
    let authority = Arc::new(PolicyAuthorization::new(
        Arc::new(source),
        AuthorizationLimits {
            max_rules: 1,
            max_actions: 4,
            max_evidence: 4,
        },
        move |error: migra_host::authorization::AuthorizationFault, _: &CallContext| {
            auth_errors.error(error.code, "plan.connection-authority")
        },
    ));
    let identity = authority.authenticate_current(&call).await?;
    let (scope_to_authorize, actions) = match &access {
        Access::Execute(target) => (
            AuthorizationScope::Target {
                binding: (*target).clone(),
            },
            vec![
                AuthorizationAction::Admit,
                AuthorizationAction::Dispatch,
                AuthorizationAction::Observe,
            ],
        ),
        Access::Observe => (
            AuthorizationScope::Connection {
                target: target.clone(),
            },
            vec![AuthorizationAction::Observe],
        ),
        Access::Bootstrap(binding) => (
            AuthorizationScope::Bootstrap {
                binding: Box::new((*binding).clone()),
            },
            vec![AuthorizationAction::InitializeAuthority],
        ),
    };
    let (auth, actor) = permit(
        &*authority,
        &identity,
        &call,
        scope_to_authorize,
        actions,
        publications,
    )
    .await?;
    let purpose = match access {
        Access::Observe => credential_purpose(&actor, &target),
        Access::Bootstrap(_) => bootstrap_credential_purpose(&actor, &target),
        Access::Execute(binding) => SecretPurpose::Authentication {
            issuer: actor.issuer.clone(),
            principal: actor.principal.clone(),
            audience: actor.audience.clone(),
            target: Box::new(CredentialTarget::Resolved {
                target: binding.clone(),
            }),
            allowed_actions: vec![standard_name("dispatch")],
            renewable: false,
        },
    };
    let (secret_auth, secret_actor) = permit(
        &*authority,
        &identity,
        &call,
        AuthorizationScope::Secret {
            provider: credential_provider.clone(),
            purpose: purpose.clone(),
        },
        vec![
            AuthorizationAction::ResolveSecret,
            AuthorizationAction::DeliverSecret,
        ],
        publications,
    )
    .await?;
    if secret_actor != actor {
        return Err(corrupt());
    }
    let read = Arc::new(CredentialRead {
        observation: Mutex::new(None),
        publications: publications.clone(),
    });
    let errors = publications.clone();
    let files = CredentialFiles::new(
        vec![CredentialFileBinding {
            provider: credential_provider.clone(),
            purpose: purpose.clone(),
            directory: migra_host::credential_files::CredentialDirectory::Native(
                credential_directory,
            ),
            relative: RelativePath {
                segments: vec![native_path("password".as_ref())],
            },
        }],
        1,
        Arc::clone(&read),
        move |error: migra_host::credential_files::CredentialFileFault, _: &CallContext| {
            errors.error(error.code, "plan.credential-file")
        },
    )
    .map_err(failure)?;
    let component = profile.descriptor.clone();
    let recipient = BuiltinSecretRecipient {
        component: component.clone(),
        profile: profile.clone(),
        role: BuiltinSecretRole::Authentication,
    };
    let errors = publications.clone();
    let secrets = GatedSecrets::new(
        Arc::clone(&authority),
        Arc::new(files),
        Arc::new(MonotonicSecretClock),
        vec![recipient],
        move |error: migra_host::secrets::SecretFault, _: &CallContext| {
            errors.error(error.code, "plan.credential")
        },
    )
    .map_err(failure)?;
    let lease = secrets
        .resolve(SecretRequest {
            ctx: &call,
            auth: &secret_auth,
            actor: &actor,
            provider: credential_provider.clone(),
            purpose: purpose.clone(),
            required_lifetime: DurationMs(10_000),
            detachable: false,
        })
        .await?;
    let codec = record_codec().ok_or_else(corrupt)?;
    Ok((
        PreparedPostgres {
            authority,
            actor,
            auth,
            secret_auth,
            purpose,
            codec,
            call,
            registration: InspectionRegistration {
                target_id,
                binding: target.binding.clone(),
                binding_revision: target.binding_revision.clone(),
                profile,
                component,
                credential_provider,
                endpoint,
                protection,
                server,
                limits: DriverLimits {
                    statement_bytes: 65_536,
                    parameters: 16,
                    columns: 16,
                    response_frame_bytes: 1_048_576,
                    // Business schema evidence of a large scope is read on
                    // one connection.
                    response_bytes: 33_554_432,
                },
                scope: Some(RegisteredScope {
                    reference: scope,
                    schemas: selector.names.iter().map(|name| name.0.clone()).collect(),
                    absent_relations,
                    // Ledger observation arrives with mapped history input.
                    ledgers: vec![],
                    authority_context: Some(BootstrapContext {
                        project_id: project.clone(),
                        scope_id: w::raw_core::identity(&registration.selected.scope)
                            .map_err(|_| corrupt())?,
                        graph_id: Some(
                            w::raw_core::identity(&registration.selected.graph)
                                .map_err(|_| corrupt())?,
                        ),
                    }),
                }),
                may_initialize,
            },
            target,
            read,
        },
        lease,
    ))
}

/// How Migra's records are read from a PostgreSQL history.
pub(crate) fn record_codec() -> Option<PostgresRecordCodec> {
    PostgresRecordCodec::new(
        standard_name("migra/execution_request_meaning/1/jcs-rfc8785-v1"),
        standard_name("migra/admission_reservation/1/jcs-rfc8785-v1"),
        standard_name("migra/execution_unit/1/jcs-rfc8785-v1"),
        build_artifacts::limits(),
    )
    .ok()
}

/// The address to use for a registered host: of several, the first one that
/// accepts a connection. The name service is not trusted for more than that,
/// because the certificate has to name the host.
pub(crate) async fn look_up(host: &str, port: u16, deadline: Instant) -> Option<IpAddr> {
    let found = tokio::time::timeout_at(deadline.into(), tokio::net::lookup_host((host, port)));
    let mut found: Vec<_> = found.await.ok()?.ok()?.collect();
    found.dedup();
    let first = found.first()?.ip();
    if found.len() == 1 {
        return Some(first);
    }
    let reached = tokio::time::timeout_at(deadline.into(), reach(found)).await;
    Some(reached.ok().flatten().unwrap_or(first))
}

/// The first of these addresses that accepts a connection. The next one is
/// tried as well when the one before it takes its time: Windows needs seconds
/// to tell that a port is closed, and a lost network never answers.
async fn reach(addresses: Vec<SocketAddr>) -> Option<IpAddr> {
    const HEAD_START: Duration = Duration::from_millis(250);
    let mut addresses = addresses.into_iter();
    let mut tries = tokio::task::JoinSet::new();
    loop {
        if let Some(address) = addresses.next() {
            tries.spawn(async move {
                let reached = tokio::net::TcpStream::connect(address).await;
                reached.map(|_| address.ip())
            });
        } else if tries.is_empty() {
            return None;
        }
        let tried = tokio::time::timeout(HEAD_START, tries.join_next()).await;
        if let Ok(Some(Ok(Ok(address)))) = tried {
            return Some(address);
        }
    }
}

fn database_expectation(
    identity: &Option<w::execution::ObservedTargetIdentity>,
    execution: bool,
) -> Result<ObservedTargetIdentity, ErrorCode> {
    use w::execution::{AuthorityPresence as WirePresence, ObservedTargetIdentity as Wire};
    let Some(Wire::Database {
        physical_target_id,
        target_incarnation,
        authority_presence,
    }) = identity
    else {
        return Err(ErrorCode::InvalidInput);
    };
    let authority_presence = match (authority_presence, target_incarnation, execution) {
        (WirePresence::Present, Some(_), _) => AuthorityPresence::Present,
        (WirePresence::Absent, None, false) => AuthorityPresence::Absent,
        (WirePresence::Absent, None, true) => return Err(ErrorCode::Conflict),
        _ => return Err(ErrorCode::InvalidInput),
    };
    Ok(ObservedTargetIdentity::Database {
        physical_target_id: w::raw_core::identity(physical_target_id)
            .map_err(|_| ErrorCode::IntegrityFailed)?,
        target_incarnation: target_incarnation
            .as_ref()
            .map(w::raw_core::identity)
            .transpose()
            .map_err(|_| ErrorCode::IntegrityFailed)?,
        authority_presence,
    })
}

/// Read external history ledgers at admitted locations: the registered
/// schemas and the tables `allowed` by the operator's external history policy.
pub(crate) async fn observe_ledgers<S: AuthorizationSource + 'static>(
    policy: Arc<RegisteredConnectionPolicy>,
    identity: Arc<S>,
    target: TargetBoundary<'_>,
    ledgers: Vec<LedgerObservationSpec>,
    allowed: Vec<migra_adapter_postgres::history::AllowedLedger>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<ObservedLedger>, PortError> {
    ledger_report(
        policy,
        identity,
        target,
        ledgers,
        allowed,
        FileFacts::default(),
        call,
        publications,
    )
    .await
    .map(|report| report.ledgers)
}

/// What a plan of SQL files reads besides the history.
#[derive(Default)]
pub(crate) struct FileFacts {
    /// What recording in the ledgers needs from the connection.
    pub record_check: bool,
    /// What the SQL file committed under this authority revision left.
    pub file_state: Option<i64>,
    pub checks: Option<Checks>,
}

/// [`observe_ledgers`] together with `facts`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn ledger_report<S: AuthorizationSource + 'static>(
    policy: Arc<RegisteredConnectionPolicy>,
    identity: Arc<S>,
    target: TargetBoundary<'_>,
    ledgers: Vec<LedgerObservationSpec>,
    allowed: Vec<migra_adapter_postgres::history::AllowedLedger>,
    facts: FileFacts,
    call: &CallContext,
    publications: &Publications,
) -> Result<LedgerObservationReport, PortError> {
    let (
        PreparedPostgres {
            authority,
            actor,
            auth,
            secret_auth,
            mut registration,
            codec,
            call,
            target,
            ..
        },
        lease,
    ) = prepare(
        policy,
        identity,
        target,
        vec![],
        Access::Observe,
        call,
        publications,
    )
    .await?;
    if let Some(scope) = &mut registration.scope {
        scope.ledgers = allowed;
    }
    let time = |_: &CallContext| {
        migra_host::clock::observe()
            .map(|stamp| stamp.utc)
            .map_err(|_| publications.error(ErrorCode::Unavailable, "plan.clock"))
    };
    let issue =
        |error, _: &CallContext| inspection_error(publications, error, "plan.postgresql-ledger");
    let inspector = PostgresInspector::new(registration, &*authority, &codec, &time, &issue)
        .map_err(|error| issue(error, &call))?;
    inspector
        .observe_ledgers(LedgerObservationRequest {
            ctx: &call,
            auth: &auth,
            actor: &actor,
            target,
            ledgers,
            record_check: facts.record_check,
            file_state: facts.file_state,
            checks: facts.checks,
            credential: Some(CredentialLease {
                auth: &secret_auth,
                lease,
            }),
        })
        .await
}

/// Name what stopped a PostgreSQL inspection. `site` names what the command was
/// doing and stands for a failure that has no name of its own.
pub(crate) fn inspection_error(
    publications: &Publications,
    failure: InspectionFailure,
    site: &'static str,
) -> PortError {
    publications.error(failure.code(), reason(&failure).unwrap_or(site))
}

fn reason(failure: &InspectionFailure) -> Option<&'static str> {
    use {DriverFailureCode as Code, InspectionFailure as F};
    Some(match failure {
        F::BindingMismatch | F::ScopeMismatch => "target.registration-changed",
        F::IdentityMismatch => "target.identity-mismatch",
        F::ScopeUnavailable => "target.schema-missing",
        F::RelationPresent => "target.relation-exists",
        F::DestinationInUse => "target.not-empty",
        F::AuthorityConflict => "baseline.authority-present",
        F::GuardBusy => "apply.guard-busy",
        F::AdoptionDrift => "adoption.schema-drift",
        F::LedgerRefused(refusal) => match refusal {
            LedgerRefusal::Missing => "adoption.ledger-missing",
            LedgerRefusal::ColumnType | LedgerRefusal::NotPlainTable => "adoption.ledger-shape",
            LedgerRefusal::Location => "adoption.ledger-not-allowed",
            LedgerRefusal::RowSecurity => "adoption.ledger-row-security",
        },
        F::Driver(failure) if failure.code == Code::InvalidTrust => {
            "connection.certificate-authority"
        }
        F::Driver(failure) if failure.stage == DriverStage::Connecting => {
            match (failure.code, failure.sqlstate.as_deref()) {
                (Code::UnsupportedServer, _) => "connection.server-version",
                (Code::ServerRejected, Some(state)) if state.starts_with("28") => {
                    "connection.sign-in"
                }
                (Code::ServerRejected, Some("3D000" | "42501")) => "connection.database",
                (Code::ServerRejected | Code::TransportOrProtocol | Code::Deadline, _) => {
                    "connection.server"
                }
                _ => return None,
            }
        }
        _ => return None,
    })
}

/// Require that every admission check of the observed database holds. A check
/// that knows why it does not hold keeps its reason; `site` names the others.
pub(crate) fn require_admitted(
    inspection: &Inspection,
    site: &'static str,
    publications: &Publications,
) -> Result<(), PortError> {
    let checks = [
        &inspection.identity,
        &inspection.scope,
        &inspection.profile_eligibility,
    ];
    let Some(failed) = checks
        .into_iter()
        .find(|check| !matches!(check, CheckResult::Satisfied { .. }))
    else {
        return Ok(());
    };
    let mut error = publications.error(
        if matches!(failed, CheckResult::Unsatisfied { .. }) {
            ErrorCode::Conflict
        } else {
            ErrorCode::Unavailable
        },
        site,
    );
    if let Some(known) = checks.into_iter().find_map(|check| match check {
        CheckResult::Unsatisfied { diagnostics, .. }
        | CheckResult::Unknown { diagnostics, .. }
        | CheckResult::NotChecked { diagnostics }
            if !diagnostics.is_empty() =>
        {
            Some(diagnostics)
        }
        _ => None,
    }) {
        error.diagnostics.clone_from(known);
    }
    Err(error)
}

/// The identity of the observed database, once every admission check holds and
/// it has Migra's authority.
pub(crate) fn identity(
    observed: &TargetObservation,
    publications: &Publications,
) -> Result<(w::OpaqueId, w::OpaqueId), PortError> {
    require_admitted(
        &observed.inspection,
        "plan.target-observation",
        publications,
    )?;
    match &observed.inspection.actual_identity {
        IdentityObservation::Observed { value, .. } => match value.as_ref() {
            ObservedTargetIdentity::Database {
                physical_target_id,
                target_incarnation: Some(incarnation),
                authority_presence: AuthorityPresence::Present,
            } => Ok((
                w::OpaqueId(physical_target_id.as_str().into()),
                w::OpaqueId(incarnation.as_str().into()),
            )),
            _ => Err(publications.error(
                ErrorCode::Conflict,
                "plan.authority-initialization-required",
            )),
        },
        _ => Err(publications.error(ErrorCode::Unavailable, "plan.target-observation")),
    }
}

pub(crate) async fn observe<S: AuthorizationSource + 'static>(
    policy: Arc<RegisteredConnectionPolicy>,
    identity: Arc<S>,
    target: TargetBoundary<'_>,
    operation: Option<&crate::plan_lowering::TableOperation>,
    extent: ObservationExtent,
    call: &CallContext,
    publications: &Publications,
) -> Result<TargetObservation, PortError> {
    let mut absent: Vec<_> = operation
        .iter()
        .filter(|operation| operation.column.is_none())
        .map(|operation| (operation.schema.clone(), operation.name.clone()))
        .collect();
    if let ObservationExtent::AbsentRelation { schema, table } = &extent {
        absent.push((schema.clone(), table.clone()));
    }
    let (
        PreparedPostgres {
            authority,
            actor,
            auth,
            secret_auth,
            mut registration,
            codec,
            call,
            target,
            read,
            ..
        },
        lease,
    ) = prepare(
        policy,
        identity,
        target,
        absent,
        Access::Observe,
        call,
        publications,
    )
    .await?;
    if matches!(extent, ObservationExtent::Authority)
        && let Some(scope) = &mut registration.scope
    {
        scope.authority_context = None;
    }
    let time = |_: &CallContext| {
        migra_host::clock::observe()
            .map(|stamp| stamp.utc)
            .map_err(|_| publications.error(ErrorCode::Unavailable, "plan.clock"))
    };
    let issue = |error, _: &CallContext| {
        inspection_error(publications, error, "plan.postgresql-observation")
    };
    let inspector = PostgresInspector::new(registration, &*authority, &codec, &time, &issue)
        .map_err(|error| issue(error, &call))?;
    let request = InspectRequest {
        ctx: &call,
        auth: &auth,
        actor: &actor,
        target,
        requested_facts: vec![],
        include_scope: true,
        credential: Some(CredentialLease {
            auth: &secret_auth,
            lease,
        }),
    };
    let inspection = if matches!(extent, ObservationExtent::PrivateBootstrap) {
        inspector.inspect_bootstrap(request).await?
    } else {
        let capture = match extent {
            ObservationExtent::Catalog => SchemaCapture::Catalog,
            ObservationExtent::RelationColumns => SchemaCapture::CatalogAndColumns,
            _ => SchemaCapture::Nothing,
        };
        inspector.inspect_database(request, capture).await?
    };
    let corrupt = || publications.error(ErrorCode::IntegrityFailed, "plan.credential-evidence");
    let credential_observation = read
        .observation
        .lock()
        .map_err(|_| corrupt())?
        .take()
        .ok_or_else(corrupt)?;
    Ok(TargetObservation {
        inspection: inspection.observation,
        authority_revision: inspection.authority_revision,
        policy: w::semantic_json::artifact_ref(&actor.policy).map_err(|_| corrupt())?,
        credential_observation,
        relation_columns: inspection.relation_columns,
        catalog: inspection.catalog,
    })
}

pub(crate) async fn verify_disjoint_history<S: AuthorizationSource + 'static>(
    policy: Arc<RegisteredConnectionPolicy>,
    identity: Arc<S>,
    target: TargetBoundary<'_>,
    observed: &TargetObservation,
    origin: &migra_adapter_postgres::ledger::ScopedEffectOrigin,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError> {
    let conflict = || publications.error(ErrorCode::Conflict, "plan.base-candidate-not-current");
    let through = observed.authority_revision.ok_or_else(conflict)?;
    if origin.revision == through {
        return Ok(());
    }
    if scope_history_matches(
        policy,
        identity,
        target,
        observed,
        origin,
        call,
        publications,
    )
    .await?
    {
        Ok(())
    } else {
        Err(conflict())
    }
}

pub(crate) async fn scope_history_matches<S: AuthorizationSource + 'static>(
    policy: Arc<RegisteredConnectionPolicy>,
    identity: Arc<S>,
    target: TargetBoundary<'_>,
    observed: &TargetObservation,
    origin: &migra_adapter_postgres::ledger::ScopedEffectOrigin,
    call: &CallContext,
    publications: &Publications,
) -> Result<bool, PortError> {
    use migra_adapter_postgres::ledger::AuthorityIdentity;
    let conflict = || publications.error(ErrorCode::Conflict, "plan.base-candidate-not-current");
    let through = observed.authority_revision.ok_or_else(conflict)?;
    if origin.revision <= 0 || origin.revision > through {
        return Ok(false);
    }
    let IdentityObservation::Observed { value, .. } = &observed.inspection.actual_identity else {
        return Err(conflict());
    };
    let ObservedTargetIdentity::Database {
        physical_target_id,
        target_incarnation: Some(incarnation),
        authority_presence: AuthorityPresence::Present,
    } = value.as_ref()
    else {
        return Err(conflict());
    };
    let authority = AuthorityIdentity {
        physical_target_id: physical_target_id.clone(),
        target_incarnation: incarnation.clone(),
    };
    let (prepared, lease) = prepare(
        policy,
        identity,
        target,
        vec![],
        Access::Observe,
        call,
        publications,
    )
    .await?;
    let failure = |cause, _: &CallContext| {
        crate::apply_command::postgres_error(publications, cause, "plan.scope-history")
    };
    let target = crate::apply_command::scoped_target(&prepared).ok_or_else(conflict)?;
    let (mut session, deadline) = crate::apply_command::connect(&prepared, lease, &failure).await?;
    let proven = session
        .scope_history_is_disjoint(
            &authority,
            target,
            origin,
            through,
            crate::history_query::entry_budget(call),
            deadline,
        )
        .await
        .map_err(|error| failure(error, call))?;
    prepared.revalidate_observation(publications).await?;
    Ok(proven)
}

pub(crate) async fn observe_absent_column<S: AuthorizationSource + 'static>(
    policy: Arc<RegisteredConnectionPolicy>,
    identity: Arc<S>,
    target: TargetBoundary<'_>,
    operation: &crate::plan_lowering::TableOperation,
    observed: &TargetObservation,
    call: &CallContext,
    publications: &Publications,
) -> Result<migra_adapter_postgres::ledger::AbsentColumnWitness, PortError> {
    use migra_adapter_postgres::ledger::AuthorityIdentity;
    let conflict = || publications.error(ErrorCode::Conflict, "plan.column-precondition");
    let IdentityObservation::Observed { value, .. } = &observed.inspection.actual_identity else {
        return Err(conflict());
    };
    let ObservedTargetIdentity::Database {
        physical_target_id,
        target_incarnation: Some(incarnation),
        authority_presence: AuthorityPresence::Present,
    } = value.as_ref()
    else {
        return Err(conflict());
    };
    let authority = AuthorityIdentity {
        physical_target_id: physical_target_id.clone(),
        target_incarnation: incarnation.clone(),
    };
    let column = operation.column.as_ref().ok_or_else(conflict)?;
    let revision = observed.authority_revision.ok_or_else(conflict)?;
    let (admitted, lease) = prepare(
        policy,
        identity,
        target,
        vec![],
        Access::Observe,
        call,
        publications,
    )
    .await?;
    let failure = |cause, _: &CallContext| {
        crate::apply_command::postgres_error(publications, cause, "plan.column-observation")
    };
    let target = crate::apply_command::scoped_target(&admitted).ok_or_else(conflict)?;
    let (mut session, deadline) = crate::apply_command::connect(&admitted, lease, &failure).await?;
    let witness = session
        .inspect_absent_column(
            target,
            &authority,
            revision,
            (&operation.schema, &operation.name),
            column,
            deadline,
        )
        .await
        .map_err(|error| failure(error, call))?
        .ok_or_else(conflict)?;
    admitted.revalidate_observation(publications).await?;
    Ok(witness)
}

async fn permit(
    policy: &dyn AuthorizationPort,
    identity: &IdentityHandle,
    call: &CallContext,
    scope: AuthorizationScope,
    actions: Vec<AuthorizationAction>,
    publications: &Publications,
) -> Result<(AuthHandle, ActorScope), PortError> {
    let decision = policy
        .authorize(AuthorizationQuery {
            ctx: call,
            identity,
            scope,
            actions,
        })
        .await?;
    match decision {
        AuthorizationDecision::Allowed {
            handle, snapshot, ..
        } => Ok((handle, snapshot.actor)),
        AuthorizationDecision::Denied {
            verdict: DeniedVerdict::Unknown { .. },
            ..
        } => Err(publications.error(ErrorCode::Unavailable, "plan.connection-authority")),
        AuthorizationDecision::Denied { .. } => {
            Err(publications.error(ErrorCode::Denied, "plan.connection-authority"))
        }
    }
}

fn standard_name(value: &str) -> Name {
    StandardScalars
        .name(value.into())
        .expect("fixed PostgreSQL admission name")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exact_absent_authority_is_observable_but_cannot_dispatch() {
        let identity = Some(w::execution::ObservedTargetIdentity::Database {
            physical_target_id: w::OpaqueId("physical-fixture".into()),
            target_incarnation: None,
            authority_presence: w::execution::AuthorityPresence::Absent,
        });
        assert!(matches!(
            database_expectation(&identity, false),
            Ok(ObservedTargetIdentity::Database {
                target_incarnation: None,
                authority_presence: AuthorityPresence::Absent,
                ..
            })
        ));
        assert_eq!(
            database_expectation(&identity, true),
            Err(ErrorCode::Conflict)
        );
    }

    #[test]
    fn an_address_that_does_not_accept_holds_up_no_other() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let bind = async |address| tokio::net::TcpListener::bind((address, 0)).await.unwrap();
            let server = bind("127.0.0.1").await.local_addr().unwrap();
            // Nothing listens there any more, which Windows takes seconds to tell.
            assert_eq!(reach(vec![server, server]).await, None);
            let listener = bind("127.0.0.1").await;
            let server = listener.local_addr().unwrap();
            let closed = SocketAddr::from(([127, 0, 0, 2], server.port()));
            let begun = Instant::now();
            assert_eq!(reach(vec![closed, server]).await, Some(server.ip()));
            assert!(begun.elapsed() < Duration::from_millis(1500));
        });
        // A full queue answers nothing at all.
        #[cfg(target_os = "linux")]
        runtime.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.3:0".parse().unwrap()).unwrap();
            let full = socket.listen(1).unwrap();
            let silent = full.local_addr().unwrap();
            let mut queued = vec![];
            while let Ok(Ok(stream)) = tokio::time::timeout(
                Duration::from_millis(200),
                tokio::net::TcpStream::connect(silent),
            )
            .await
            {
                queued.push(stream);
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server = listener.local_addr().unwrap();
            let begun = Instant::now();
            assert_eq!(reach(vec![silent, server]).await, Some(server.ip()));
            assert!(begun.elapsed() < Duration::from_millis(1500));
        });
    }
}
