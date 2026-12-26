//! Read-only PostgreSQL adapter capability, registered by the trusted host.
use crate::{
    credentials::{CredentialConnect, connect_with_credential},
    driver::{
        DriverFailure, DriverFailureCode, DriverLimits, Endpoint, Protection, ServerRequirement,
    },
    history::{AllowedLedger, LedgerReadFailure, LedgerRefusal},
    observation,
    record_codec::PostgresRecordCodec,
};
use migra_app::{
    execution::*,
    foundation::{CallContext, PortError, PortFuture},
};
use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tokio::time::timeout_at;

mod bootstrap;
pub use crate::observation::{DatabaseIdentity, HistoryIdentity, IdentityRequest, identify};
pub use bootstrap::{BootstrapPreparation, PostgresBootstrapper, bootstrap_credential_purpose};

pub struct RegisteredScope {
    pub reference: ArtifactRef,
    pub schemas: Vec<String>,
    pub authority_context: Option<BootstrapContext>,
    pub absent_relations: Vec<(String, String)>,
    /// Ledgers outside `schemas` that the operator's external history policy
    /// allows this observation to read.
    pub ledgers: Vec<AllowedLedger>,
}

/// Exact admitted settings and credential route from the host's retained
/// binding. The request does not supply endpoint, trust or recipient bytes.
pub struct InspectionRegistration {
    pub target_id: RegisteredTargetId,
    pub binding: ArtifactRef,
    pub binding_revision: Revision,
    pub profile: RuntimeProfileRef,
    pub component: ArtifactRef,
    pub credential_provider: ArtifactRef,
    pub endpoint: Endpoint,
    pub protection: Protection,
    pub server: ServerRequirement,
    pub limits: DriverLimits,
    pub scope: Option<RegisteredScope>,
    /// The operator allows starting the expected history, so a database
    /// without one is still the expected database.
    pub may_initialize: bool,
}

pub fn credential_purpose(actor: &ActorScope, target: &InspectionTarget) -> SecretPurpose {
    authentication_purpose(actor, target, "observe")
}

fn authentication_purpose(
    actor: &ActorScope,
    target: &InspectionTarget,
    action: &str,
) -> SecretPurpose {
    SecretPurpose::Authentication {
        issuer: actor.issuer.clone(),
        principal: actor.principal.clone(),
        audience: actor.audience.clone(),
        target: Box::new(CredentialTarget::Unresolved {
            target: target.clone(),
        }),
        allowed_actions: vec![StandardScalars.name(action.into()).expect("fixed action")],
        renewable: false,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InspectionFailure {
    InvalidRegistration,
    BindingMismatch,
    ProfileNotAdmitted,
    InvalidIdentity,
    ScopeMismatch,
    ObservationDenied,
    CredentialRequired,
    Deadline,
    FactBudget,
    IdentityMismatch,
    IdentityUnavailable,
    /// A registered schema does not exist.
    ScopeUnavailable,
    /// A relation the command would create exists.
    RelationPresent,
    /// The database is not the private, unused one a bootstrap needs.
    DestinationInUse,
    BootstrapNotAdmitted,
    BootstrapDenied,
    AuthorityConflict,
    GuardBusy,
    AdoptionDrift,
    LedgerRefused(LedgerRefusal),
    Driver(DriverFailure),
}

impl InspectionFailure {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidRegistration | Self::InvalidIdentity => ErrorCode::InvalidInput,
            Self::ProfileNotAdmitted => ErrorCode::Unsupported,
            Self::BindingMismatch
            | Self::ScopeMismatch
            | Self::IdentityMismatch
            | Self::ScopeUnavailable
            | Self::RelationPresent
            | Self::DestinationInUse => ErrorCode::Conflict,
            Self::BootstrapNotAdmitted | Self::AuthorityConflict | Self::GuardBusy => {
                ErrorCode::Conflict
            }
            Self::ObservationDenied | Self::BootstrapDenied | Self::CredentialRequired => {
                ErrorCode::Denied
            }
            Self::FactBudget => ErrorCode::BudgetExceeded,
            Self::AdoptionDrift => ErrorCode::Conflict,
            Self::LedgerRefused(refusal) => match refusal {
                LedgerRefusal::Location | LedgerRefusal::RowSecurity => ErrorCode::Denied,
                LedgerRefusal::NotPlainTable => ErrorCode::Unsupported,
                LedgerRefusal::Missing | LedgerRefusal::ColumnType => ErrorCode::Conflict,
            },
            Self::Deadline | Self::IdentityUnavailable => ErrorCode::Unavailable,
            Self::Driver(failure) => match failure.code {
                DriverFailureCode::UnsupportedServer => ErrorCode::Unsupported,
                DriverFailureCode::BudgetExceeded => ErrorCode::BudgetExceeded,
                DriverFailureCode::InvalidConfiguration => ErrorCode::InvalidInput,
                DriverFailureCode::InvalidReply | DriverFailureCode::ForeignStatement => {
                    ErrorCode::IntegrityFailed
                }
                DriverFailureCode::ServerRejected
                    if failure.sqlstate.as_deref() == Some("42501") =>
                {
                    ErrorCode::Denied
                }
                _ => ErrorCode::Unavailable,
            },
        }
    }
}

type Clock<'a> = dyn Fn(&CallContext) -> Result<Timestamp, PortError> + Send + Sync + 'a;
type DiagnosticsPublisher<'a> =
    dyn Fn(InspectionFailure, &CallContext) -> PortError + Send + Sync + 'a;

pub struct PostgresInspector<'a> {
    registration: InspectionRegistration,
    authorization: &'a dyn AuthorizationPort,
    records: &'a PostgresRecordCodec,
    time: &'a Clock<'a>,
    issue: &'a DiagnosticsPublisher<'a>,
}

/// What an inspection reads of the registered schemas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchemaCapture {
    Nothing,
    Catalog,
    /// Also the relations with their columns, which are limited to 512.
    CatalogAndColumns,
}

/// PostgreSQL's CAS revision and the inspected scope come from the same read
/// transaction as the physical identity. No absent or ambiguous authority
/// contributes a revision.
pub struct PostgresInspection {
    pub observation: Inspection,
    pub authority_revision: Option<i64>,
    pub relation_columns: Option<serde_json::Value>,
    /// Business schema evidence from `catalog`.
    pub catalog: Option<serde_json::Value>,
}

impl<'a> PostgresInspector<'a> {
    pub fn new(
        registration: InspectionRegistration,
        authorization: &'a dyn AuthorizationPort,
        records: &'a PostgresRecordCodec,
        time: &'a Clock<'a>,
        issue: &'a DiagnosticsPublisher<'a>,
    ) -> Result<Self, InspectionFailure> {
        if registration.profile.adapter_id.as_str() != crate::PLANNED_POSTGRES_PROFILE.adapter_id
            || !registration.server.valid()
            || !registration.limits.valid()
        {
            return Err(InspectionFailure::InvalidRegistration);
        }
        registration
            .endpoint
            .validate()
            .map_err(InspectionFailure::Driver)?;
        if let Some(scope) = &registration.scope {
            let mut names = BTreeSet::new();
            if scope.schemas.is_empty()
                || scope.schemas.len() > 128
                || scope.schemas.iter().any(|name| {
                    name.is_empty()
                        || name.len() > 63
                        || name.chars().any(char::is_control)
                        || name == "_migra"
                        || !names.insert(name)
                })
                || scope.absent_relations.len() > 32
                || scope.absent_relations.iter().any(|(schema, relation)| {
                    !scope.schemas.contains(schema)
                        || relation.is_empty()
                        || relation.len() > 63
                        || relation.chars().any(char::is_control)
                })
                || scope.ledgers.len() > 16
                || scope.ledgers.iter().any(|ledger| {
                    let invalid = |name: &str| {
                        name.is_empty() || name.len() > 63 || name.chars().any(char::is_control)
                    };
                    ledger.schema == "_migra"
                        || invalid(&ledger.schema)
                        || invalid(&ledger.table)
                        || ledger.columns.is_empty()
                        || ledger.columns.len() > 32
                        || ledger.columns.iter().any(|column| invalid(column))
                })
            {
                return Err(InspectionFailure::InvalidRegistration);
            }
        }
        Ok(Self {
            registration,
            authorization,
            records,
            time,
            issue,
        })
    }

    async fn authorize(
        &self,
        ctx: &CallContext,
        actor: &ActorScope,
        auth: &AuthHandle,
        scope: AuthorizationScope,
        action: AuthorizationAction,
    ) -> Result<(), PortError> {
        let denied = if action == AuthorizationAction::InitializeAuthority {
            InspectionFailure::BootstrapDenied
        } else {
            InspectionFailure::ObservationDenied
        };
        let actions = vec![action];
        let deadline = ctx.deadline.expect("bounded by the adapter");
        match timeout_at(
            deadline.into(),
            self.authorization.revalidate(AuthorizationRecheck {
                ctx,
                handle: auth,
                scope: scope.clone(),
                actions: actions.clone(),
            }),
        )
        .await
        .map_err(|_| (self.issue)(InspectionFailure::Deadline, ctx))??
        {
            AuthorizationDecision::Allowed {
                snapshot, verdict, ..
            } if snapshot.scope == scope
                && snapshot.actions == actions
                && &snapshot.actor == actor
                && verdict.scope == scope
                && verdict.actions == actions =>
            {
                Ok(())
            }
            AuthorizationDecision::Denied {
                verdict: DeniedVerdict::Deny { diagnostics },
                ..
            } => {
                let mut error = (self.issue)(denied, ctx);
                error.diagnostics.extend(diagnostics);
                Err(error)
            }
            AuthorizationDecision::Denied {
                verdict: DeniedVerdict::Unknown { diagnostics },
                ..
            } => {
                let mut error = (self.issue)(InspectionFailure::IdentityUnavailable, ctx);
                error.diagnostics.extend(diagnostics);
                Err(error)
            }
            _ => Err((self.issue)(denied, ctx)),
        }
    }

    fn stamp(&self, ctx: &CallContext) -> Result<ObservationStamp, PortError> {
        Ok(ObservationStamp {
            observed_at: (self.time)(ctx)?,
            evidence: vec![],
        })
    }

    fn admit_target(&self, target: &InspectionTarget) -> Result<(), InspectionFailure> {
        use InspectionFailure as F;
        let registered = &self.registration;
        if target.profile != registered.profile {
            return Err(F::ProfileNotAdmitted);
        }
        if target.registered_target_id != registered.target_id
            || target.binding != registered.binding
            || target.binding_revision != registered.binding_revision
        {
            return Err(F::BindingMismatch);
        }
        if target.requested_scope.as_ref()
            != registered.scope.as_ref().map(|scope| &scope.reference)
        {
            return Err(F::ScopeMismatch);
        }
        if target
            .expected_identity
            .as_ref()
            .is_some_and(|value| !matches!(value, ObservedTargetIdentity::Database { .. }))
        {
            return Err(F::InvalidIdentity);
        }
        Ok(())
    }

    fn bound_call(&self, ctx: &CallContext) -> Result<(CallContext, Instant), PortError> {
        let deadline_error = || (self.issue)(InspectionFailure::Deadline, ctx);
        let now = Instant::now();
        let end = now
            .checked_add(self.registration.endpoint.connect_timeout)
            .ok_or_else(deadline_error)?;
        let deadline = end.min(ctx.deadline.unwrap_or(end));
        if deadline <= now {
            return Err(deadline_error());
        }
        let mut call = ctx.clone();
        call.deadline = Some(deadline);
        Ok((call, deadline))
    }

    async fn observe(
        &self,
        request: InspectRequest<'_>,
        credential: &mut Option<CredentialLease<'_>>,
        capture: SchemaCapture,
        require_private_bootstrap: bool,
    ) -> Result<PostgresInspection, PortError> {
        use InspectionFailure as F;
        let registered = &self.registration;
        self.admit_target(&request.target)
            .map_err(|failure| (self.issue)(failure, request.ctx))?;
        if request.requested_facts.len() > 64 {
            return Err((self.issue)(F::FactBudget, request.ctx));
        }
        let (call, deadline) = self.bound_call(request.ctx)?;
        let scope = AuthorizationScope::Connection {
            target: request.target.clone(),
        };
        self.authorize(
            &call,
            request.actor,
            request.auth,
            scope.clone(),
            AuthorizationAction::Observe,
        )
        .await?;
        let credential = credential
            .as_mut()
            .ok_or_else(|| (self.issue)(F::CredentialRequired, &call))?;
        let purpose = credential_purpose(request.actor, &request.target);
        let unsupported_server = AtomicBool::new(false);
        let connected = connect_with_credential(
            credential.lease.as_mut(),
            BuiltinSecretUse {
                ctx: &call,
                auth: credential.auth,
                recipient: BuiltinSecretRecipient {
                    component: registered.component.clone(),
                    profile: registered.profile.clone(),
                    role: BuiltinSecretRole::Authentication,
                },
                purpose,
            },
            CredentialConnect {
                endpoint: registered.endpoint.clone(),
                protection: registered.protection.clone(),
                provider: registered.credential_provider.clone(),
                requirement: registered.server,
                limits: registered.limits,
                deadline,
            },
            &|error, call| {
                if error.code == DriverFailureCode::UnsupportedServer {
                    unsupported_server.store(true, Ordering::Relaxed);
                }
                (self.issue)(F::Driver(error), call)
            },
        )
        .await;
        let coverage = Coverage {
            unsupported: request.requested_facts.clone(),
            requested: request.requested_facts.clone(),
            checked: vec![],
            excluded: vec![],
        };
        let not_checked = || CheckResult::NotChecked {
            diagnostics: vec![],
        };
        let mut connection = match connected {
            Ok(connection) => connection,
            Err(error) if unsupported_server.load(Ordering::Relaxed) => {
                let stamp = self.stamp(&call)?;
                self.authorize(
                    &call,
                    request.actor,
                    request.auth,
                    scope,
                    AuthorizationAction::Observe,
                )
                .await?;
                return Ok(PostgresInspection {
                    authority_revision: None,
                    relation_columns: None,
                    catalog: None,
                    observation: Inspection {
                        target: request.target,
                        actual_identity: IdentityObservation::NotChecked {
                            diagnostics: vec![],
                        },
                        identity: not_checked(),
                        scope: not_checked(),
                        profile_eligibility: CheckResult::Unsatisfied {
                            stamp: stamp.clone(),
                            diagnostics: error.diagnostics,
                        },
                        facts: vec![],
                        coverage,
                        stamp,
                    },
                });
            }
            Err(error) => return Err(error),
        };
        let inspected_schemas = registered
            .scope
            .as_ref()
            .map(|scope| scope.schemas.as_slice())
            .filter(|_| request.include_scope);
        let observation = observation::read(
            &mut connection.session,
            &registered.endpoint,
            observation::ScopeObservation {
                schemas: inspected_schemas,
                authority_context: registered.scope.as_ref().and_then(|scope| {
                    scope
                        .authority_context
                        .as_ref()
                        .map(|context| (context, &scope.reference))
                }),
                absent_relations: registered
                    .scope
                    .as_ref()
                    .map_or(&[], |scope| scope.absent_relations.as_slice()),
                capture,
                require_private_bootstrap,
            },
            self.records,
            deadline,
        )
        .await;
        self.authorize(
            &call,
            request.actor,
            request.auth,
            scope,
            AuthorizationAction::Observe,
        )
        .await?;
        let stamp = self.stamp(&call)?;
        let (actual_identity, identity, scope, authority_revision, relation_columns) =
            match observation {
                Ok(observed) => {
                    if !observed.required_relations_absent {
                        let failure = if require_private_bootstrap {
                            F::DestinationInUse
                        } else {
                            F::RelationPresent
                        };
                        return Err((self.issue)(failure, &call));
                    }
                    let actual = ObservedTargetIdentity::Database {
                        physical_target_id: observed.physical,
                        target_incarnation: observed.incarnation,
                        authority_presence: observed.authority,
                    };
                    let identity = match compare_identity(
                        request.target.expected_identity.as_ref(),
                        &actual,
                        registered.may_initialize,
                    ) {
                        Match::NotChecked => not_checked(),
                        Match::Same => CheckResult::Satisfied {
                            stamp: stamp.clone(),
                        },
                        Match::Mismatch => CheckResult::Unsatisfied {
                            stamp: stamp.clone(),
                            diagnostics: (self.issue)(F::IdentityMismatch, &call).diagnostics,
                        },
                        Match::Initialized => CheckResult::Unsatisfied {
                            stamp: stamp.clone(),
                            diagnostics: (self.issue)(F::AuthorityConflict, &call).diagnostics,
                        },
                        Match::Unknown => CheckResult::Unknown {
                            stamp: stamp.clone(),
                            diagnostics: (self.issue)(F::IdentityUnavailable, &call).diagnostics,
                        },
                    };
                    let scope = match observed.scope_matches {
                        Some(true) => CheckResult::Satisfied {
                            stamp: stamp.clone(),
                        },
                        Some(false) => CheckResult::Unsatisfied {
                            stamp: stamp.clone(),
                            diagnostics: (self.issue)(F::ScopeUnavailable, &call).diagnostics,
                        },
                        None => not_checked(),
                    };
                    let relation_columns = if matches!(identity, CheckResult::Satisfied { .. })
                        && matches!(scope, CheckResult::Satisfied { .. })
                    {
                        (observed.relation_columns, observed.catalog)
                    } else {
                        (None, None)
                    };
                    (
                        IdentityObservation::Observed {
                            value: Box::new(actual),
                            stamp: stamp.clone(),
                        },
                        identity,
                        scope,
                        observed.authority_revision,
                        relation_columns,
                    )
                }
                Err(error)
                    if error.code == DriverFailureCode::ServerRejected
                        && error.sqlstate.as_deref() == Some("42501") =>
                {
                    let diagnostics = (self.issue)(F::Driver(error), &call).diagnostics;
                    let identity = if request.target.expected_identity.is_some() {
                        CheckResult::Unknown {
                            stamp: stamp.clone(),
                            diagnostics: diagnostics.clone(),
                        }
                    } else {
                        not_checked()
                    };
                    (
                        IdentityObservation::Unknown {
                            stamp: stamp.clone(),
                            diagnostics,
                        },
                        identity,
                        not_checked(),
                        None,
                        (None, None),
                    )
                }
                Err(error) => return Err((self.issue)(F::Driver(error), &call)),
            };
        let (relation_columns, catalog) = relation_columns;
        Ok(PostgresInspection {
            authority_revision,
            relation_columns,
            catalog,
            observation: Inspection {
                target: request.target,
                actual_identity,
                identity,
                profile_eligibility: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                scope,
                facts: vec![],
                coverage,
                stamp,
            },
        })
    }
}

impl PostgresInspector<'_> {
    pub fn inspect_with_authority<'a>(
        &'a self,
        request: InspectRequest<'a>,
    ) -> PortFuture<'a, Result<PostgresInspection, PortError>> {
        self.inspect_database(request, SchemaCapture::Nothing)
    }

    pub fn inspect_database<'a>(
        &'a self,
        request: InspectRequest<'a>,
        capture: SchemaCapture,
    ) -> PortFuture<'a, Result<PostgresInspection, PortError>> {
        self.inspect_selected(request, capture, false)
    }

    pub fn inspect_bootstrap<'a>(
        &'a self,
        request: InspectRequest<'a>,
    ) -> PortFuture<'a, Result<PostgresInspection, PortError>> {
        self.inspect_selected(request, SchemaCapture::Nothing, true)
    }

    fn inspect_selected<'a>(
        &'a self,
        mut request: InspectRequest<'a>,
        capture: SchemaCapture,
        require_private_bootstrap: bool,
    ) -> PortFuture<'a, Result<PostgresInspection, PortError>> {
        Box::pin(async move {
            let ctx = request.ctx;
            if tokio::runtime::Handle::try_current().is_err() {
                return Err((self.issue)(
                    InspectionFailure::Driver(DriverFailure {
                        code: DriverFailureCode::NoRuntime,
                        stage: crate::driver::DriverStage::BeforeRequest,
                        sqlstate: None,
                    }),
                    ctx,
                ));
            }
            let mut lease = request.credential.take();
            let observed = self
                .observe(request, &mut lease, capture, require_private_bootstrap)
                .await;
            let Some(lease) = lease else {
                return observed;
            };
            let closed = tokio::time::timeout(Duration::from_secs(1), lease.lease.close())
                .await
                .map_err(|_| (self.issue)(InspectionFailure::Deadline, ctx))
                .and_then(|outcome| outcome);
            match (observed, closed) {
                (Ok(inspection), Ok(_)) => Ok(inspection),
                (Err(mut first), Err(close)) => {
                    first.diagnostics.extend(close.diagnostics);
                    Err(first)
                }
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        })
    }
}

impl TargetInspector for PostgresInspector<'_> {
    fn inspect<'a>(
        &'a self,
        request: InspectRequest<'a>,
    ) -> PortFuture<'a, Result<Inspection, PortError>> {
        Box::pin(async move {
            self.inspect_with_authority(request)
                .await
                .map(|result| result.observation)
        })
    }
}

impl PostgresInspector<'_> {
    async fn read_ledgers(
        &self,
        request: LedgerObservationRequest<'_>,
        credential: &mut Option<CredentialLease<'_>>,
    ) -> Result<LedgerObservationReport, PortError> {
        use InspectionFailure as F;
        let registered = &self.registration;
        self.admit_target(&request.target)
            .map_err(|failure| (self.issue)(failure, request.ctx))?;
        let Some(registered_scope) = &registered.scope else {
            return Err((self.issue)(F::ScopeMismatch, request.ctx));
        };
        let (call, deadline) = self.bound_call(request.ctx)?;
        let driver = |error| (self.issue)(F::Driver(error), &call);
        let scope = AuthorizationScope::Connection {
            target: request.target.clone(),
        };
        let authorize = || {
            self.authorize(
                &call,
                request.actor,
                request.auth,
                scope.clone(),
                AuthorizationAction::Observe,
            )
        };
        authorize().await?;
        let credential = credential
            .as_mut()
            .ok_or_else(|| (self.issue)(F::CredentialRequired, &call))?;
        let mut session = connect_with_credential(
            credential.lease.as_mut(),
            BuiltinSecretUse {
                ctx: &call,
                auth: credential.auth,
                recipient: BuiltinSecretRecipient {
                    component: registered.component.clone(),
                    profile: registered.profile.clone(),
                    role: BuiltinSecretRole::Authentication,
                },
                purpose: credential_purpose(request.actor, &request.target),
            },
            CredentialConnect {
                endpoint: registered.endpoint.clone(),
                protection: registered.protection.clone(),
                provider: registered.credential_provider.clone(),
                requirement: registered.server,
                limits: registered.limits,
                deadline,
            },
            &|error, call| (self.issue)(F::Driver(error), call),
        )
        .await?
        .session;
        let original_pid = session.facts().backend_pid;
        let mut transaction = session
            .transaction(
                crate::driver::TransactionMode {
                    isolation: crate::driver::TransactionIsolation::RepeatableRead,
                    read_only: true,
                    deferrable: false,
                },
                deadline,
            )
            .await
            .map_err(driver)?;
        let physical = observation::physical_identity(
            &mut transaction,
            &registered.endpoint,
            original_pid,
            deadline,
        )
        .await
        .map_err(driver)?;
        if let Some(ObservedTargetIdentity::Database {
            physical_target_id, ..
        }) = &request.target.expected_identity
            && physical_target_id != &physical
        {
            return Err((self.issue)(F::IdentityMismatch, &call));
        }
        if !observation::scope_matches(&mut transaction, &registered_scope.schemas, deadline)
            .await
            .map_err(driver)?
        {
            return Err((self.issue)(F::ScopeUnavailable, &call));
        }
        let ledgers = crate::history::read(
            &mut transaction,
            &request.ledgers,
            &registered_scope.schemas,
            &registered_scope.ledgers,
            deadline,
        )
        .await
        .map_err(|failure| match failure {
            LedgerReadFailure::Refused(refusal) => (self.issue)(F::LedgerRefused(refusal), &call),
            LedgerReadFailure::Driver(error) => driver(error),
        })?;
        let record_check = if request.record_check {
            Some(
                crate::history::record_check(&mut transaction, &request.ledgers, deadline)
                    .await
                    .map_err(driver)?,
            )
        } else {
            None
        };
        let file_state = match request.file_state {
            Some(revision) => crate::ledger::file_state(&mut transaction, revision, deadline)
                .await
                .map_err(driver)?,
            None => None,
        };
        transaction
            .rollback(deadline)
            .await
            .map_err(|error| driver(observation::finalize(error)))?;
        let checks = match &request.checks {
            Some(checks) => crate::check::observe(&mut session, checks, deadline)
                .await
                .map_err(driver)?,
            None => vec![],
        };
        authorize().await?;
        Ok(LedgerObservationReport {
            ledgers,
            record_check,
            file_state,
            checks,
            stamp: self.stamp(&call)?,
        })
    }
}

impl LedgerInspector for PostgresInspector<'_> {
    fn observe_ledgers<'a>(
        &'a self,
        mut request: LedgerObservationRequest<'a>,
    ) -> PortFuture<'a, Result<LedgerObservationReport, PortError>> {
        Box::pin(async move {
            let ctx = request.ctx;
            if tokio::runtime::Handle::try_current().is_err() {
                return Err((self.issue)(
                    InspectionFailure::Driver(DriverFailure {
                        code: DriverFailureCode::NoRuntime,
                        stage: crate::driver::DriverStage::BeforeRequest,
                        sqlstate: None,
                    }),
                    ctx,
                ));
            }
            let mut lease = request.credential.take();
            let observed = self.read_ledgers(request, &mut lease).await;
            let Some(lease) = lease else {
                return observed;
            };
            let closed = tokio::time::timeout(Duration::from_secs(1), lease.lease.close())
                .await
                .map_err(|_| (self.issue)(InspectionFailure::Deadline, ctx))
                .and_then(|outcome| outcome);
            match (observed, closed) {
                (Ok(report), Ok(_)) => Ok(report),
                (Err(mut first), Err(close)) => {
                    first.diagnostics.extend(close.diagnostics);
                    Err(first)
                }
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        })
    }
}

#[derive(PartialEq, Eq, Debug)]
enum Match {
    NotChecked,
    Same,
    Mismatch,
    /// The expected database, which Migra manages although it should not yet.
    Initialized,
    Unknown,
}
fn compare_identity(
    expected: Option<&ObservedTargetIdentity>,
    actual: &ObservedTargetIdentity,
    may_initialize: bool,
) -> Match {
    let Some(expected) = expected else {
        return Match::NotChecked;
    };
    let (
        ObservedTargetIdentity::Database {
            physical_target_id: expected_id,
            target_incarnation: expected_incarnation,
            authority_presence: expected_authority,
        },
        ObservedTargetIdentity::Database {
            physical_target_id: actual_id,
            target_incarnation: actual_incarnation,
            authority_presence: actual_authority,
        },
    ) = (expected, actual)
    else {
        return Match::Mismatch;
    };
    if expected_id != actual_id {
        return Match::Mismatch;
    }
    if *expected_authority != AuthorityPresence::Unknown
        && *actual_authority == AuthorityPresence::Unknown
    {
        return Match::Unknown;
    }
    if *expected_authority != AuthorityPresence::Unknown && expected_authority != actual_authority {
        return if *actual_authority == AuthorityPresence::Present {
            Match::Initialized
        } else if may_initialize {
            Match::Same
        } else {
            Match::Mismatch
        };
    }
    match (expected_incarnation, actual_incarnation) {
        (Some(expected), Some(actual)) if expected != actual => Match::Mismatch,
        (Some(_), None) => Match::Unknown,
        _ => Match::Same,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database(
        authority_presence: AuthorityPresence,
        incarnation: Option<&str>,
    ) -> ObservedTargetIdentity {
        ObservedTargetIdentity::Database {
            physical_target_id: StandardScalars.identity("database".into()).unwrap(),
            target_incarnation: incarnation.map(|id| StandardScalars.identity(id.into()).unwrap()),
            authority_presence,
        }
    }

    #[test]
    fn identity_comparison_preserves_uncertainty_about_authority() {
        let absent = database(AuthorityPresence::Absent, None);
        let unknown = database(AuthorityPresence::Unknown, None);
        let bound = database(AuthorityPresence::Present, Some("first"));
        let replaced = database(AuthorityPresence::Present, Some("second"));
        for (expected, actual, plain, may_initialize) in [
            (&absent, &unknown, Match::Unknown, Match::Unknown),
            (&absent, &bound, Match::Initialized, Match::Initialized),
            (&bound, &absent, Match::Mismatch, Match::Same),
            (&bound, &unknown, Match::Unknown, Match::Unknown),
            (&bound, &replaced, Match::Mismatch, Match::Mismatch),
            (&bound, &bound, Match::Same, Match::Same),
        ] {
            assert_eq!(compare_identity(Some(expected), actual, false), plain);
            assert_eq!(
                compare_identity(Some(expected), actual, true),
                may_initialize
            );
        }
    }
}
