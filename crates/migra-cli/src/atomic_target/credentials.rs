//! Authorize and resolve the private token for one fixed D1 operation.
use super::*;
use migra_host::{
    authorization::{AuthenticatedSubject, AuthorizationSource, PolicyAuthorization},
    connection_policy::open_policy_directory,
    credential_files::{
        CredentialDirectory, CredentialEvidence, CredentialFileBinding, CredentialFiles,
    },
    secrets::{GatedSecrets, MonotonicSecretClock},
};
use migra_platform::{RelativePath, local::private_input::PrivateFileObservation};
use std::sync::Mutex;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Access {
    Observe,
    Admit,
    Dispatch,
    Initialize,
}

impl Access {
    pub(super) fn writes(self) -> bool {
        self != Self::Observe
    }

    fn action(self) -> Name {
        let name = match self {
            Self::Observe => "observe",
            Self::Admit => "admit",
            Self::Dispatch => "dispatch",
            Self::Initialize => "initialize_authority",
        };
        StandardScalars.name(name.into()).expect("fixed D1 action")
    }
}

pub(super) struct Credentials {
    auth: Option<AuthHandle>,
    lease: Option<Box<dyn SecretLease>>,
}

impl Credentials {
    pub(super) fn take(&mut self) -> Option<CredentialLease<'_>> {
        let auth = self.auth.as_ref()?;
        let lease = self.lease.take()?;
        Some(CredentialLease { auth, lease })
    }
}

pub(super) struct D1Scope {
    pub provider: ArtifactRef,
    pub purpose: SecretPurpose,
    pub profile: RuntimeProfileRef,
}

impl D1Scope {
    pub(super) fn recipient(&self) -> BuiltinSecretRecipient {
        BuiltinSecretRecipient {
            component: self.profile.descriptor.clone(),
            profile: self.profile.clone(),
            role: BuiltinSecretRole::Authentication,
        }
    }
}

impl Prepared {
    pub(super) fn d1_scope(
        &self,
        actor: &ActorScope,
        target: CredentialTarget,
        access: Access,
    ) -> Result<D1Scope, PortError> {
        let denied = || error(&self.publications, ErrorCode::Denied);
        let invalid = || corrupt(&self.publications);
        let Endpoint::D1 {
            database,
            provider,
            reference,
        } = &self.policy.endpoint
        else {
            return Err(invalid());
        };
        let profile = w::raw_core::runtime_profile(&self.policy.profile).map_err(|_| invalid())?;
        match &target {
            CredentialTarget::Resolved { target } if access != Access::Initialize => {
                self.validate_target(target)?;
            }
            CredentialTarget::Unresolved { target }
                if matches!(access, Access::Observe | Access::Initialize)
                    && target.registered_target_id == self.registered_target
                    && target.requested_scope.as_ref() == Some(&self.credential_scope)
                    && target.profile == profile
                    && target.binding
                        == w::raw_core::artifact(&self.policy.target_binding)
                            .map_err(|_| invalid())?
                    && target.binding_revision
                        == w::raw_core::revision(&self.policy.target_revision)
                            .map_err(|_| invalid())? => {}
            _ => return Err(denied()),
        }
        let provider = artifact(&json!({
            "kind":"migra.d1_credential_provider",
            "account":database.account_id,
            "database":database.database_id,
            "provider":provider,
            "reference":reference,
            "policy":self.reference,
        }))
        .ok_or_else(invalid)?;
        Ok(D1Scope {
            provider,
            profile,
            purpose: SecretPurpose::Authentication {
                issuer: actor.issuer.clone(),
                principal: actor.principal.clone(),
                audience: actor.audience.clone(),
                target: Box::new(target),
                allowed_actions: vec![access.action()],
                renewable: false,
            },
        })
    }

    pub(super) async fn credentials(
        &self,
        context: &UseCaseContext,
        target_auth: &AuthHandle,
        target: CredentialTarget,
        access: Access,
    ) -> Result<Credentials, PortError> {
        let mut call = context.call.clone();
        self.authorize(&call, target_auth, &context.actor, access.writes())?;
        if access == Access::Initialize && !self.policy.initialize {
            return Err(error(&self.publications, ErrorCode::Denied));
        }
        let Backend::D1(identity) = &self.backend else {
            return Ok(Credentials {
                auth: None,
                lease: None,
            });
        };
        let failure = |code| error(&self.publications, code);
        let d1 = self.d1_scope(&context.actor, target, access)?;
        let scope = AuthorizationScope::Secret {
            provider: d1.provider.clone(),
            purpose: d1.purpose.clone(),
        };
        let deadline = call
            .deadline
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(25));
        call.deadline = Some(deadline);
        for (limit, value) in [
            ("host.secret_bytes", 4096),
            ("host.secret_evidence", 1),
            ("host.secret_path_entries", 16),
        ] {
            let limit = StandardScalars
                .name(limit.into())
                .expect("fixed credential budget");
            call.budget
                .limits
                .entry(limit)
                .and_modify(|existing| *existing = (*existing).min(value))
                .or_insert(value);
        }
        let valid_until = self
            .policy
            .valid_until
            .parse::<jiff::Timestamp>()
            .map_err(|_| failure(ErrorCode::IntegrityFailed))?;
        let source = CredentialAuthorization {
            identity: Arc::clone(identity),
            actor: context.actor.clone(),
            scope: scope.clone(),
            state: Arc::clone(&self.state),
            key: self.key.clone(),
            reference: self.reference.clone(),
            policy: w::raw_core::artifact(&self.reference)
                .map_err(|_| failure(ErrorCode::IntegrityFailed))?,
            valid_until: StandardScalars
                .timestamp(valid_until.to_string())
                .map_err(|_| failure(ErrorCode::IntegrityFailed))?,
            invocation: call.correlation_id.clone(),
            deadline,
            issued: Mutex::new(None),
            publications: self.publications.clone(),
        };
        let publications = self.publications.clone();
        let authority = Arc::new(PolicyAuthorization::new(
            Arc::new(source),
            AuthorizationLimits {
                max_rules: 1,
                max_actions: 2,
                max_evidence: 4,
            },
            move |fault: migra_host::authorization::AuthorizationFault, _: &CallContext| {
                error(&publications, fault.code)
            },
        ));
        let identity = authority.authenticate_current(&call).await?;
        let AuthorizationDecision::Allowed {
            handle, snapshot, ..
        } = authority
            .authorize(AuthorizationQuery {
                ctx: &call,
                identity: &identity,
                scope,
                actions: vec![
                    AuthorizationAction::ResolveSecret,
                    AuthorizationAction::DeliverSecret,
                ],
            })
            .await?
        else {
            return Err(failure(ErrorCode::Denied));
        };
        let directory = open_policy_directory(&self.state, &self.key, &call).map_err(failure)?;
        let publications = self.publications.clone();
        let files = CredentialFiles::new(
            vec![CredentialFileBinding {
                provider: d1.provider.clone(),
                purpose: d1.purpose.clone(),
                directory: CredentialDirectory::Managed(Arc::new(directory)),
                relative: RelativePath {
                    segments: vec![native_path("d1.token".as_ref())],
                },
            }],
            1,
            Arc::new(FileEvidence(self.publications.clone())),
            move |fault: migra_host::credential_files::CredentialFileFault, _: &CallContext| {
                error(&publications, fault.code)
            },
        )
        .map_err(failure)?;
        let recipient = d1.recipient();
        let publications = self.publications.clone();
        let secrets = GatedSecrets::new(
            authority,
            Arc::new(files),
            Arc::new(MonotonicSecretClock),
            vec![recipient],
            move |fault: migra_host::secrets::SecretFault, _: &CallContext| {
                error(&publications, fault.code)
            },
        )
        .map_err(failure)?;
        let lease = secrets
            .resolve(SecretRequest {
                ctx: &call,
                auth: &handle,
                actor: &snapshot.actor,
                provider: d1.provider,
                purpose: d1.purpose,
                required_lifetime: DurationMs(0),
                detachable: false,
            })
            .await?;
        Ok(Credentials {
            auth: Some(handle),
            lease: Some(lease),
        })
    }
}

struct CredentialAuthorization {
    identity: Arc<dyn AuthorizationSource>,
    actor: ActorScope,
    scope: AuthorizationScope,
    state: Arc<ManagedDirectory>,
    key: String,
    reference: w::ArtifactRef,
    policy: ArtifactRef,
    valid_until: Timestamp,
    invocation: c::InvocationId,
    deadline: Instant,
    issued: Mutex<Option<AuthorizationSnapshot>>,
    publications: Publications,
}

impl AuthorizationEvidenceVerifier for CredentialAuthorization {
    fn verify(&self, snapshot: &AuthorizationSnapshot) -> Result<(), Diagnostics> {
        let observed = self.issued.lock().map_err(|_| vec![])?;
        if observed.as_ref() == Some(snapshot) {
            Ok(())
        } else {
            Err(vec![])
        }
    }
}

impl AuthorizationSource for CredentialAuthorization {
    fn authenticate_current<'a>(
        &'a self,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<AuthenticatedSubject, PortError>> {
        self.identity.authenticate_current(call)
    }

    fn snapshot<'a>(
        &'a self,
        call: &'a CallContext,
        identity: &'a AuthenticatedSubject,
        scope: AuthorizationScope,
        actions: Vec<AuthorizationAction>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        Box::pin(async move {
            let denied = || error(&self.publications, ErrorCode::Denied);
            let current = self.authenticate_current(call).await?;
            let allowed = [
                AuthorizationAction::ResolveSecret,
                AuthorizationAction::DeliverSecret,
            ];
            if call.correlation_id != self.invocation
                || Instant::now() >= self.deadline
                || scope != self.scope
                || !actions.iter().all(|action| allowed.contains(action))
                || identity.evidence != current.evidence
                || identity.actor != current.actor
                || identity.principal != current.principal
                || identity.issuer != current.issuer
                || identity.audience != current.audience
                || identity.actor != self.actor.actor
                || identity.principal != self.actor.principal
                || identity.issuer != self.actor.issuer
                || identity.audience != self.actor.audience
            {
                return Err(denied());
            }
            check_policy(
                &self.state,
                &self.key,
                &self.reference,
                call,
                &self.publications,
            )?;
            let mut stamp = start_stamp(&self.publications)?;
            stamp.evidence = vec![current.evidence, self.policy.clone()];
            let revision = StandardScalars
                .revision(self.reference.digest.0.clone())
                .map_err(|_| corrupt(&self.publications))?;
            let check = CheckResult::Satisfied {
                stamp: stamp.clone(),
            };
            let snapshot = AuthorizationSnapshot {
                actor: ActorScope {
                    policy: self.policy.clone(),
                    policy_revision: revision.clone(),
                    ..self.actor.clone()
                },
                scope: scope.clone(),
                actions,
                rules: vec![AuthorizationRule {
                    effect: RuleEffect::Permit,
                    principal: identity.principal.clone(),
                    actions: allowed.to_vec(),
                    scope,
                    valid_from: None,
                    valid_until: Some(self.valid_until.clone()),
                }],
                trust: check.clone(),
                revocation: check,
                revocation_revision: revision,
                evaluated_at: stamp.observed_at.clone(),
                source_policy: self.policy.clone(),
                stamp,
            };
            *self
                .issued
                .lock()
                .map_err(|_| corrupt(&self.publications))? = Some(snapshot.clone());
            Ok(snapshot)
        })
    }
}

struct FileEvidence(Publications);

impl CredentialEvidence for FileEvidence {
    fn record<'a>(
        &'a self,
        provider: &'a ArtifactRef,
        _: PrivateFileObservation,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<ArtifactRef, PortError>> {
        Box::pin(async move {
            let provider =
                w::semantic_json::artifact_ref(provider).map_err(|_| corrupt(&self.0))?;
            artifact(&json!({
                "kind":"migra.credential_file_observation",
                "provider":provider,
                "invocation_id":call.correlation_id.as_str(),
            }))
            .ok_or_else(|| corrupt(&self.0))
        })
    }
}

fn artifact(value: &serde_json::Value) -> Option<ArtifactRef> {
    w::raw_core::artifact(&adapter::reference("migra.data", value)?).ok()
}
