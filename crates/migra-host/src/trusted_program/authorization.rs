//! Current launch permission derives from the exact owner-registered program.
use super::*;
use crate::authorization::{AuthenticatedSubject, AuthorizationSource};
use migra_core::{
    AuthorizationEvidenceVerifier, AuthorizationRule, AuthorizationSnapshot, CheckResult,
    Diagnostics, ObservationStamp, Revision, RuleEffect, ScalarSemantics, StandardScalars,
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

pub struct ProgramAuthorization<S, F> {
    base: Arc<S>,
    program: Arc<RegisteredProgram>,
    revision: Revision,
    call: CallContext,
    issued: Mutex<VecDeque<AuthorizationSnapshot>>,
    errors: F,
}

impl<S, F> ProgramAuthorization<S, F> {
    pub fn writer(
        base: Arc<S>,
        program: Arc<RegisteredProgram>,
        call: CallContext,
        errors: F,
    ) -> Result<Self, ErrorCode> {
        Self::for_role(base, program, ProgramRole::Writer, call, errors)
    }

    pub fn adapter(
        base: Arc<S>,
        program: Arc<RegisteredProgram>,
        call: CallContext,
        errors: F,
    ) -> Result<Self, ErrorCode> {
        Self::for_role(base, program, ProgramRole::Adapter, call, errors)
    }

    fn for_role(
        base: Arc<S>,
        program: Arc<RegisteredProgram>,
        role: ProgramRole,
        call: CallContext,
        errors: F,
    ) -> Result<Self, ErrorCode> {
        if program.role != role {
            return Err(ErrorCode::Denied);
        }
        let policy = wire::semantic_json::artifact_ref(&program.program.policy)
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        let revision = StandardScalars
            .revision(policy.digest.0)
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        Ok(Self {
            base,
            program,
            revision,
            call,
            issued: Mutex::new(VecDeque::new()),
            errors,
        })
    }

    fn current(&self, call: &CallContext) -> Result<(), ErrorCode> {
        if self.call.correlation_id != call.correlation_id {
            return Err(ErrorCode::Denied);
        }
        let ctx = context(call, call.correlation_id.as_str(), MAX_POLICY_BYTES, 0);
        if policy(&self.program.root, ctx)? == self.program.bytes {
            Ok(())
        } else {
            Err(ErrorCode::Conflict)
        }
    }
}

impl<S: Send + Sync, F: Fn(ErrorCode, &CallContext) -> PortError + Send + Sync>
    AuthorizationEvidenceVerifier for ProgramAuthorization<S, F>
{
    fn verify(&self, snapshot: &AuthorizationSnapshot) -> Result<(), Diagnostics> {
        let failed = |code| (self.errors)(code, &self.call).diagnostics;
        self.current(&self.call).map_err(failed)?;
        let issued = self
            .issued
            .lock()
            .map_err(|_| failed(ErrorCode::Internal))?;
        if issued.contains(snapshot) {
            Ok(())
        } else {
            Err(failed(ErrorCode::Denied))
        }
    }
}

impl<S: AuthorizationSource, F: Fn(ErrorCode, &CallContext) -> PortError + Send + Sync>
    AuthorizationSource for ProgramAuthorization<S, F>
{
    fn authenticate_current<'a>(
        &'a self,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<AuthenticatedSubject, PortError>> {
        self.base.authenticate_current(call)
    }

    fn snapshot<'a>(
        &'a self,
        call: &'a CallContext,
        identity: &'a AuthenticatedSubject,
        scope: AuthorizationScope,
        actions: Vec<AuthorizationAction>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        Box::pin(async move {
            let failure = |code| (self.errors)(code, call);
            self.current(call).map_err(failure)?;
            let current = self.base.authenticate_current(call).await?;
            if identity.actor != current.actor
                || identity.issuer != current.issuer
                || identity.principal != current.principal
                || identity.audience != current.audience
                || identity.evidence != current.evidence
            {
                return Err(failure(ErrorCode::Denied));
            }
            let exact = AuthorizationScope::Program {
                program: self.program.program.clone(),
            };
            let rules = (scope == exact && actions == [self.program.role.launch_action()])
                .then(|| AuthorizationRule {
                    effect: RuleEffect::Permit,
                    principal: identity.principal.clone(),
                    actions: actions.clone(),
                    scope: exact,
                    valid_from: None,
                    valid_until: None,
                })
                .into_iter()
                .collect();
            let now = crate::clock::observe()
                .map_err(|_| failure(ErrorCode::Unavailable))?
                .utc;
            let source_policy = self.program.program.policy.clone();
            let stamp = ObservationStamp {
                observed_at: now.clone(),
                evidence: vec![current.evidence, source_policy.clone()],
            };
            let snapshot = AuthorizationSnapshot {
                actor: ActorScope {
                    actor: identity.actor.clone(),
                    issuer: identity.issuer.clone(),
                    principal: identity.principal.clone(),
                    audience: identity.audience.clone(),
                    policy: source_policy.clone(),
                    policy_revision: self.revision.clone(),
                },
                scope,
                actions,
                rules,
                trust: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation_revision: self.revision.clone(),
                evaluated_at: now,
                source_policy,
                stamp,
            };
            let mut issued = self
                .issued
                .lock()
                .map_err(|_| failure(ErrorCode::Internal))?;
            if issued.len() == 8 {
                issued.pop_front();
            }
            issued.push_back(snapshot.clone());
            Ok(snapshot)
        })
    }
}
