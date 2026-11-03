//! Actual AuthorizationPort orchestration over an explicitly trusted identity /
//! current-policy source. There is no default source or repository-name login.
use migra_app::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationQuery, AuthorizationRecheck,
        DeniedVerdict, HandleIssuer, IdentityHandle, PermitVerdict,
    },
    foundation::{CallContext, PortError, PortFuture},
};
use migra_core::*;
use std::sync::Arc;
#[cfg(test)]
#[path = "authorization/tests.rs"]
mod tests;

#[derive(Clone)]
pub struct AuthenticatedSubject {
    pub actor: ActorId,
    pub principal: PrincipalId,
    pub issuer: IssuerId,
    pub audience: String,
    pub evidence: ArtifactRef,
}
/// Only explicit host composition supplies this source. Authentication uses
/// native/cryptographic session evidence; every snapshot must check identity
/// freshness, current policy, trust/revocation and the supplied exact request.
/// Snapshot evidence directly retains the authenticated subject's proof.
/// `verify` authenticates that exact observed snapshot in fixed memory; it must
/// never accept a caller-authored Satisfied flag or principal label as evidence.
pub trait AuthorizationSource: AuthorizationEvidenceVerifier + Send + Sync {
    fn authenticate_current<'a>(
        &'a self,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<AuthenticatedSubject, PortError>>;
    fn snapshot<'a>(
        &'a self,
        call: &'a CallContext,
        identity: &'a AuthenticatedSubject,
        scope: AuthorizationScope,
        actions: Vec<AuthorizationAction>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>>;
}
pub struct AuthorizationFault {
    pub code: ErrorCode,
    pub reason: &'static str,
    pub scope: Option<Box<AuthorizationScope>>,
    pub actions: Vec<AuthorizationAction>,
    pub diagnostics: Diagnostics,
}
struct IdentityLease {
    subject: AuthenticatedSubject,
}
struct PermitLease {
    subject: AuthenticatedSubject,
    scope: AuthorizationScope,
    actions: Vec<AuthorizationAction>,
}
struct Evidence<'a, S: ?Sized>(&'a S);
impl<S: AuthorizationSource + ?Sized> AuthorizationEvidenceVerifier for Evidence<'_, S> {
    fn verify(&self, snapshot: &AuthorizationSnapshot) -> Result<(), Diagnostics> {
        self.0.verify(snapshot)
    }
}
pub struct PolicyAuthorization<S: ?Sized, E> {
    source: Arc<S>,
    issuer: HandleIssuer,
    limits: AuthorizationLimits,
    errors: E,
}
impl<
    S: AuthorizationSource + ?Sized,
    E: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
> PolicyAuthorization<S, E>
{
    pub fn new(source: Arc<S>, limits: AuthorizationLimits, errors: E) -> Self {
        Self {
            source,
            issuer: HandleIssuer::create(),
            limits,
            errors,
        }
    }
    fn fault(
        &self,
        call: &CallContext,
        scope: Option<&AuthorizationScope>,
        actions: &[AuthorizationAction],
        code: ErrorCode,
        reason: &'static str,
        diagnostics: Diagnostics,
    ) -> PortError {
        (self.errors)(
            AuthorizationFault {
                code,
                reason,
                scope: scope.cloned().map(Box::new),
                actions: actions.to_vec(),
                diagnostics,
            },
            call,
        )
    }
    pub async fn authenticate_current(
        &self,
        call: &CallContext,
    ) -> Result<IdentityHandle, PortError> {
        if call
            .deadline
            .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            return Err(self.fault(
                call,
                None,
                &[],
                ErrorCode::Unavailable,
                "The authentication deadline elapsed before observation.",
                vec![],
            ));
        }
        let subject = self.source.authenticate_current(call).await?;
        if call
            .deadline
            .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            return Err(self.fault(
                call,
                None,
                &[],
                ErrorCode::Unavailable,
                "The authentication deadline elapsed during observation.",
                vec![],
            ));
        }
        if subject.audience.is_empty() || subject.audience.chars().any(char::is_control) {
            return Err(self.fault(
                call,
                None,
                &[],
                ErrorCode::IntegrityFailed,
                "The authentication source returned an invalid audience.",
                vec![],
            ));
        }
        Ok(self.issuer.issue_identity(IdentityLease { subject }))
    }
    fn preflight(
        &self,
        call: &CallContext,
        scope: &AuthorizationScope,
        actions: &[AuthorizationAction],
    ) -> Result<(), PortError> {
        if actions.is_empty()
            || actions.len() > self.limits.max_actions
            || actions
                .iter()
                .enumerate()
                .any(|(index, action)| actions[..index].contains(action))
        {
            return Err(self.fault(
                call,
                Some(scope),
                actions,
                ErrorCode::InvalidInput,
                "Authorization actions must be unique, nonempty and fit the explicit budget.",
                vec![],
            ));
        }
        if call
            .deadline
            .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            return Err(self.fault(
                call,
                Some(scope),
                actions,
                ErrorCode::Unavailable,
                "The authorization deadline elapsed before observation.",
                vec![],
            ));
        }
        Ok(())
    }
    async fn checked(
        &self,
        call: &CallContext,
        subject: &AuthenticatedSubject,
        scope: AuthorizationScope,
        actions: Vec<AuthorizationAction>,
    ) -> Result<Validated<AuthorizationSnapshot>, PortError> {
        self.preflight(call, &scope, &actions)?;
        let snapshot = self
            .source
            .snapshot(call, subject, scope.clone(), actions.clone())
            .await?;
        self.preflight(call, &scope, &actions)?;
        if snapshot.scope != scope
            || snapshot.actions != actions
            || snapshot.actor.actor != subject.actor
            || snapshot.actor.principal != subject.principal
            || snapshot.actor.issuer != subject.issuer
            || snapshot.actor.audience != subject.audience
        {
            return Err(self.fault(call, Some(&scope), &actions, ErrorCode::IntegrityFailed, "The authorization source changed the authenticated identity or requested scope/actions.", vec![]));
        }
        if !snapshot.stamp.evidence.contains(&subject.evidence) {
            return Err(self.fault(
                call,
                Some(&scope),
                &actions,
                ErrorCode::IntegrityFailed,
                "The authorization snapshot does not retain the authenticated identity proof.",
                vec![],
            ));
        }
        let semantics = self.semantics();
        semantics
            .validate_authorization_snapshot(snapshot)
            .map_err(|diagnostics| {
                self.fault(
                    call,
                    Some(&scope),
                    &actions,
                    ErrorCode::IntegrityFailed,
                    "The authorization snapshot failed provenance or semantic validation.",
                    diagnostics,
                )
            })
    }
    fn semantics(&self) -> StandardAuthorizationSemantics<Evidence<'_, S>> {
        StandardAuthorizationSemantics::new(
            Evidence(&*self.source),
            AuthorizationLimits {
                max_rules: self.limits.max_rules,
                max_actions: self.limits.max_actions,
                max_evidence: self.limits.max_evidence,
            },
        )
    }
    fn decide(
        &self,
        subject: AuthenticatedSubject,
        snapshot: Validated<AuthorizationSnapshot>,
    ) -> AuthorizationDecision {
        let verdict = self.semantics().evaluate_authorization(&snapshot);
        let snapshot = Box::new(snapshot.into_inner());
        match verdict {
            AuthorizationVerdict::Permit { scope, actions } => AuthorizationDecision::Allowed {
                handle: self.issuer.issue_authorization(PermitLease {
                    subject,
                    scope: (*scope).clone(),
                    actions: actions.clone(),
                }),
                snapshot,
                verdict: Box::new(PermitVerdict {
                    scope: *scope,
                    actions,
                }),
            },
            AuthorizationVerdict::Deny { diagnostics } => AuthorizationDecision::Denied {
                snapshot,
                verdict: DeniedVerdict::Deny { diagnostics },
            },
            AuthorizationVerdict::Unknown { diagnostics } => AuthorizationDecision::Denied {
                snapshot,
                verdict: DeniedVerdict::Unknown { diagnostics },
            },
        }
    }
}
impl<
    S: AuthorizationSource + ?Sized,
    E: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
> AuthorizationPort for PolicyAuthorization<S, E>
{
    fn snapshot<'a>(
        &'a self,
        request: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        Box::pin(async move {
            let identity = self
                .issuer
                .identity_payload::<IdentityLease>(request.identity)
                .ok_or_else(|| {
                    self.fault(
                        request.ctx,
                        Some(&request.scope),
                        &request.actions,
                        ErrorCode::Denied,
                        "The identity handle belongs to another provider or payload type.",
                        vec![],
                    )
                })?;
            Ok(self
                .checked(
                    request.ctx,
                    &identity.subject,
                    request.scope,
                    request.actions,
                )
                .await?
                .into_inner())
        })
    }
    fn authorize<'a>(
        &'a self,
        request: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        Box::pin(async move {
            let identity = self
                .issuer
                .identity_payload::<IdentityLease>(request.identity)
                .ok_or_else(|| {
                    self.fault(
                        request.ctx,
                        Some(&request.scope),
                        &request.actions,
                        ErrorCode::Denied,
                        "The identity handle belongs to another provider or payload type.",
                        vec![],
                    )
                })?;
            let checked = self
                .checked(
                    request.ctx,
                    &identity.subject,
                    request.scope,
                    request.actions,
                )
                .await?;
            Ok(self.decide(identity.subject.clone(), checked))
        })
    }
    fn revalidate<'a>(
        &'a self,
        request: AuthorizationRecheck<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        Box::pin(async move {
            let lease = self
                .issuer
                .authorization_payload::<PermitLease>(request.handle)
                .ok_or_else(|| {
                    self.fault(
                        request.ctx,
                        Some(&request.scope),
                        &request.actions,
                        ErrorCode::Denied,
                        "The authorization handle belongs to another provider or payload type.",
                        vec![],
                    )
                })?;
            if lease.scope != request.scope
                || request
                    .actions
                    .iter()
                    .any(|action| !lease.actions.contains(action))
            {
                return Err(self.fault(
                    request.ctx,
                    Some(&request.scope),
                    &request.actions,
                    ErrorCode::Denied,
                    "Revalidation cannot widen the original scope or granted actions.",
                    vec![],
                ));
            }
            // The old permit is a bound identity, never a cached allow decision.
            let checked = self
                .checked(request.ctx, &lease.subject, request.scope, request.actions)
                .await?;
            Ok(self.decide(lease.subject.clone(), checked))
        })
    }
}
