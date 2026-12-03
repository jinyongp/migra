//! Opaque, foreground-only secret leases. Sources supply actual protected bytes
//! and lifetime evidence; access always rechecks the current authorization port.
use crate::protected::ProtectedBytes;
use migra_app::{
    execution::*,
    foundation::{CallContext, PortError, PortFuture},
};
#[cfg(test)]
#[path = "secrets/tests.rs"]
mod tests;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub struct SecretMaterial {
    pub bytes: ProtectedBytes,
    pub metadata: SecretMetadata,
    /// Same monotonic time domain as SecretClock, paired with expires_at by the
    /// trusted source. It cannot be inferred from a caller-authored timestamp.
    pub expires: Option<Instant>,
    pub continuity: Box<dyn SecretContinuity>,
}
pub trait SecretContinuity: Send + Sync {
    fn verify<'a>(&'a self, call: &'a CallContext) -> PortFuture<'a, Result<(), PortError>>;
}
pub trait SecretMaterialSource: Send + Sync {
    fn resolve<'a>(
        &'a self,
        provider: &'a ArtifactRef,
        purpose: &'a ExecutionSecretPurpose,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<SecretMaterial, PortError>>;
}
pub trait SecretClock: Send + Sync {
    fn now(&self) -> Instant;
}
pub struct MonotonicSecretClock;
impl SecretClock for MonotonicSecretClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}
pub struct SecretFault {
    pub code: ErrorCode,
    pub reason: &'static str,
    pub diagnostics: Diagnostics,
}
struct Gate<A: ?Sized, S: ?Sized, C: ?Sized, E> {
    authorization: Arc<A>,
    source: Arc<S>,
    clock: Arc<C>,
    recipients: Vec<BuiltinSecretRecipient>,
    errors: E,
}
pub struct GatedSecrets<A: ?Sized, S: ?Sized, C: ?Sized, E> {
    gate: Arc<Gate<A, S, C, E>>,
}
struct Lease<A: ?Sized, S: ?Sized, C: ?Sized, E> {
    gate: Arc<Gate<A, S, C, E>>,
    bytes: Option<ProtectedBytes>,
    metadata: SecretMetadata,
    expires: Option<Instant>,
    actor: ActorScope,
    continuity: Box<dyn SecretContinuity>,
}
fn metadata(value: &SecretMetadata) -> SecretMetadata {
    SecretMetadata {
        provider: value.provider.clone(),
        purpose: value.purpose.clone(),
        expires_at: value.expires_at.clone(),
        recoverable: value.recoverable,
        delegable: value.delegable,
        evidence: value.evidence.clone(),
    }
}
fn same_recipient(a: &BuiltinSecretRecipient, b: &BuiltinSecretRecipient) -> bool {
    a.component == b.component
        && a.profile == b.profile
        && matches!(
            (&a.role, &b.role),
            (
                BuiltinSecretRole::Authentication,
                BuiltinSecretRole::Authentication
            ) | (
                BuiltinSecretRole::SemanticPayload,
                BuiltinSecretRole::SemanticPayload
            )
        )
}
impl<A: ?Sized, S: ?Sized, C: ?Sized, E> GatedSecrets<A, S, C, E> {
    /// Recipients are selected by trusted host composition from verified fixed
    /// components/profiles, never copied from an invocation's requested recipient.
    pub fn new(
        authorization: Arc<A>,
        source: Arc<S>,
        clock: Arc<C>,
        recipients: Vec<BuiltinSecretRecipient>,
        errors: E,
    ) -> Result<Self, ErrorCode> {
        if recipients.len() > 64
            || recipients.iter().enumerate().any(|(i, value)| {
                recipients[..i]
                    .iter()
                    .any(|other| same_recipient(other, value))
            })
        {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self {
            gate: Arc::new(Gate {
                authorization,
                source,
                clock,
                recipients,
                errors,
            }),
        })
    }
}
impl<A, S, C, E> Gate<A, S, C, E>
where
    A: AuthorizationPort + ?Sized,
    S: SecretMaterialSource + ?Sized,
    C: SecretClock + ?Sized,
    E: Fn(SecretFault, &CallContext) -> PortError + Send + Sync,
{
    fn error(&self, call: &CallContext, code: ErrorCode, reason: &'static str) -> PortError {
        (self.errors)(
            SecretFault {
                code,
                reason,
                diagnostics: vec![],
            },
            call,
        )
    }
    fn lifetime(
        &self,
        call: &CallContext,
        duration: DurationMs,
        expires: Option<Instant>,
    ) -> Result<(), PortError> {
        let now = self.clock.now();
        if call.deadline.is_some_and(|deadline| now >= deadline) {
            return Err(self.error(
                call,
                ErrorCode::Unavailable,
                "The secret operation deadline has passed.",
            ));
        }
        let needed = now
            .checked_add(Duration::from_millis(duration.0))
            .ok_or_else(|| {
                self.error(
                    call,
                    ErrorCode::BudgetExceeded,
                    "The requested secret lifetime cannot be represented.",
                )
            })?;
        if expires.is_some_and(|expiry| now >= expiry || needed > expiry) {
            return Err(self.error(
                call,
                ErrorCode::Unavailable,
                "The original secret lease does not cover the required lifetime.",
            ));
        }
        Ok(())
    }
    async fn authorize(
        &self,
        call: &CallContext,
        auth: &AuthHandle,
        actor: &ActorScope,
        provider: &ArtifactRef,
        purpose: &ExecutionSecretPurpose,
        action: AuthorizationAction,
    ) -> Result<(), PortError> {
        self.lifetime(call, DurationMs(0), None)?;
        let scope = AuthorizationScope::Secret {
            provider: provider.clone(),
            purpose: purpose.clone(),
        };
        match self
            .authorization
            .revalidate(AuthorizationRecheck {
                ctx: call,
                handle: auth,
                scope: scope.clone(),
                actions: vec![action.clone()],
            })
            .await?
        {
            AuthorizationDecision::Allowed {
                snapshot, verdict, ..
            } if snapshot.actor.actor == actor.actor
                && snapshot.actor.principal == actor.principal
                && snapshot.actor.issuer == actor.issuer
                && snapshot.actor.audience == actor.audience
                && snapshot.scope == scope
                && snapshot.actions == vec![action.clone()]
                && verdict.scope == scope
                && verdict.actions == vec![action] =>
            {
                self.lifetime(call, DurationMs(0), None)
            }
            AuthorizationDecision::Denied { verdict, .. } => {
                let (code, diagnostics) = match verdict {
                    DeniedVerdict::Deny { diagnostics } => (ErrorCode::Denied, diagnostics),
                    DeniedVerdict::Unknown { diagnostics } => (ErrorCode::Unavailable, diagnostics),
                };
                Err((self.errors)(
                    SecretFault {
                        code,
                        reason: "Current authorization does not permit secret access.",
                        diagnostics,
                    },
                    call,
                ))
            }
            _ => Err(self.error(
                call,
                ErrorCode::Denied,
                "The secret authorization belongs to another actor, scope or action.",
            )),
        }
    }
}
impl<A, S, C, E> SecretProvider for GatedSecrets<A, S, C, E>
where
    A: AuthorizationPort + ?Sized + 'static,
    S: SecretMaterialSource + ?Sized + 'static,
    C: SecretClock + ?Sized + 'static,
    E: Fn(SecretFault, &CallContext) -> PortError + Send + Sync + 'static,
{
    fn resolve<'a>(
        &'a self,
        req: SecretRequest<'a>,
    ) -> PortFuture<'a, Result<Box<dyn SecretLease>, PortError>> {
        Box::pin(async move {
            if req.detachable {
                return Err(self.gate.error(
                    req.ctx,
                    ErrorCode::Unsupported,
                    "Ephemeral secret leases cannot be delegated to detached workers.",
                ));
            }
            let maximum = req
                .ctx
                .budget
                .limits
                .iter()
                .find(|(name, _)| name.as_str() == "host.secret_bytes")
                .map(|(_, n)| *n)
                .unwrap_or(0);
            let max_evidence = req
                .ctx
                .budget
                .limits
                .iter()
                .find(|(name, _)| name.as_str() == "host.secret_evidence")
                .map(|(_, n)| *n)
                .unwrap_or(0)
                .min(64);
            if maximum == 0 || max_evidence == 0 {
                return Err(self.gate.error(
                    req.ctx,
                    ErrorCode::BudgetExceeded,
                    "Secret resolution requires explicit byte and evidence budgets.",
                ));
            }
            self.gate
                .authorize(
                    req.ctx,
                    req.auth,
                    req.actor,
                    &req.provider,
                    &req.purpose,
                    AuthorizationAction::ResolveSecret,
                )
                .await?;
            let material = self
                .gate
                .source
                .resolve(&req.provider, &req.purpose, req.ctx)
                .await?;
            if material.metadata.provider != req.provider
                || material.metadata.purpose != req.purpose
                || material.metadata.expires_at.is_some() != material.expires.is_some()
                || material.metadata.recoverable
                || material.metadata.delegable
                || material.metadata.evidence.is_empty()
                || material.metadata.evidence.len() as u64 > max_evidence
                || material.bytes.as_bytes().len() as u64 > maximum
            {
                return Err(self.gate.error(req.ctx, ErrorCode::IntegrityFailed, "The resolved material does not match the original ephemeral secret request and budgets."));
            }
            self.gate
                .lifetime(req.ctx, req.required_lifetime, material.expires)?;
            Ok(Box::new(Lease {
                gate: self.gate.clone(),
                bytes: Some(material.bytes),
                metadata: material.metadata,
                expires: material.expires,
                actor: req.actor.clone(),
                continuity: material.continuity,
            }) as Box<dyn SecretLease>)
        })
    }
}
impl<A, S, C, E> SecretLease for Lease<A, S, C, E>
where
    A: AuthorizationPort + ?Sized + 'static,
    S: SecretMaterialSource + ?Sized + 'static,
    C: SecretClock + ?Sized + 'static,
    E: Fn(SecretFault, &CallContext) -> PortError + Send + Sync + 'static,
{
    fn metadata(&self) -> SecretMetadata {
        metadata(&self.metadata)
    }
    fn deliver<'a>(
        &'a mut self,
        req: SecretDeliveryRequest<'a>,
    ) -> PortFuture<'a, Result<SecretDeliveryReceipt, PortError>> {
        Box::pin(async move {
            Err(self.gate.error(
                req.ctx,
                ErrorCode::Unsupported,
                "This ephemeral provider has no verified external secret delivery channel.",
            ))
        })
    }
    fn with_builtin_consumer<'a>(
        &'a mut self,
        req: BuiltinSecretUse<'a>,
        consumer: &'a mut dyn BuiltinSecretConsumer,
    ) -> PortFuture<'a, Result<SecretUseReceipt, PortError>> {
        Box::pin(async move {
            if req.purpose != self.metadata.purpose
                || !self
                    .gate
                    .recipients
                    .iter()
                    .any(|allowed| same_recipient(allowed, &req.recipient))
                || !matches!(
                    (&self.metadata.purpose, &req.recipient.role),
                    (
                        ExecutionSecretPurpose::Authentication { .. },
                        BuiltinSecretRole::Authentication
                    ) | (
                        ExecutionSecretPurpose::Semantic { .. },
                        BuiltinSecretRole::SemanticPayload
                    )
                )
            {
                return Err(self.gate.error(
                    req.ctx,
                    ErrorCode::Denied,
                    "The secret purpose or builtin recipient is not permitted by this lease.",
                ));
            }
            self.gate
                .authorize(
                    req.ctx,
                    req.auth,
                    &self.actor,
                    &self.metadata.provider,
                    &self.metadata.purpose,
                    AuthorizationAction::DeliverSecret,
                )
                .await?;
            self.gate.lifetime(req.ctx, DurationMs(0), self.expires)?;
            if let Err(error) = self.continuity.verify(req.ctx).await {
                self.bytes = None;
                return Err(error);
            }
            let bytes = self.bytes.as_ref().ok_or_else(|| {
                self.gate.error(
                    req.ctx,
                    ErrorCode::Conflict,
                    "The original credential version is no longer admitted.",
                )
            })?;
            self.gate.lifetime(req.ctx, DurationMs(0), self.expires)?;
            // No await occurs while the consumer borrows bytes. Consumer errors
            // preserve the original source facts; no second delivery is inferred.
            consumer.accept(SecretBytesView {
                bytes: bytes.as_bytes(),
            })?;
            Ok(SecretUseReceipt {
                recipient: req.recipient,
                metadata: metadata(&self.metadata),
                evidence: self.metadata.evidence.clone(),
            })
        })
    }
    fn refresh<'a>(
        &'a mut self,
        req: SecretRefreshRequest<'a>,
    ) -> PortFuture<'a, Result<SecretMetadata, PortError>> {
        Box::pin(async move {
            self.gate
                .authorize(
                    req.ctx,
                    req.auth,
                    &self.actor,
                    &self.metadata.provider,
                    &self.metadata.purpose,
                    AuthorizationAction::ResolveSecret,
                )
                .await?;
            self.gate
                .lifetime(req.ctx, req.required_lifetime, self.expires)?;
            if let Err(error) = self.continuity.verify(req.ctx).await {
                self.bytes = None;
                return Err(error);
            }
            if self.bytes.is_none() {
                return Err(self.gate.error(
                    req.ctx,
                    ErrorCode::Conflict,
                    "The original credential version is no longer admitted.",
                ));
            }
            self.gate
                .lifetime(req.ctx, req.required_lifetime, self.expires)?;
            // Revalidate the same material; never silently extend validity or
            // replace semantic bytes under the same version/snapshot identity.
            Ok(metadata(&self.metadata))
        })
    }
    fn close(mut self: Box<Self>) -> PortFuture<'static, Result<SecretMetadata, PortError>> {
        Box::pin(async move {
            if let Some(mut bytes) = self.bytes.take() {
                bytes.erase();
            }
            Ok(metadata(&self.metadata))
        })
    }
}
