//! Fixed trusted-port fixtures; no native secret source or cryptographic claims.
use super::*;
use std::{
    future::Future,
    sync::Mutex,
    sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        _ => panic!("fixture pending"),
    }
}
fn reference() -> ArtifactRef {
    ArtifactRef {
        kind: StandardScalars.name("migra.data".into()).unwrap(),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(
                StandardScalars
                    .name("migra/data/1/jcs-rfc8785-v1".into())
                    .unwrap(),
                DigestAlgorithm::Sha256,
                [0; 32],
            )
            .unwrap(),
        byte_length: 1,
    }
}
fn actor() -> ActorScope {
    ActorScope {
        actor: StandardScalars.identity("actor".into()).unwrap(),
        principal: StandardScalars.identity("principal".into()).unwrap(),
        issuer: StandardScalars.identity("issuer".into()).unwrap(),
        audience: "migra".into(),
        policy: reference(),
        policy_revision: StandardScalars.revision("policy".into()).unwrap(),
    }
}
fn purpose() -> ExecutionSecretPurpose {
    ExecutionSecretPurpose::Semantic {
        slot: StandardScalars.name("value".into()).unwrap(),
        provider_version: "fixed".into(),
        protected_snapshot: Some(reference()),
    }
}
fn recipient() -> BuiltinSecretRecipient {
    BuiltinSecretRecipient {
        component: reference(),
        profile: RuntimeProfileRef {
            adapter_id: StandardScalars.identity("adapter".into()).unwrap(),
            descriptor: reference(),
            profile_id: StandardScalars.identity("profile".into()).unwrap(),
            runtime_manifest: reference(),
        },
        role: BuiltinSecretRole::SemanticPayload,
    }
}
fn call() -> CallContext {
    CallContext {
        correlation_id: StandardScalars.identity("invocation".into()).unwrap(),
        deadline: None,
        budget: Budget {
            limits: [
                (
                    StandardScalars.name("host.secret_bytes".into()).unwrap(),
                    64,
                ),
                (
                    StandardScalars.name("host.secret_evidence".into()).unwrap(),
                    4,
                ),
            ]
            .into(),
        },
    }
}
fn report(fault: SecretFault, _: &CallContext) -> PortError {
    PortError {
        code: fault.code,
        diagnostics: fault.diagnostics,
        retry: Retry::Never,
        phase: Phase::BeforeDispatch,
    }
}
struct Authorization {
    issuer: HandleIssuer,
    mode: AtomicU8,
}
impl AuthorizationPort for Authorization {
    fn snapshot<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        Box::pin(async { panic!("not used") })
    }
    fn authorize<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        Box::pin(async { panic!("not used") })
    }
    fn revalidate<'a>(
        &'a self,
        req: AuthorizationRecheck<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        Box::pin(async move {
            let mode = self.mode.load(Ordering::SeqCst);
            let stamp = ObservationStamp {
                observed_at: StandardScalars
                    .timestamp("2026-11-04T00:00:00Z".into())
                    .unwrap(),
                evidence: vec![reference()],
            };
            let snapshot = Box::new(AuthorizationSnapshot {
                actor: actor(),
                scope: req.scope.clone(),
                actions: req.actions.clone(),
                rules: vec![],
                trust: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation_revision: StandardScalars.revision("revocation".into()).unwrap(),
                evaluated_at: stamp.observed_at.clone(),
                source_policy: reference(),
                stamp,
            });
            if mode != 0
                || self
                    .issuer
                    .authorization_payload::<()>(req.handle)
                    .is_none()
            {
                Ok(AuthorizationDecision::Denied {
                    snapshot,
                    verdict: if mode == 2 {
                        DeniedVerdict::Unknown {
                            diagnostics: vec![],
                        }
                    } else {
                        DeniedVerdict::Deny {
                            diagnostics: vec![],
                        }
                    },
                })
            } else {
                Ok(AuthorizationDecision::Allowed {
                    handle: self.issuer.issue_authorization(()),
                    snapshot,
                    verdict: Box::new(PermitVerdict {
                        scope: req.scope,
                        actions: req.actions,
                    }),
                })
            }
        })
    }
}
struct Source {
    reads: AtomicUsize,
    expires: Mutex<Option<Instant>>,
    current: Arc<AtomicBool>,
}
struct FixedVersion(Arc<AtomicBool>);
impl SecretContinuity for FixedVersion {
    fn verify<'a>(&'a self, call: &'a CallContext) -> PortFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            if self.0.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err(report(
                    SecretFault {
                        code: ErrorCode::Conflict,
                        reason: "fixture credential version changed",
                        diagnostics: vec![],
                    },
                    call,
                ))
            }
        })
    }
}
impl SecretMaterialSource for Source {
    fn resolve<'a>(
        &'a self,
        _: &'a ArtifactRef,
        _: &'a ExecutionSecretPurpose,
        _: &'a CallContext,
    ) -> PortFuture<'a, Result<SecretMaterial, PortError>> {
        Box::pin(async move {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let expires = *self.expires.lock().unwrap();
            Ok(SecretMaterial {
                bytes: ProtectedBytes::new(b"fixture-value".to_vec(), 64).unwrap(),
                metadata: SecretMetadata {
                    provider: reference(),
                    purpose: purpose(),
                    expires_at: expires.map(|_| {
                        StandardScalars
                            .timestamp("2026-11-04T00:05:00Z".into())
                            .unwrap()
                    }),
                    recoverable: false,
                    delegable: false,
                    evidence: vec![reference()],
                },
                expires,
                continuity: Box::new(FixedVersion(Arc::clone(&self.current))),
            })
        })
    }
}
struct Clock(Mutex<Instant>);
impl SecretClock for Clock {
    fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }
}
type Provider =
    GatedSecrets<Authorization, Source, Clock, fn(SecretFault, &CallContext) -> PortError>;
fn fixture() -> (Provider, Arc<Authorization>, Arc<Source>, AuthHandle) {
    let authorization = Arc::new(Authorization {
        issuer: HandleIssuer::create(),
        mode: AtomicU8::new(0),
    });
    let handle = authorization.issuer.issue_authorization(());
    let source = Arc::new(Source {
        reads: AtomicUsize::new(0),
        expires: Mutex::new(None),
        current: Arc::new(AtomicBool::new(true)),
    });
    let publisher: fn(SecretFault, &CallContext) -> PortError = report;
    (
        GatedSecrets::new(
            authorization.clone(),
            source.clone(),
            Arc::new(Clock(Mutex::new(Instant::now()))),
            vec![recipient()],
            publisher,
        )
        .unwrap(),
        authorization,
        source,
        handle,
    )
}
fn error<T>(result: Result<T, PortError>) -> ErrorCode {
    match result {
        Err(e) => e.code,
        Ok(_) => panic!("expected error"),
    }
}
fn resolve<'a>(
    provider: &'a Provider,
    call: &'a CallContext,
    auth: &'a AuthHandle,
    actor: &'a ActorScope,
) -> PortFuture<'a, Result<Box<dyn SecretLease>, PortError>> {
    provider.resolve(SecretRequest {
        ctx: call,
        auth,
        actor,
        provider: reference(),
        purpose: purpose(),
        required_lifetime: DurationMs(0),
        detachable: false,
    })
}
#[derive(Default)]
struct Consumer(Vec<u8>);
impl BuiltinSecretConsumer for Consumer {
    fn accept(&mut self, value: SecretBytesView<'_>) -> Result<(), PortError> {
        self.0.extend_from_slice(value.bytes);
        Ok(())
    }
}
#[test]
fn foreign_authorization_and_missing_budget_fail_before_secret_source_reads() {
    let (provider, _, source, _) = fixture();
    let auth = HandleIssuer::create().issue_authorization(());
    let mut call = call();
    assert_eq!(
        error(ready(resolve(&provider, &call, &auth, &actor()))),
        ErrorCode::Denied
    );
    call.budget.limits.clear();
    assert_eq!(
        error(ready(resolve(&provider, &call, &auth, &actor()))),
        ErrorCode::BudgetExceeded
    );
    assert_eq!(source.reads.load(Ordering::SeqCst), 0);
}
#[test]
fn current_revocation_or_unknown_policy_blocks_an_already_resolved_lease() {
    let (provider, authorization, _, auth) = fixture();
    let call = call();
    let actor = actor();
    let mut lease = ready(resolve(&provider, &call, &auth, &actor)).unwrap();
    let mut consumer = Consumer::default();
    for (mode, code) in [(1, ErrorCode::Denied), (2, ErrorCode::Unavailable)] {
        authorization.mode.store(mode, Ordering::SeqCst);
        assert_eq!(
            error(ready(lease.with_builtin_consumer(
                BuiltinSecretUse {
                    ctx: &call,
                    auth: &auth,
                    recipient: recipient(),
                    purpose: purpose()
                },
                &mut consumer
            ))),
            code
        );
    }
    assert!(consumer.0.is_empty());
    ready(lease.close()).unwrap();
}
#[test]
fn exact_builtin_recipient_gets_only_a_synchronous_borrow_after_current_authorization() {
    let (provider, _, source, auth) = fixture();
    let call = call();
    let actor = actor();
    let mut lease = ready(resolve(&provider, &call, &auth, &actor)).unwrap();
    let mut consumer = Consumer::default();
    let mut wrong = recipient();
    wrong.profile.profile_id = StandardScalars.identity("another-profile".into()).unwrap();
    assert_eq!(
        error(ready(lease.with_builtin_consumer(
            BuiltinSecretUse {
                ctx: &call,
                auth: &auth,
                recipient: wrong,
                purpose: purpose()
            },
            &mut consumer
        ))),
        ErrorCode::Denied
    );
    assert!(consumer.0.is_empty());
    ready(lease.with_builtin_consumer(
        BuiltinSecretUse {
            ctx: &call,
            auth: &auth,
            recipient: recipient(),
            purpose: purpose(),
        },
        &mut consumer,
    ))
    .unwrap();
    assert_eq!(consumer.0, b"fixture-value");
    ready(lease.refresh(SecretRefreshRequest {
        ctx: &call,
        auth: &auth,
        required_lifetime: DurationMs(1000),
    }))
    .unwrap();
    assert_eq!(source.reads.load(Ordering::SeqCst), 1);
    ready(lease.close()).unwrap();
}

#[test]
fn credential_version_change_invalidates_the_original_lease_without_reresolution() {
    let (provider, _, source, auth) = fixture();
    let call = call();
    let actor = actor();
    let mut lease = ready(resolve(&provider, &call, &auth, &actor)).unwrap();
    source.current.store(false, Ordering::Release);
    assert_eq!(
        error(ready(lease.refresh(SecretRefreshRequest {
            ctx: &call,
            auth: &auth,
            required_lifetime: DurationMs(0),
        }))),
        ErrorCode::Conflict
    );
    source.current.store(true, Ordering::Release);
    let mut consumer = Consumer::default();
    let delivery = BuiltinSecretUse {
        ctx: &call,
        auth: &auth,
        recipient: recipient(),
        purpose: purpose(),
    };
    assert_eq!(
        error(ready(lease.with_builtin_consumer(delivery, &mut consumer))),
        ErrorCode::Conflict
    );
    assert!(consumer.0.is_empty());
    assert_eq!(source.reads.load(Ordering::SeqCst), 1);
    ready(lease.close()).unwrap();
}

#[test]
fn original_expiry_cannot_be_extended_by_refresh_and_blocks_later_delivery() {
    let (provider, _, source, auth) = fixture();
    let call = call();
    let actor = actor();
    let expiry = provider.gate.clock.now() + Duration::from_secs(5);
    *source.expires.lock().unwrap() = Some(expiry);
    let mut lease = ready(resolve(&provider, &call, &auth, &actor)).unwrap();
    assert_eq!(
        error(ready(lease.refresh(SecretRefreshRequest {
            ctx: &call,
            auth: &auth,
            required_lifetime: DurationMs(5001)
        }))),
        ErrorCode::Unavailable
    );
    *provider.gate.clock.0.lock().unwrap() = expiry;
    let mut consumer = Consumer::default();
    assert_eq!(
        error(ready(lease.with_builtin_consumer(
            BuiltinSecretUse {
                ctx: &call,
                auth: &auth,
                recipient: recipient(),
                purpose: purpose()
            },
            &mut consumer
        ))),
        ErrorCode::Unavailable
    );
    assert!(consumer.0.is_empty());
    assert_eq!(source.reads.load(Ordering::SeqCst), 1);
    ready(lease.close()).unwrap();
}

#[test]
fn ephemeral_leases_reject_detached_resolution_before_accessing_protected_source() {
    let (provider, _, source, auth) = fixture();
    let call = call();
    let actor = actor();
    assert_eq!(
        error(ready(provider.resolve(SecretRequest {
            ctx: &call,
            auth: &auth,
            actor: &actor,
            provider: reference(),
            purpose: purpose(),
            required_lifetime: DurationMs(0),
            detachable: true
        }))),
        ErrorCode::Unsupported
    );
    assert_eq!(source.reads.load(Ordering::SeqCst), 0);
}

#[test]
fn current_policy_can_change_but_authenticated_secret_recipient_identity_cannot() {
    let (provider, _, source, auth) = fixture();
    let call = call();
    let mut identity = actor();
    identity.policy_revision = StandardScalars
        .revision("previous-policy-revision".into())
        .unwrap();
    let lease = ready(resolve(&provider, &call, &auth, &identity)).unwrap();
    ready(lease.close()).unwrap();
    identity.principal = StandardScalars.identity("other-principal".into()).unwrap();
    assert_eq!(
        error(ready(resolve(&provider, &call, &auth, &identity))),
        ErrorCode::Denied
    );
    assert_eq!(source.reads.load(Ordering::SeqCst), 1);
}
