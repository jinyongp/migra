//! In-memory source fixtures, not native authentication/conformance evidence.
use super::*;
use migra_app::execution::AuthHandle;
use std::{
    future::Future,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};
fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture future must be immediately ready"),
    }
}
fn reference(tag: u8) -> ArtifactRef {
    ArtifactRef {
        kind: StandardScalars.name("migra.data".into()).unwrap(),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(
                StandardScalars
                    .name("migra/data/1/jcs-rfc8785-v1".into())
                    .unwrap(),
                DigestAlgorithm::Sha256,
                [tag; 32],
            )
            .unwrap(),
        byte_length: 1,
    }
}
fn scope(name: &str) -> AuthorizationScope {
    AuthorizationScope::Project {
        project_id: StandardScalars.identity(name.into()).unwrap(),
    }
}
fn subject() -> AuthenticatedSubject {
    AuthenticatedSubject {
        actor: StandardScalars.identity("actor/a".into()).unwrap(),
        principal: StandardScalars.identity("principal/a".into()).unwrap(),
        issuer: StandardScalars.identity("issuer/a".into()).unwrap(),
        audience: "migra".into(),
        evidence: reference(1),
    }
}
fn call() -> CallContext {
    CallContext {
        correlation_id: StandardScalars.identity("invocation/a".into()).unwrap(),
        deadline: None,
        budget: Budget {
            limits: Default::default(),
        },
    }
}
fn report(fault: AuthorizationFault, _: &CallContext) -> PortError {
    PortError {
        code: fault.code,
        diagnostics: fault.diagnostics,
        retry: Retry::Never,
        phase: Phase::BeforeDispatch,
    }
}
#[derive(Default)]
struct Source {
    revoked: AtomicBool,
    unknown: AtomicBool,
    changed_scope: AtomicBool,
    missing_identity_evidence: AtomicBool,
    calls: AtomicUsize,
    observed: Mutex<Vec<AuthorizationSnapshot>>,
}
impl AuthorizationEvidenceVerifier for Source {
    fn verify(&self, snapshot: &AuthorizationSnapshot) -> Result<(), Diagnostics> {
        if self.observed.lock().unwrap().last() == Some(snapshot) {
            Ok(())
        } else {
            Err(vec![])
        }
    }
}
impl AuthorizationSource for Source {
    fn authenticate_current<'a>(
        &'a self,
        _: &'a CallContext,
    ) -> PortFuture<'a, Result<AuthenticatedSubject, PortError>> {
        Box::pin(async { Ok(subject()) })
    }
    fn snapshot<'a>(
        &'a self,
        _: &'a CallContext,
        identity: &'a AuthenticatedSubject,
        requested_scope: AuthorizationScope,
        actions: Vec<AuthorizationAction>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let evaluated_at = StandardScalars
                .timestamp("2026-11-04T00:00:00Z".into())
                .unwrap();
            let stamp = ObservationStamp {
                observed_at: evaluated_at.clone(),
                evidence: if self.missing_identity_evidence.load(Ordering::Relaxed) {
                    vec![reference(2)]
                } else {
                    vec![identity.evidence.clone(), reference(2)]
                },
            };
            let snapshot = AuthorizationSnapshot {
                actor: ActorScope {
                    actor: identity.actor.clone(),
                    principal: identity.principal.clone(),
                    issuer: identity.issuer.clone(),
                    audience: identity.audience.clone(),
                    policy: reference(2),
                    policy_revision: StandardScalars.revision("policy-1".into()).unwrap(),
                },
                scope: if self.changed_scope.load(Ordering::Relaxed) {
                    scope("project/other")
                } else {
                    requested_scope
                },
                actions,
                rules: vec![AuthorizationRule {
                    effect: RuleEffect::Permit,
                    principal: identity.principal.clone(),
                    actions: vec![AuthorizationAction::Read, AuthorizationAction::Dispatch],
                    scope: scope("project/a"),
                    valid_from: None,
                    valid_until: None,
                }],
                trust: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation: if self.revoked.load(Ordering::Relaxed) {
                    CheckResult::Unsatisfied {
                        stamp: stamp.clone(),
                        diagnostics: vec![],
                    }
                } else if self.unknown.load(Ordering::Relaxed) {
                    CheckResult::Unknown {
                        stamp: stamp.clone(),
                        diagnostics: vec![],
                    }
                } else {
                    CheckResult::Satisfied {
                        stamp: stamp.clone(),
                    }
                },
                revocation_revision: StandardScalars.revision("revocation-1".into()).unwrap(),
                evaluated_at,
                source_policy: reference(2),
                stamp,
            };
            self.observed.lock().unwrap().push(snapshot.clone());
            Ok(snapshot)
        })
    }
}
type Engine = PolicyAuthorization<Source, fn(AuthorizationFault, &CallContext) -> PortError>;
fn engine(source: Arc<Source>) -> Engine {
    PolicyAuthorization::new(
        source,
        AuthorizationLimits {
            max_rules: 8,
            max_actions: 8,
            max_evidence: 8,
        },
        report,
    )
}
fn permit(engine: &Engine, call: &CallContext) -> AuthHandle {
    let identity = ready(engine.authenticate_current(call)).unwrap();
    let result = ready(engine.authorize(AuthorizationQuery {
        ctx: call,
        identity: &identity,
        scope: scope("project/a"),
        actions: vec![AuthorizationAction::Read],
    }))
    .unwrap();
    let AuthorizationDecision::Allowed { handle, .. } = result else {
        panic!("expected initial permit")
    };
    handle
}
fn error_code(result: Result<AuthorizationDecision, PortError>) -> ErrorCode {
    match result {
        Err(error) => error.code,
        Ok(_) => panic!("expected rejection"),
    }
}
#[test]
fn caller_labels_and_other_provider_instances_fail_before_policy_lookup() {
    let source = Arc::new(Source::default());
    let owner = engine(Arc::clone(&source));
    let other = engine(Arc::clone(&source));
    let call = call();
    let fake = HandleIssuer::create().issue_identity("principal/a".to_owned());
    assert_eq!(
        error_code(ready(owner.authorize(AuthorizationQuery {
            ctx: &call,
            identity: &fake,
            scope: scope("project/a"),
            actions: vec![AuthorizationAction::Read]
        }))),
        ErrorCode::Denied
    );
    let identity = ready(other.authenticate_current(&call)).unwrap();
    assert_eq!(
        error_code(ready(owner.authorize(AuthorizationQuery {
            ctx: &call,
            identity: &identity,
            scope: scope("project/a"),
            actions: vec![AuthorizationAction::Read]
        }))),
        ErrorCode::Denied
    );
    assert_eq!(source.calls.load(Ordering::Relaxed), 0);
}
#[test]
fn revalidation_never_expands_scope_or_originally_granted_actions() {
    let source = Arc::new(Source::default());
    let engine = engine(Arc::clone(&source));
    let call = call();
    let handle = permit(&engine, &call);
    let previous = source.calls.load(Ordering::Relaxed);
    for (requested_scope, actions) in [
        (scope("project/other"), vec![AuthorizationAction::Read]),
        (scope("project/a"), vec![AuthorizationAction::Dispatch]),
    ] {
        assert_eq!(
            error_code(ready(engine.revalidate(AuthorizationRecheck {
                ctx: &call,
                handle: &handle,
                scope: requested_scope,
                actions
            }))),
            ErrorCode::Denied
        );
    }
    assert_eq!(source.calls.load(Ordering::Relaxed), previous);
}
#[test]
fn an_old_permit_is_reobserved_and_cannot_survive_current_revocation() {
    let source = Arc::new(Source::default());
    let engine = engine(Arc::clone(&source));
    let call = call();
    let handle = permit(&engine, &call);
    source.revoked.store(true, Ordering::Relaxed);
    let result = ready(engine.revalidate(AuthorizationRecheck {
        ctx: &call,
        handle: &handle,
        scope: scope("project/a"),
        actions: vec![AuthorizationAction::Read],
    }))
    .unwrap();
    assert!(matches!(
        result,
        AuthorizationDecision::Denied {
            verdict: DeniedVerdict::Deny { .. },
            ..
        }
    ));
    assert_eq!(source.calls.load(Ordering::Relaxed), 2);
}
#[test]
fn uncertain_current_evidence_remains_unknown_instead_of_renewing_a_permit() {
    let source = Arc::new(Source::default());
    let engine = engine(Arc::clone(&source));
    let call = call();
    let handle = permit(&engine, &call);
    source.unknown.store(true, Ordering::Relaxed);
    let result = ready(engine.revalidate(AuthorizationRecheck {
        ctx: &call,
        handle: &handle,
        scope: scope("project/a"),
        actions: vec![AuthorizationAction::Read],
    }))
    .unwrap();
    assert!(matches!(
        result,
        AuthorizationDecision::Denied {
            verdict: DeniedVerdict::Unknown { .. },
            ..
        }
    ));
}
#[test]
fn source_cannot_change_requested_scope_or_drop_authenticated_identity_provenance() {
    for missing_proof in [false, true] {
        let source = Arc::new(Source::default());
        let engine = engine(Arc::clone(&source));
        let call = call();
        let identity = ready(engine.authenticate_current(&call)).unwrap();
        if missing_proof {
            source
                .missing_identity_evidence
                .store(true, Ordering::Relaxed);
        } else {
            source.changed_scope.store(true, Ordering::Relaxed);
        }
        assert_eq!(
            error_code(ready(engine.authorize(AuthorizationQuery {
                ctx: &call,
                identity: &identity,
                scope: scope("project/a"),
                actions: vec![AuthorizationAction::Read]
            }))),
            ErrorCode::IntegrityFailed
        );
    }
}
