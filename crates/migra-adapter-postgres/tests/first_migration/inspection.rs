use super::Fixture;
use migra_adapter_postgres::{
    crypto::builtin_provider,
    driver::{DriverLimits, Endpoint, QueryLimits, QueryValue, ServerRequirement, TlsTrust},
    inspection::{
        InspectionFailure, InspectionRegistration, PostgresInspector, RegisteredScope,
        credential_purpose,
    },
    record_codec::PostgresRecordCodec,
};
use migra_app::{
    execution::*,
    foundation::{CallContext, PortError, PortFuture},
};
use migra_contracts::{self as w, commands::CodecLimits};
use std::{
    net::{Ipv4Addr, SocketAddrV4, TcpListener},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

fn name(value: &str) -> Name {
    StandardScalars.name(value.into()).unwrap()
}
fn id<T>(value: &str) -> Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn artifact(value: &str) -> ArtifactRef {
    w::raw_core::artifact(&w::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: w::codec::domain_digest("migra/data/1/jcs-rfc8785-v1", value.as_bytes()).unwrap(),
        byte_length: w::UInt64Decimal(value.len().to_string()),
    })
    .unwrap()
}
fn stamp() -> ObservationStamp {
    ObservationStamp {
        observed_at: StandardScalars
            .timestamp("2026-12-03T00:00:00Z".into())
            .unwrap(),
        evidence: vec![],
    }
}
fn issue(failure: InspectionFailure, _: &CallContext) -> PortError {
    PortError {
        code: failure.code(),
        diagnostics: vec![],
        retry: Retry::Never,
        phase: Phase::Observation,
    }
}
fn denied() -> PortError {
    PortError {
        code: ErrorCode::Denied,
        diagnostics: vec![],
        retry: Retry::Never,
        phase: Phase::Observation,
    }
}
struct TestAuthority {
    issuer: HandleIssuer,
    actor: ActorScope,
}
impl AuthorizationPort for TestAuthority {
    fn snapshot<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        Box::pin(async { Err(denied()) })
    }
    fn authorize<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        Box::pin(async { Err(denied()) })
    }
    fn revalidate<'a>(
        &'a self,
        request: AuthorizationRecheck<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        Box::pin(async move {
            if self.issuer.authorization_payload::<bool>(request.handle) != Some(&true)
                || !matches!(&request.scope, AuthorizationScope::Connection { .. })
                || request.actions != [AuthorizationAction::Observe]
            {
                return Err(denied());
            }
            let stamp = stamp();
            let snapshot = AuthorizationSnapshot {
                actor: self.actor.clone(),
                scope: request.scope.clone(),
                actions: request.actions.clone(),
                rules: vec![],
                trust: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation_revision: StandardScalars.revision("revocation".into()).unwrap(),
                source_policy: self.actor.policy.clone(),
                evaluated_at: stamp.observed_at.clone(),
                stamp,
            };
            Ok(AuthorizationDecision::Allowed {
                handle: self.issuer.issue_authorization(true),
                snapshot: Box::new(snapshot),
                verdict: Box::new(PermitVerdict {
                    scope: request.scope,
                    actions: request.actions,
                }),
            })
        })
    }
}

struct FixtureLease {
    provider: ArtifactRef,
    purpose: SecretPurpose,
    password: Zeroizing<Vec<u8>>,
    closed: Arc<AtomicUsize>,
}
impl SecretLease for FixtureLease {
    fn metadata(&self) -> SecretMetadata {
        SecretMetadata {
            provider: self.provider.clone(),
            purpose: self.purpose.clone(),
            expires_at: None,
            recoverable: false,
            delegable: false,
            evidence: vec![],
        }
    }
    fn deliver<'a>(
        &'a mut self,
        _: SecretDeliveryRequest<'a>,
    ) -> PortFuture<'a, Result<SecretDeliveryReceipt, PortError>> {
        Box::pin(async { Err(denied()) })
    }
    fn with_builtin_consumer<'a>(
        &'a mut self,
        request: BuiltinSecretUse<'a>,
        consumer: &'a mut dyn BuiltinSecretConsumer,
    ) -> PortFuture<'a, Result<SecretUseReceipt, PortError>> {
        Box::pin(async move {
            if request.purpose != self.purpose
                || !matches!(&request.recipient.role, BuiltinSecretRole::Authentication)
            {
                return Err(denied());
            }
            consumer.accept(SecretBytesView {
                bytes: &self.password,
            })?;
            Ok(SecretUseReceipt {
                recipient: request.recipient,
                metadata: self.metadata(),
                evidence: vec![],
            })
        })
    }
    fn refresh<'a>(
        &'a mut self,
        _: SecretRefreshRequest<'a>,
    ) -> PortFuture<'a, Result<SecretMetadata, PortError>> {
        Box::pin(async move { Ok(self.metadata()) })
    }
    fn close(self: Box<Self>) -> PortFuture<'static, Result<SecretMetadata, PortError>> {
        Box::pin(async move {
            self.closed.fetch_add(1, Ordering::Relaxed);
            Ok(self.metadata())
        })
    }
}

fn target() -> InspectionTarget {
    InspectionTarget {
        registered_target_id: id("fixture-target"),
        binding: artifact("binding"),
        binding_revision: StandardScalars.revision("binding:1".into()).unwrap(),
        profile: RuntimeProfileRef {
            adapter_id: id("migra.postgres"),
            descriptor: artifact("descriptor"),
            profile_id: id("pg18-test"),
            runtime_manifest: artifact("runtime"),
        },
        expected_identity: None,
        requested_scope: Some(artifact("scope")),
    }
}

fn registration(fixture: &Fixture, target: &InspectionTarget) -> InspectionRegistration {
    InspectionRegistration {
        target_id: target.registered_target_id.clone(),
        binding: target.binding.clone(),
        binding_revision: target.binding_revision.clone(),
        profile: target.profile.clone(),
        component: artifact("component"),
        credential_provider: artifact("credentials"),
        endpoint: Endpoint {
            address: Ipv4Addr::LOCALHOST.into(),
            port: fixture.port,
            server_name: "localhost".into(),
            database: "migra_fixture".into(),
            user: "migra_fixture".into(),
            application_name: "migra isolated inspection test".into(),
            connect_timeout: Duration::from_secs(3),
        },
        trust: TlsTrust::new(
            vec![std::fs::read(fixture.files.join("ca.der")).expect("fixture certificate")],
            builtin_provider(),
        )
        .unwrap(),
        server: ServerRequirement {
            major: 18,
            minimum_version_num: 180000,
        },
        limits: DriverLimits {
            statement_bytes: 16 * 1024,
            parameters: 32,
            columns: 16,
            response_frame_bytes: 1024 * 1024,
            response_bytes: 8 * 1024 * 1024,
        },
        scope: Some(RegisteredScope {
            reference: target.requested_scope.clone().unwrap(),
            schemas: vec!["public".into()],
        }),
    }
}

#[test]
#[ignore = "devtools run test:postgres-inspection provisions an isolated TLS database"]
fn observe_explicit_targets_without_creating_authority() {
    let address = std::env::var("MIGRA_PG_FIXTURE_ADDRESS")
        .unwrap()
        .parse::<SocketAddrV4>()
        .unwrap();
    assert_eq!(*address.ip(), Ipv4Addr::LOCALHOST);
    let files = PathBuf::from(std::env::var_os("MIGRA_PG_FIXTURE_FILES").unwrap());
    let fixture = Fixture {
        port: address.port(),
        files,
    };
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let authority = TestAuthority {
            issuer: HandleIssuer::create(),
            actor: ActorScope {
                actor: id("actor"), principal: id("principal"), issuer: id("issuer"), audience: "fixture".into(),
                policy: artifact("policy"), policy_revision: StandardScalars.revision("policy:1".into()).unwrap(),
            },
        };
        let auth = authority.issuer.issue_authorization(true);
        let codec = PostgresRecordCodec::new(
            name("fixture/meaning"), name("fixture/reservation"), name("fixture/unit"),
            CodecLimits { max_bytes: w::UInt64Decimal("1048576".into()), max_depth: 64, max_items: w::UInt64Decimal("10000".into()) },
        ).unwrap();
        let call = CallContext {
            correlation_id: id("invocation"), deadline: Some(Instant::now() + Duration::from_secs(20)),
            budget: ResourceBudget { limits: Default::default() },
        };
        let clock = |_: &CallContext| Ok(stamp().observed_at);
        let closed = Arc::new(AtomicUsize::new(0));
        let request = |target: InspectionTarget, include_scope| InspectRequest {
            ctx: &call, auth: &auth, actor: &authority.actor,
            credential: Some(Box::new(FixtureLease {
                provider: artifact("credentials"), purpose: credential_purpose(&authority.actor, &target),
                password: Zeroizing::new(std::fs::read(fixture.files.join("password")).unwrap()),
                closed: closed.clone(),
            })),
            target, include_scope, requested_facts: vec![name("unimplemented-inventory")],
        };
        let target = target();
        let observer = PostgresInspector::new(registration(&fixture, &target), &authority, &codec, &clock, &issue).unwrap();
        let first = observer.inspect(request(target.clone(), true)).await.unwrap();
        assert!(matches!(first.scope, CheckResult::Satisfied { .. }));
        assert!(matches!(first.profile_eligibility, CheckResult::Satisfied { .. }));
        assert!(matches!(first.identity, CheckResult::NotChecked { .. }));
        assert_eq!(first.coverage.unsupported, [name("unimplemented-inventory")]);
        let IdentityObservation::Observed { value: physical, .. } = first.actual_identity else { panic!("expected live identity"); };
        assert!(matches!(physical.as_ref(), ObservedTargetIdentity::Database {
            authority_presence: AuthorityPresence::Absent, target_incarnation: None, ..
        }));

        let mut again = target.clone();
        again.expected_identity = Some(*physical.clone());
        let second = observer.inspect(request(again, false)).await.unwrap();
        assert!(matches!(second.identity, CheckResult::Satisfied { .. }));
        assert!(matches!(second.scope, CheckResult::NotChecked { .. }));

        let mut wrong = target.clone();
        wrong.expected_identity = Some(ObservedTargetIdentity::Database {
            physical_target_id: id("other-database"), target_incarnation: None,
            authority_presence: AuthorityPresence::Absent,
        });
        let mismatch = observer.inspect(request(wrong.clone(), false)).await.unwrap();
        assert_eq!(mismatch.target, wrong);
        assert!(matches!(mismatch.identity, CheckResult::Unsatisfied { .. }));
        assert!(matches!(mismatch.actual_identity, IdentityObservation::Observed { value, .. } if value == physical));

        let mut wrong_major = registration(&fixture, &target);
        wrong_major.server = ServerRequirement { major: 17, minimum_version_num: 170000 };
        let wrong_major = PostgresInspector::new(wrong_major, &authority, &codec, &clock, &issue).unwrap();
        let result = wrong_major.inspect(request(target.clone(), false)).await.unwrap();
        assert!(matches!(result.profile_eligibility, CheckResult::Unsatisfied { .. }));
        assert!(matches!(result.actual_identity, IdentityObservation::NotChecked { .. }));
        let mut wrong_profile = target.clone();
        wrong_profile.profile.profile_id = id("different-runtime");
        assert!(matches!(observer.inspect(request(wrong_profile, false)).await, Err(error) if error.code == ErrorCode::Unsupported));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut unavailable = registration(&fixture, &target);
        unavailable.endpoint.port = listener.local_addr().unwrap().port();
        unavailable.endpoint.connect_timeout = Duration::from_millis(300);
        let unavailable = PostgresInspector::new(unavailable, &authority, &codec, &clock, &issue).unwrap();
        assert!(matches!(unavailable.inspect(request(target, false)).await, Err(error) if error.code == ErrorCode::Unavailable));
        assert_eq!(closed.load(Ordering::Relaxed), 6);

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut session = fixture.connect(deadline).await;
        let query = session.prepare("SELECT pg_catalog.to_regnamespace('_migra') IS NULL", &[], deadline).await.unwrap();
        let rows = session.query(&query, &[], QueryLimits { rows: 1, cell_bytes: 8, total_bytes: 256 }, deadline).await.unwrap();
        assert!(matches!(rows.rows(), [row] if matches!(row.as_slice(), [QueryValue::Boolean(true)])));
    });
}
