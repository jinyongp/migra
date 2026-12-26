use super::{Fixture, digest};
use migra_adapter_postgres::{
    crypto::builtin_provider,
    driver::{
        DriverFailureCode, DriverLimits, Endpoint, Protection, QueryLimits, QueryValue,
        ServerRequirement, TlsTrust,
    },
    guard::DatabaseGuard,
    inspection::{
        BootstrapPreparation, InspectionFailure, InspectionRegistration, PostgresBootstrapper,
        PostgresInspector, RegisteredScope, SchemaCapture, bootstrap_credential_purpose,
        credential_purpose,
    },
    ledger::{
        AuthorityIdentity, BootstrapMode, LedgerMutation, LedgerPreparation, LedgerRecordKey,
        LedgerWriteOutcome, ScopedLedgerTarget,
    },
    payload::{PayloadClass, PayloadCodec},
    record_codec::PostgresRecordCodec,
};
use migra_app::{
    execution::*,
    foundation::{CallContext, PortError, PortFuture},
};
use migra_contracts::{
    self as w,
    commands::{CodecError, CodecLimits},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
};
use std::{
    net::{Ipv4Addr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[path = "adoption.rs"]
mod adoption;

#[path = "sql_files.rs"]
mod sql_files;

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
    bootstrap: Option<BootstrapBinding>,
    bootstrap_checks: AtomicUsize,
    deny_at: AtomicUsize,
}
impl TestAuthority {
    fn new(bootstrap: Option<BootstrapBinding>) -> Self {
        Self {
            issuer: HandleIssuer::create(),
            actor: ActorScope {
                actor: id("actor"),
                principal: id("principal"),
                issuer: id("issuer"),
                audience: "fixture".into(),
                policy: artifact("policy"),
                policy_revision: StandardScalars.revision("policy:1".into()).unwrap(),
            },
            bootstrap,
            bootstrap_checks: AtomicUsize::new(0),
            deny_at: AtomicUsize::new(usize::MAX),
        }
    }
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
            if self.issuer.authorization_payload::<bool>(request.handle) != Some(&true) {
                return Err(denied());
            }
            match (&request.scope, request.actions.as_slice()) {
                (AuthorizationScope::Connection { .. }, [AuthorizationAction::Observe]) => {}
                (
                    AuthorizationScope::Bootstrap { binding },
                    [AuthorizationAction::InitializeAuthority],
                ) if self.bootstrap.as_ref() == Some(binding.as_ref()) => {
                    let check = self.bootstrap_checks.fetch_add(1, Ordering::Relaxed) + 1;
                    if check == self.deny_at.load(Ordering::Relaxed) {
                        return Err(denied());
                    }
                }
                _ => return Err(denied()),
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
    issuer: Arc<HandleIssuer>,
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
                || self
                    .issuer
                    .authorization_payload::<()>(request.auth)
                    .is_none()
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
            profile_id: id("postgres-fixture-profile"),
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
        protection: Protection::Tls(
            TlsTrust::new(
                vec![std::fs::read(fixture.files.join("ca.der")).expect("fixture certificate")],
                builtin_provider(),
            )
            .unwrap(),
        ),
        server: fixture.server(),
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
            authority_context: None,
            absent_relations: vec![],
            ledgers: vec![],
        }),
        may_initialize: false,
    }
}

fn limits() -> CodecLimits {
    CodecLimits {
        max_bytes: w::UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: w::UInt64Decimal("10000".into()),
    }
}

fn record_codec() -> PostgresRecordCodec {
    PostgresRecordCodec::new(
        name("fixture/meaning"),
        name("fixture/reservation"),
        name("fixture/unit"),
        limits(),
    )
    .unwrap()
}

#[test]
#[ignore = "devtools run test:postgres-inspection provisions an isolated TLS database"]
fn observe_explicit_targets_without_creating_authority() {
    let fixture = Fixture::from_runner();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let authority = TestAuthority::new(None);
        let auth = authority.issuer.issue_authorization(true);
        let secret_issuer = Arc::new(HandleIssuer::create());
        let secret_auth = secret_issuer.issue_authorization(());
        let codec = record_codec();
        let call = CallContext {
            correlation_id: id("invocation"), deadline: Some(Instant::now() + Duration::from_secs(20)),
            budget: ResourceBudget { limits: Default::default() },
        };
        let clock = |_: &CallContext| Ok(stamp().observed_at);
        let closed = Arc::new(AtomicUsize::new(0));
        let request = |target: InspectionTarget, include_scope| InspectRequest {
            ctx: &call, auth: &auth, actor: &authority.actor,
            credential: Some(CredentialLease { auth: &secret_auth, lease: Box::new(FixtureLease {
                issuer: Arc::clone(&secret_issuer),
                provider: artifact("credentials"), purpose: credential_purpose(&authority.actor, &target),
                password: Zeroizing::new(std::fs::read(fixture.files.join("password")).unwrap()),
                closed: closed.clone(),
            }) }),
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
        let second = observer.inspect(request(again.clone(), false)).await.unwrap();
        assert!(matches!(second.identity, CheckResult::Satisfied { .. }));
        assert!(matches!(second.scope, CheckResult::NotChecked { .. }));

        let mut wrong = target.clone();
        wrong.expected_identity = Some(ObservedTargetIdentity::Database {
            physical_target_id: id("other-database"), target_incarnation: None,
            authority_presence: AuthorityPresence::Absent,
        });
        let columns = SchemaCapture::CatalogAndColumns;
        let mismatch = observer.inspect_database(request(wrong.clone(), true), columns).await.unwrap();
        assert!(mismatch.relation_columns.is_none());
        let mismatch = mismatch.observation;
        assert_eq!(mismatch.target, wrong);
        assert!(matches!(mismatch.identity, CheckResult::Unsatisfied { .. }));
        assert!(matches!(mismatch.actual_identity, IdentityObservation::Observed { value, .. } if value == physical));

        let mut wrong_major = registration(&fixture, &target);
        let major = if fixture.major == 17 { 18 } else { 17 };
        wrong_major.server = ServerRequirement { major, minimum_version_num: u32::from(major) * 10_000 };
        let wrong_major = PostgresInspector::new(wrong_major, &authority, &codec, &clock, &issue).unwrap();
        let result = wrong_major.inspect(request(target.clone(), false)).await.unwrap();
        assert!(matches!(result.profile_eligibility, CheckResult::Unsatisfied { .. }));
        assert!(matches!(result.actual_identity, IdentityObservation::NotChecked { .. }));
        let mut wrong_profile = target.clone();
        wrong_profile.profile.profile_id = id("different-runtime");
        assert!(matches!(observer.inspect(request(wrong_profile, false)).await, Err(error) if error.code == ErrorCode::Unsupported));

        let mut relation_scope = registration(&fixture, &target);
        relation_scope.scope.as_mut().unwrap().absent_relations =
            vec![("public".into(), "first_plan_relation".into())];
        let relation_reader = PostgresInspector::new(relation_scope, &authority, &codec, &clock, &issue).unwrap();
        assert!(relation_reader.inspect(request(target.clone(), true)).await.is_ok());
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut session = fixture.connect(deadline).await;
        for sql in [
            "CREATE TABLE public.fixture_inventory (unit bigint NOT NULL, title text DEFAULT 'private')",
            "CREATE SCHEMA unmanaged",
            "CREATE TABLE unmanaged.do_not_observe (secret bigint)",
        ] {
            let statement = session.prepare(sql, &[], deadline).await.unwrap();
            session.execute(&statement, &[], deadline).await.unwrap();
        }
        let captured = observer.inspect_database(request(again, true), columns).await.unwrap();
        let inventory = captured.relation_columns.unwrap();
        assert_eq!(inventory["public"]["fixture_inventory"]["columns"]["unit"]["type"], "int8");
        assert_eq!(inventory["public"]["fixture_inventory"]["columns"]["title"]["has_default"], true);
        assert!(!inventory.to_string().contains("private"));
        assert!(inventory.get("unmanaged").is_none());
        let create = session.prepare("CREATE TYPE public.first_plan_relation AS ENUM ('fixture')", &[], deadline).await.unwrap();
        session.execute(&create, &[], deadline).await.unwrap();
        assert!(matches!(
            relation_reader.inspect(request(target.clone(), true)).await,
            Err(error) if error.code == ErrorCode::Conflict
        ));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut unavailable = registration(&fixture, &target);
        unavailable.endpoint.port = listener.local_addr().unwrap().port();
        unavailable.endpoint.connect_timeout = Duration::from_millis(300);
        let unavailable = PostgresInspector::new(unavailable, &authority, &codec, &clock, &issue).unwrap();
        assert!(matches!(unavailable.inspect(request(target, false)).await, Err(error) if error.code == ErrorCode::Unavailable));
        assert_eq!(closed.load(Ordering::Relaxed), 9);

        let deadline = Instant::now() + Duration::from_secs(3);
        let query = session.prepare("SELECT pg_catalog.to_regnamespace('_migra') IS NULL", &[], deadline).await.unwrap();
        let rows = session.query(&query, &[], QueryLimits { rows: 1, cell_bytes: 8, total_bytes: 256 }, deadline).await.unwrap();
        assert!(matches!(rows.rows(), [row] if matches!(row.as_slice(), [QueryValue::Boolean(true)])));
    });
}

#[test]
#[ignore = "devtools run test:postgres-bootstrap provisions an isolated TLS database"]
fn bootstrap_requires_the_current_explicit_binding_and_permission() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(bootstrap_scenario(Fixture::from_runner()));
}

async fn bootstrap_scenario(fixture: Fixture) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut target = target();
    let codec = record_codec();
    let clock = |_: &CallContext| Ok(stamp().observed_at);
    let call = CallContext {
        correlation_id: id("bootstrap-invocation"),
        deadline: Some(deadline),
        budget: ResourceBudget {
            limits: Default::default(),
        },
    };
    let read_authority = TestAuthority::new(None);
    let read_auth = read_authority.issuer.issue_authorization(true);
    let secret_issuer = Arc::new(HandleIssuer::create());
    let secret_auth = secret_issuer.issue_authorization(());
    let inspected = PostgresInspector::new(
        registration(&fixture, &target),
        &read_authority,
        &codec,
        &clock,
        &issue,
    )
    .unwrap()
    .inspect(InspectRequest {
        ctx: &call,
        auth: &read_auth,
        actor: &read_authority.actor,
        credential: Some(CredentialLease {
            auth: &secret_auth,
            lease: Box::new(FixtureLease {
                issuer: Arc::clone(&secret_issuer),
                provider: artifact("credentials"),
                purpose: credential_purpose(&read_authority.actor, &target),
                password: Zeroizing::new(std::fs::read(fixture.files.join("password")).unwrap()),
                closed: Arc::new(AtomicUsize::new(0)),
            }),
        }),
        target: target.clone(),
        include_scope: true,
        requested_facts: vec![],
    })
    .await
    .unwrap();
    assert!(matches!(inspected.scope, CheckResult::Satisfied { .. }));
    let IdentityObservation::Observed {
        value: identity, ..
    } = inspected.actual_identity
    else {
        panic!("expected a live identity");
    };
    let ObservedTargetIdentity::Database {
        physical_target_id: physical,
        target_incarnation: None,
        authority_presence: AuthorityPresence::Absent,
    } = identity.as_ref()
    else {
        panic!("expected the fresh fixture database");
    };
    target.expected_identity = Some(*identity.clone());
    let binding = BootstrapBinding {
        target: target.clone(),
        observed_physical_target_id: physical.clone(),
        intended_incarnation: id("initial-incarnation"),
        context: BootstrapContext {
            project_id: id("fixture-project"),
            scope_id: id("fixture-scope"),
            graph_id: None,
        },
        candidate: artifact("candidate"),
        plan: artifact("metadata-plan"),
        request_id: id("original-bootstrap"),
        meaning_digest: digest("fixture/meaning", b"fixed original bootstrap"),
    };
    let wire_format = w::SchemaRef {
        id: "fixture.auth-schema".into(),
        revision: 1,
        digest: w::codec::sha256(b"authority format"),
    };
    let document = w::codec::canonical_json(
        "migra/authority_bootstrap/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "kind": "migra.authority_bootstrap",
            "bootstrap_version": 1,
            "authority_namespace": "_migra",
            "authority_format": wire_format,
            "intended_incarnation": binding.intended_incarnation.as_str(),
            "context": {"project_id": binding.context.project_id.as_str(), "scope_id": binding.context.scope_id.as_str()},
            "management_scope": w::semantic_json::artifact_ref(target.requested_scope.as_ref().unwrap()).unwrap(),
            "metadata_only": true,
        }),
    ).unwrap();
    let manifest = w::raw_core::artifact(&w::ArtifactRef {
        kind: "migra.authority_bootstrap".into(),
        format_revision: 1,
        digest: document.digest,
        byte_length: w::UInt64Decimal(document.bytes.len().to_string()),
    })
    .unwrap();
    let expected_absence = artifact("original retained absence");
    let receipt = artifact("original creation receipt");
    let effect = id("metadata-only-create");
    let authority = TestAuthority::new(Some(binding.clone()));
    let allowed = authority.issuer.issue_authorization(true);
    let unprivileged = authority.issuer.issue_authorization(false);
    let observer = PostgresInspector::new(
        registration(&fixture, &target),
        &authority,
        &codec,
        &clock,
        &issue,
    )
    .unwrap();
    let registry = BuiltinRegistry::load(|failure| CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let protocol = ProtocolCodec::new(&registry);
    let preparation = |mode| BootstrapPreparation {
        original: BootstrapRecord {
            binding: binding.clone(),
            physical_target_id: physical.clone(),
            target_incarnation: binding.intended_incarnation.clone(),
            run_id: id("original-bootstrap-run"),
            creation_receipt: receipt.clone(),
            authority_revision: StandardScalars.revision("1".into()).unwrap(),
            created_at: stamp().observed_at,
        },
        manifest: manifest.clone(),
        expected_absence_evidence: expected_absence.clone(),
        creation_effect_id: effect.clone(),
        authority_format: w::raw_core::schema(&wire_format).unwrap(),
        mode,
        adoption: None,
        evidence: None,
    };
    let create = PostgresBootstrapper::new(
        &observer,
        preparation(BootstrapMode::Create),
        &protocol,
        &document.bytes,
        limits(),
    )
    .unwrap();
    let recover = PostgresBootstrapper::new(
        &observer,
        preparation(BootstrapMode::Recover),
        &protocol,
        &document.bytes,
        limits(),
    )
    .unwrap();
    assert!(matches!(
        PostgresBootstrapper::new(
            &observer,
            preparation(BootstrapMode::Create),
            &protocol,
            b"{}",
            limits()
        ),
        Err(InspectionFailure::BootstrapNotAdmitted)
    ));
    let closed = Arc::new(AtomicUsize::new(0));
    let request = |binding: BootstrapBinding, auth| AuthorityBootstrapRequest {
        ctx: &call,
        auth,
        actor: &authority.actor,
        credential: Some(CredentialLease {
            auth: &secret_auth,
            lease: Box::new(FixtureLease {
                issuer: Arc::clone(&secret_issuer),
                provider: artifact("credentials"),
                purpose: bootstrap_credential_purpose(&authority.actor, &binding.target),
                password: Zeroizing::new(std::fs::read(fixture.files.join("password")).unwrap()),
                closed: closed.clone(),
            }),
        }),
        binding,
        bootstrap_manifest: manifest.clone(),
        expected_authority: ExpectedRevision::Absent,
        expected_absence_evidence: expected_absence.clone(),
        creation_effect_id: effect.clone(),
        adoption: None,
    };
    assert!(matches!(
        create.initialize_authority(request(binding.clone(), &unprivileged)).await,
        BootstrapReport::Rejected { error } if error.code == ErrorCode::Denied
    ));
    let mut stale = binding.clone();
    stale.target.binding_revision = StandardScalars.revision("stale".into()).unwrap();
    assert!(matches!(
        create.initialize_authority(request(stale, &allowed)).await,
        BootstrapReport::Rejected { error } if error.code == ErrorCode::Conflict
    ));
    let mut wrong_scope = binding.clone();
    wrong_scope.target.requested_scope = Some(artifact("other scope"));
    assert!(matches!(
        create.initialize_authority(request(wrong_scope, &allowed)).await,
        BootstrapReport::Rejected { error } if error.code == ErrorCode::Conflict
    ));
    let mut wrong_database = binding.clone();
    wrong_database.observed_physical_target_id = id("other-database");
    assert!(matches!(
        create.initialize_authority(request(wrong_database, &allowed)).await,
        BootstrapReport::Rejected { error } if error.code == ErrorCode::Conflict
    ));
    authority.deny_at.store(3, Ordering::Relaxed);
    assert!(matches!(
        create.initialize_authority(request(binding.clone(), &allowed)).await,
        BootstrapReport::Rejected { error } if error.code == ErrorCode::Denied
    ));
    assert!(matches!(
        recover.initialize_authority(request(binding.clone(), &allowed)).await,
        BootstrapReport::Unknown { recovery, .. } if recovery.request_id == binding.request_id
    ));
    assert!(matches!(
        create.initialize_authority(request(binding.clone(), &allowed)).await,
        BootstrapReport::Confirmed { record, creation_receipt, .. }
            if creation_receipt == receipt && record.binding == binding
                && record.target_incarnation == binding.intended_incarnation
    ));
    assert!(matches!(
        recover.initialize_authority(request(binding.clone(), &allowed)).await,
        BootstrapReport::Existing { record, creation_receipt, replayed: true, .. }
            if creation_receipt == receipt && record.binding == binding
    ));
    let mut observed_target = target.clone();
    observed_target.expected_identity = Some(ObservedTargetIdentity::Database {
        physical_target_id: physical.clone(),
        target_incarnation: Some(binding.intended_incarnation.clone()),
        authority_presence: AuthorityPresence::Present,
    });
    for (scope_id, admitted) in [
        (binding.context.scope_id.clone(), true),
        (id("other-scope"), false),
    ] {
        let mut profile = registration(&fixture, &observed_target);
        profile.scope.as_mut().unwrap().authority_context = Some(BootstrapContext {
            project_id: binding.context.project_id.clone(),
            scope_id,
            graph_id: Some(id("fixture-graph")),
        });
        let reader =
            PostgresInspector::new(profile, &read_authority, &codec, &clock, &issue).unwrap();
        let inspected = reader
            .inspect_with_authority(InspectRequest {
                ctx: &call,
                auth: &read_auth,
                actor: &read_authority.actor,
                credential: Some(CredentialLease {
                    auth: &secret_auth,
                    lease: Box::new(FixtureLease {
                        issuer: Arc::clone(&secret_issuer),
                        provider: artifact("credentials"),
                        purpose: credential_purpose(&read_authority.actor, &observed_target),
                        password: Zeroizing::new(
                            std::fs::read(fixture.files.join("password")).unwrap(),
                        ),
                        closed: Arc::new(AtomicUsize::new(0)),
                    }),
                }),
                target: observed_target.clone(),
                include_scope: true,
                requested_facts: vec![],
            })
            .await
            .unwrap();
        if admitted {
            assert_eq!(inspected.authority_revision, Some(1));
            assert!(matches!(
                inspected.observation.identity,
                CheckResult::Satisfied { .. }
            ));
        } else {
            assert_eq!(inspected.authority_revision, None);
            assert!(matches!(
                inspected.observation.identity,
                CheckResult::Unknown { .. }
            ));
        }
    }
    let endpoint = fixture.endpoint();
    let schemas = ["public".into()];
    let prerequisites = [("public".into(), "planned_transactional_table".into())];
    let extent = target.requested_scope.as_ref().unwrap();
    let destination = |context| ScopedLedgerTarget {
        endpoint: &endpoint,
        context,
        scope: extent,
        schemas: &schemas,
        absent_relations: &prerequisites,
        codec: &codec,
    };
    let sql_limits = migra_adapter_postgres::sql::SqlBuildLimits {
        statement_bytes: 4096,
        columns: 16,
    };
    let creation = br#"{"kind":"create_table","table":{"schema":"public","name":"planned_transactional_table"},"columns":[{"name":"id","scalar":"int64","nullable":false}]}"#;
    let append = br#"{"kind":"add_nullable_column","table":{"schema":"public","name":"planned_transactional_table"},"name":"label","scalar":"text"}"#;
    let [first, second] = [creation.as_slice(), append.as_slice()].map(|bytes| {
        PayloadCodec
            .decode(PayloadClass::Transactional, bytes, limits(), sql_limits)
            .unwrap()
    });
    let source = [&first, &second];
    let folded = PayloadCodec
        .fold_bootstrap_table(creation, append, limits(), sql_limits)
        .unwrap()
        .unwrap();
    let change = PayloadCodec
        .decode(
            PayloadClass::Transactional,
            &serde_json::to_vec(&folded).unwrap(),
            limits(),
            sql_limits,
        )
        .expect("typed folded table statement");
    let mutation = LedgerMutation {
        request_id: id("apply-planned-table"),
        meaning_digest: digest("fixture/meaning", change.sql().as_bytes()),
        authority: AuthorityIdentity {
            physical_target_id: physical.clone(),
            target_incarnation: binding.intended_incarnation.clone(),
        },
        expected_authority_revision: 1,
        key: LedgerRecordKey::Effect {
            run_id: id("first-table-run"),
            effect_id: id("first-table-effect"),
        },
        expected_record_revision: None,
        record: b"fixed typed-table receipt".to_vec(),
    };
    let Some(mut guard) = DatabaseGuard::acquire(fixture.connect(deadline).await, deadline)
        .await
        .unwrap()
    else {
        panic!("fixture guard was busy");
    };
    let mut wrong_context = binding.context.clone();
    wrong_context.scope_id = id("other-scope");
    assert!(matches!(
        guard
            .prepare_scoped_mutation(mutation.clone(), destination(&wrong_context), deadline)
            .await
            .unwrap(),
        LedgerPreparation::Conflict
    ));
    assert!(matches!(
        guard
            .prepare_scoped_bootstrap_table(
                mutation.clone(),
                destination(&binding.context),
                source,
                &change,
                deadline
            )
            .await
            .unwrap(),
        LedgerPreparation::Conflict
    ));
    guard.release(deadline).await.unwrap();
    let mut private = fixture.connect(deadline).await;
    for sql in [
        "REVOKE CONNECT ON DATABASE migra_fixture FROM PUBLIC",
        "CREATE FUNCTION public.bootstrap_fixture_marker() RETURNS integer LANGUAGE SQL AS 'SELECT 1'",
    ] {
        let statement = private.prepare(sql, &[], deadline).await.unwrap();
        private.execute(&statement, &[], deadline).await.unwrap();
    }
    drop(private);
    let Some(mut guard) = DatabaseGuard::acquire(fixture.connect(deadline).await, deadline)
        .await
        .unwrap()
    else {
        panic!("private fixture guard was busy");
    };
    assert!(matches!(
        guard
            .prepare_scoped_bootstrap_table(
                mutation.clone(),
                destination(&binding.context),
                source,
                &change,
                deadline
            )
            .await
            .unwrap(),
        LedgerPreparation::Conflict
    ));
    guard.release(deadline).await.unwrap();
    let mut empty = fixture.connect(deadline).await;
    let statement = empty
        .prepare(
            "DROP FUNCTION public.bootstrap_fixture_marker()",
            &[],
            deadline,
        )
        .await
        .unwrap();
    empty.execute(&statement, &[], deadline).await.unwrap();
    drop(empty);
    let Some(mut guard) = DatabaseGuard::acquire(fixture.connect(deadline).await, deadline)
        .await
        .unwrap()
    else {
        panic!("empty fixture guard was busy");
    };
    assert!(matches!(guard.prepare_scoped_bootstrap_table(
            mutation.clone(),
            destination(&binding.context),
            source,
            &first,
            deadline,
        ).await, Err(error) if error.code == DriverFailureCode::InvalidConfiguration));
    for attempt in ["missing", "substituted"] {
        let LedgerPreparation::Ready(mut pending) = guard
            .prepare_scoped_bootstrap_table(
                mutation.clone(),
                destination(&binding.context),
                source,
                &change,
                deadline,
            )
            .await
            .unwrap()
        else {
            panic!("exact plan was not eligible");
        };
        if attempt == "substituted" {
            let failure = pending
                .execute_schema(&first, deadline)
                .await
                .err()
                .unwrap();
            assert_eq!(failure.code, DriverFailureCode::InvalidConfiguration);
        }
        assert!(matches!(
            pending.commit(deadline).await,
            LedgerWriteOutcome::NotCommitted { .. }
        ));
    }
    let LedgerPreparation::Ready(mut pending) = guard
        .prepare_scoped_bootstrap_table(
            mutation.clone(),
            destination(&binding.context),
            source,
            &change,
            deadline,
        )
        .await
        .unwrap()
    else {
        panic!("exact plan was not eligible after refused writes");
    };
    pending.execute_schema(&change, deadline).await.unwrap();
    let LedgerWriteOutcome::Committed(receipt) = pending.commit(deadline).await else {
        panic!("fixture effect did not commit");
    };
    assert_eq!(receipt.authority_revision, 2);
    guard.release(deadline).await.unwrap();
    let Some(mut replay) = DatabaseGuard::acquire(fixture.connect(deadline).await, deadline)
        .await
        .unwrap()
    else {
        panic!("fixture guard was busy on replay");
    };
    assert!(matches!(
        replay.prepare_scoped_bootstrap_table(mutation, destination(&binding.context), source, &change, deadline).await.unwrap(),
        LedgerPreparation::Original(original) if original.record == receipt.record
    ));
    replay.release(deadline).await.unwrap();
    let mut session = fixture.connect(deadline).await;
    let rename = session
        .prepare(
            "ALTER SCHEMA _migra RENAME TO displaced_fixture_authority",
            &[],
            deadline,
        )
        .await
        .unwrap();
    session.execute(&rename, &[], deadline).await.unwrap();
    assert!(matches!(
        create.initialize_authority(request(binding.clone(), &allowed)).await,
        BootstrapReport::Unknown { recovery, .. } if recovery.request_id == binding.request_id
    ));
    assert_eq!(closed.load(Ordering::Relaxed), 9);
}
