use super::*;
use crate::{
    initialization_command,
    plan_selection::{DatabaseSelection, RegisteredSelection},
};
use migra_adapter_postgres::{
    crypto::builtin_provider,
    driver::{
        DriverLimits, Endpoint, Password, PgSession, Protection, QueryLimits, QueryValue,
        ServerRequirement, TlsTrust,
    },
    ledger::{
        AuthorityBootstrapOutcome, BootstrapDestination, BootstrapMode, LedgerRecordObservation,
    },
    record_codec::PostgresRecordCodec,
};
use migra_app::management::target_read::TargetObservation as TargetRow;
use migra_contracts::{
    cli::{FormatRevisionOne, ScopeSnapshot, TargetRecord, TargetRecordKind, TargetState},
    diagnostic_archive::DiagnosticArchive,
    diagnostics::DiagnosticCatalog,
    storage as s,
};
use migra_host::local_authorization::{LocalAuthorizationRegistration, LocalAuthorizationSource};
use migra_platform::{
    NativeOperationId, PlatformContext, RootMode, RootOpen,
    local::{Directory, catalog::ManagedDirectory},
};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    time::Duration,
};

#[path = "../../tests/support/offline_cache.rs"]
mod offline_cache;
use offline_cache::{private_dir, private_file};

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[path = "journey.rs"]
mod journey;

#[cfg(all(
    feature = "atomic-test-fixtures",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "atomic_journey.rs"]
mod atomic_journey;

/// Why a refused command says it found a conflict.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[track_caller]
fn conflict_reason(result: &serde_json::Value) -> &str {
    let diagnostic = &result["diagnostics"][0];
    diagnostic["parameters"]["reason"]["value"]
        .as_str()
        .unwrap_or_else(|| panic!("{result}"))
}

async fn no_evidence(
    _: (Vec<String>, HashSet<String>),
    _: Instant,
) -> Result<RunEvidence, PortError> {
    Ok(RunEvidence::default())
}

fn id<T>(value: &str) -> Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn name(value: &str) -> Name {
    StandardScalars.name(value.into()).unwrap()
}
fn revision(value: &str) -> Revision {
    StandardScalars.revision(value.into()).unwrap()
}
fn artifact(value: serde_json::Value) -> (w::ArtifactRef, ArtifactRef) {
    let fixed = w::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &value).unwrap();
    let wire = w::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: fixed.digest,
        byte_length: w::UInt64Decimal(fixed.bytes.len().to_string()),
    };
    let core = w::raw_core::artifact(&wire).unwrap();
    (wire, core)
}
#[track_caller]
fn must<T>(result: Result<T, PortError>, publications: &Publications) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{:?} {:?}", error.code, publications.wire(&error)),
    }
}

#[test]
#[ignore = "devtools run test:postgres-apply provisions one disposable TLS database"]
fn foreground_dispatch_replays_original_guarded_table_receipt() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(foreground(ForegroundCase::Reverse));
}

#[test]
#[ignore = "devtools run test:postgres-adoption provisions a disposable TLS database"]
fn metadata_adoption_reuses_the_guarded_original() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(foreground(ForegroundCase::Adoption));
}

#[test]
#[ignore = "devtools run test:postgres-scope-removal provisions one disposable TLS database"]
fn scope_removal_checks_current_empty_members_under_guard() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(foreground(ForegroundCase::ScopeRemoval));
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ForegroundCase {
    Reverse,
    Adoption,
    ScopeRemoval,
}

async fn foreground(case: ForegroundCase) {
    let removal = case == ForegroundCase::ScopeRemoval;
    let files = PathBuf::from(std::env::var_os("MIGRA_PG_FIXTURE_FILES").unwrap());
    let address = std::env::var("MIGRA_PG_FIXTURE_ADDRESS")
        .unwrap()
        .parse::<SocketAddrV4>()
        .unwrap();
    assert_eq!(*address.ip(), Ipv4Addr::LOCALHOST);
    let major = std::env::var("MIGRA_PG_FIXTURE_MAJOR")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    assert!([17, 18].contains(&major));
    let ca = fs::read(files.join("ca.der")).unwrap();
    let password = files.join("password");
    let endpoint = Endpoint {
        address: (*address.ip()).into(),
        port: address.port(),
        server_name: "localhost".into(),
        database: "migra_fixture".into(),
        user: "migra_fixture".into(),
        application_name: "migra isolated apply bootstrap".into(),
        connect_timeout: Duration::from_secs(5),
    };
    let server = ServerRequirement {
        major,
        minimum_version_num: u32::from(major) * 10_000,
    };
    let limits = DriverLimits {
        statement_bytes: 65_536,
        parameters: 16,
        columns: 16,
        response_frame_bytes: 1_048_576,
        response_bytes: 4_194_304,
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let connect = || {
        PgSession::connect(
            endpoint.clone(),
            Password::new(fs::read(&password).unwrap()).unwrap(),
            Protection::Tls(TlsTrust::new(vec![ca.clone()], builtin_provider()).unwrap()),
            server,
            limits,
            deadline,
        )
    };
    let mut session = connect().await.expect("private fixture connection");
    let query = session.prepare(
        "SELECT system_identifier, d.oid::pg_catalog.int8 FROM pg_catalog.pg_control_system(), pg_catalog.pg_database AS d WHERE d.datname = pg_catalog.current_database()",
        &[], deadline,
    ).await.unwrap();
    let query_limits = QueryLimits {
        rows: 1,
        cell_bytes: 32,
        total_bytes: 512,
    };
    let reply = session
        .query(&query, &[], query_limits, deadline)
        .await
        .unwrap();
    let [row] = reply.rows() else {
        panic!("database identity")
    };
    let [QueryValue::Int64(cluster), QueryValue::Int64(oid)] = row.as_slice() else {
        panic!("physical identity fields")
    };
    let mut physical_bytes = cluster.to_be_bytes().to_vec();
    physical_bytes.extend_from_slice(&u32::try_from(*oid).unwrap().to_be_bytes());
    let digest =
        w::codec::domain_digest("migra/postgresql-database-identity/1", &physical_bytes).unwrap();
    let physical = id(&format!("postgresql:{}", &digest.0[7..]));
    let incarnation = id("fixture-apply-incarnation");
    let context = BootstrapContext {
        project_id: id("fixture-project"),
        scope_id: id("fixture-scope"),
        graph_id: Some(id("fixture-graph")),
    };
    let mut schemas = vec!["public".to_owned()];
    if removal {
        let create = session
            .prepare("CREATE SCHEMA unused_fixture_scope", &[], deadline)
            .await
            .unwrap();
        session.execute(&create, &[], deadline).await.unwrap();
        schemas.push("unused_fixture_scope".into());
    }
    let (wire_scope, scope) =
        artifact(serde_json::json!({"type":"postgresql.schemas","version":1,"names":schemas}));
    let (wire_binding, binding) = artifact(serde_json::json!("retained fixture target"));
    let (wire_profile_descriptor, profile_descriptor) =
        artifact(serde_json::json!("fixture descriptor"));
    let (wire_runtime, runtime) = artifact(serde_json::json!("fixture runtime"));
    let profile = RuntimeProfileRef {
        adapter_id: id("migra.postgres"),
        descriptor: profile_descriptor,
        profile_id: id("fixture-profile"),
        runtime_manifest: runtime,
    };
    let mut target = InspectionTarget {
        registered_target_id: id("fixture-target"),
        binding,
        binding_revision: revision("binding:1"),
        profile: profile.clone(),
        requested_scope: Some(scope.clone()),
        expected_identity: Some(ObservedTargetIdentity::Database {
            physical_target_id: physical.clone(),
            target_incarnation: None,
            authority_presence: AuthorityPresence::Absent,
        }),
    };
    let codec = PostgresRecordCodec::new(
        name(EFFECT_MEANING),
        name("migra/admission_reservation/1/jcs-rfc8785-v1"),
        name("migra/execution_unit/1/jcs-rfc8785-v1"),
        objects::limits(),
    )
    .unwrap();
    let bootstrap_digest = w::codec::domain_digest(EFFECT_MEANING, b"isolated bootstrap").unwrap();
    let (_, c_artifact) = artifact(serde_json::json!("fixed fixture bootstrap receipt"));
    let bootstrap = codec
        .freeze_bootstrap(&BootstrapRecord {
            binding: BootstrapBinding {
                target: target.clone(),
                observed_physical_target_id: physical.clone(),
                intended_incarnation: incarnation.clone(),
                context: context.clone(),
                candidate: c_artifact.clone(),
                plan: c_artifact.clone(),
                request_id: id("fixture-bootstrap"),
                meaning_digest: w::raw_core::digest(&bootstrap_digest, EFFECT_MEANING).unwrap(),
            },
            physical_target_id: physical.clone(),
            target_incarnation: incarnation.clone(),
            run_id: id("fixture-bootstrap-run"),
            creation_receipt: c_artifact,
            authority_revision: revision("1"),
            created_at: StandardScalars
                .timestamp("2026-12-04T00:01:00Z".into())
                .unwrap(),
        })
        .unwrap();
    let Some(mut guard) = DatabaseGuard::acquire(connect().await.unwrap(), deadline)
        .await
        .unwrap()
    else {
        panic!("bootstrap guard must be available");
    };
    assert!(matches!(
        guard
            .bootstrap_authority_metadata(
                BootstrapDestination {
                    endpoint: &endpoint,
                    required_schemas: &schemas,
                    mode: BootstrapMode::Create,
                    adoption: None,
                    evidence: None,
                },
                bootstrap,
                async { Ok(()) },
                deadline,
            )
            .await,
        AuthorityBootstrapOutcome::Created(_)
    ));
    guard.release(deadline).await.unwrap();
    if removal {
        let prior = migra_adapter_postgres::ledger::ScopeAdmission {
            project_id: OpaqueId(context.project_id.as_str().into()),
            scope_id: OpaqueId(context.scope_id.as_str().into()),
            revision: w::Revision(wire_scope.digest.0.clone()),
            extent: wire_scope,
            schemas,
            graphs: vec![OpaqueId("fixture-graph".into())],
        };
        verify_scope_removal(
            &mut session,
            connect().await.unwrap(),
            &endpoint,
            &codec,
            AuthorityIdentity {
                physical_target_id: physical,
                target_incarnation: incarnation,
            },
            prior,
            deadline,
        )
        .await;
        return;
    }
    target.expected_identity = Some(ObservedTargetIdentity::Database {
        physical_target_id: physical.clone(),
        target_incarnation: Some(incarnation.clone()),
        authority_presence: AuthorityPresence::Present,
    });

    let root = files.join("apply-host");
    private_dir(&root);
    let invocation = OpaqueId("foreground-apply-fixture".into());
    let call = initialization_command::call(&invocation).unwrap();
    let native = || PlatformContext {
        operation_id: NativeOperationId(b"foreground fixture host".to_vec()),
        deadline_monotonic_ns: None,
        max_read_bytes: 65_536,
        max_write_bytes: 0,
        max_entries: 32,
        max_processes: 0,
    };
    let directory = Directory::open(RootOpen {
        path: initialization_command::native(&root),
        mode: RootMode::ExistingReadOnly,
        ctx: native(),
    })
    .unwrap_or_else(|_| panic!("fixture root"));
    let root_handle = Arc::new(
        ManagedDirectory::admit(directory, &native())
            .unwrap_or_else(|_| panic!("fixture host owner")),
    );
    let key = w::codec::canonical_json(
        "migra/connection-policy-path/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "project":"fixture-project","target":"fixture-target","scope":"fixture-scope"
        }),
    )
    .unwrap()
    .digest;
    let policies = root.join("connection-policies");
    let policy = policies.join(&key.0[7..]);
    let credentials = policy.join("credentials");
    for directory in [&policies, &policy, &credentials] {
        private_dir(directory);
    }
    let provider = artifact(serde_json::json!("fixture credentials")).0;
    let policy_path = policy.join("policy.json");
    let mut document = serde_json::json!({
        "project_id":"fixture-project","scope_id":"fixture-scope",
        "target":w::semantic_json::inspection_target(&target).unwrap(), "address":"127.0.0.1",
        "certificate_authority":{"digest":w::codec::sha256(&ca),"byte_length":ca.len().to_string()},
        "trust_ref":"fixture","secret_ref":"fixture","credential_provider_id":"local",
        "secret_provider":provider, "minimum_server_version":u32::from(major)*10_000,
        "valid_until":"2099-01-01T00:00:00Z","dispatch_graphs":["fixture-graph"]
    });
    private_file(&policy_path, &serde_json::to_vec(&document).unwrap());
    private_file(&policy.join("ca.der"), &ca);
    private_file(&credentials.join("password"), &fs::read(&password).unwrap());

    let scope_revision = w::Revision("scope:1".into());
    let snapshot = ScopeSnapshot {
        id: OpaqueId("fixture-scope".into()),
        revision: scope_revision.clone(),
        digest: wire_scope.digest.clone(),
    };
    let target_id = OpaqueId("fixture-target".into());
    let selected = RegisteredSelection {
        selected: DatabaseSelection { target: target_id.clone(), scope: snapshot.id.clone(), graph: OpaqueId("fixture-graph".into()), environment: None, binding: None, resource: "database".into(), goal: None },
        target: TargetRow {
            record: TargetRecord {
                kind: TargetRecordKind::TargetRecord, format_revision: FormatRevisionOne(1), id: target_id.clone(),
                state: TargetState::Active { name: "Explicit target".into(), adapter_id: "postgresql".into(),
                    connection_ref: "fixture".into(), connection_snapshot: wire_binding.clone(), connection_revision: w::Revision("connection:1".into()),
                    scope_snapshots: vec![snapshot.clone()], identity_observation: None },
            }, revision: w::Revision("binding:1".into()), payload: wire_binding.clone(),
            name_index: s::TargetNameIndexRecord {
                kind: s::TargetNameKind::TargetName, format_version: 1, name: "Explicit target".into(), target_id,
                state: s::UniqueIndexState::Bound {},
            },
            name_index_revision: w::Revision("name:1".into()),
        },
        scope: snapshot,
        connection: serde_json::from_value(serde_json::json!({
            "id":"fixture","adapter":"postgresql",
            "endpoint":{"kind":"tcp_database","host":"localhost","port":address.port(),"database":"migra_fixture","user":"migra_fixture","tls":{"kind":"verify_full","trust_ref":"fixture"}},
            "credential":{"kind":"provider","provider":"local","reference":"fixture"}
        })).unwrap(),
        declaration: serde_json::from_value(serde_json::json!({
            "id":"fixture-scope","adapter":"postgresql","selector":{"type":"postgresql.schemas","version":1,"names":["public"]}
        })).unwrap(),
    };
    let binding = TargetBinding {
        binding: target.binding.clone(),
        binding_revision: target.binding_revision.clone(),
        profile: profile.clone(),
        resource_name: name("database"),
        identity: BindingIdentity::DatabaseGraph {
            history: HistoryKey {
                physical_target_id: physical.clone(),
                target_incarnation: incarnation.clone(),
                project_id: context.project_id.clone(),
                scope_id: context.scope_id.clone(),
                graph_id: context.graph_id.clone().unwrap(),
            },
            scope_revision: revision(&scope_revision.0),
            graph_revision: revision("graph:1"),
        },
    };
    let catalog = Arc::new(DiagnosticCatalog::builtin().unwrap());
    let mut facts = catalog.input_facts(invocation, w::Program::Migra, vec!["apply".into()]);
    facts.origin = w::DiagnosticOrigin::Builtin {
        component: "migra-cli.apply-fixture".into(),
    };
    let publications = Publications::new(
        catalog,
        Arc::new(DiagnosticArchive::new(4096, 8 * 1024 * 1024)),
        facts,
    )
    .unwrap();
    let source_errors = publications.clone();
    let policy_source = Arc::new(
        LocalAuthorizationSource::new(
            LocalAuthorizationRegistration {
                scope: AuthorizationScope::Project {
                    project_id: context.project_id.clone(),
                },
                root: Arc::clone(&root_handle),
                management: vec![],
                max_observations: 8,
                max_path_segments: 32,
            },
            call.clone(),
            move |_, _: &CallContext| source_errors.error(ErrorCode::Denied, "fixture.owner"),
        )
        .unwrap_or_else(|_| panic!("authenticate fixture")),
    );
    let runtime_profile = w::domain::FixedRuntimeProfileRef {
        adapter_id: OpaqueId("migra.postgres".into()),
        descriptor: wire_profile_descriptor,
        profile_id: OpaqueId("fixture-profile".into()),
        runtime_manifest: wire_runtime.clone(),
    };
    let registry = BuiltinRegistry::load(|failure: CodecFailure| CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let now = clock(&publications).unwrap();
    let request_id = OpaqueId("foreground-original".into());
    let effect_id = OpaqueId("foreground-original-effect".into());
    let plan = artifact(serde_json::json!("fixed plan")).0;
    let run = x::RetainedRun {
        kind: x::RetainedRunKind::Run,
        format_revision: 1,
        project_id: OpaqueId("fixture-project".into()),
        run_id: run_store::run_id(&request_id, &plan),
        request_id,
        meaning_digest: w::codec::sha256(b"fixed apply request"),
        plan_id: OpaqueId("fixed-plan".into()),
        plan,
        runtime: wire_runtime,
        effect_id: Some(effect_id.clone()),
        attempt_id: OpaqueId("foreground-attempt".into()),
        accepted_at: now.clone(),
        updated_at: now,
        state: x::RetainedRunState::Dispatching {},
        previous: None,
    };
    let receipt = freeze_receipt(&registry, &run, Some(2), &publications)
        .unwrap_or_else(|_| panic!("freeze original receipt"));
    let prepare = async |dispatching: bool| {
        let policy = RegisteredConnectionPolicy::load(
            root_handle.clone(),
            &context.project_id,
            &target.registered_target_id,
            &context.scope_id,
            &call,
        )
        .unwrap_or_else(|_| panic!("owner-only fixture policy"));
        plan_observation::prepare(
            Arc::new(policy),
            Arc::clone(&policy_source),
            plan_observation::TargetBoundary {
                project: &context.project_id,
                registration: &selected,
                scope: &wire_scope,
                profile: &runtime_profile,
            },
            vec![("public".into(), "foreground_planned_table".into())],
            if dispatching {
                plan_observation::Access::Execute(&binding)
            } else {
                plan_observation::Access::Observe
            },
            &call,
            &publications,
        )
        .await
    };
    let original = original_mutation(
        &binding,
        &run,
        &receipt,
        1,
        id(&run.request_id.0),
        &effect_id,
        &publications,
    )
    .unwrap_or_else(|_| panic!("original mutation"));
    let observer = must(prepare(false).await, &publications);
    assert_eq!(
        must(
            reconcile::observe(observer, &original, &publications).await,
            &publications
        ),
        reconcile::Outcome::Unconfirmed
    );
    for _ in 0..2 {
        let admitted = must(prepare(true).await, &publications);
        let statement = PayloadCodec.decode(PayloadClass::Transactional,
            br#"{"kind":"create_table","table":{"schema":"public","name":"foreground_planned_table"},"columns":[{"name":"id","scalar":"int64","nullable":false}]}"#,
            objects::limits(), SqlBuildLimits { statement_bytes: 65_536, columns: 16 }).unwrap();
        must(
            dispatch(
                admitted,
                binding.clone(),
                DispatchStatement::Forward(statement),
                DispatchEffect {
                    run: &run,
                    receipt: &receipt,
                    revision: 1,
                    request: id(&run.request_id.0),
                    effect_id: effect_id.clone(),
                },
                no_evidence,
                &publications,
            )
            .await,
            &publications,
        );
    }
    let (reader, lease) = must(prepare(false).await, &publications);
    let (mut session, deadline) = must(
        super::connect(&reader, lease, &|error, _| {
            postgres_error(&publications, error, "fixture.rollback-witness")
        })
        .await,
        &publications,
    );
    let BindingIdentity::DatabaseGraph { history, .. } = &binding.identity else {
        panic!("database history fixture");
    };
    let authority = AuthorityIdentity {
        physical_target_id: history.physical_target_id.clone(),
        target_incarnation: history.target_incarnation.clone(),
    };
    let witness = session
        .observe_created_table(&authority, &id(&run.run_id.0), &id(&effect_id.0), deadline)
        .await
        .unwrap_or_else(|_| panic!("native creation witness"))
        .expect("witness from original transaction");
    assert_eq!(witness.table, "foreground_planned_table");
    assert!(
        session
            .inspect_original_empty_table(&witness, deadline)
            .await
            .unwrap()
    );
    assert!(
        session
            .observe_created_table(
                &authority,
                &id(&run.run_id.0),
                &id("unrelated-effect"),
                deadline
            )
            .await
            .unwrap_or_else(|_| panic!("observe missing witness"))
            .is_none()
    );
    let state = session
        .read_ledger_record(
            &AuthorityIdentity {
                physical_target_id: physical,
                target_incarnation: incarnation,
            },
            &LedgerRecordKey::Effect {
                run_id: id(&run.run_id.0),
                effect_id: id(&effect_id.0),
            },
            deadline,
        )
        .await
        .unwrap_or_else(|_| panic!("read original ledger"));
    assert!(matches!(state, LedgerRecordObservation::Found {
        record_revision: 1, observed_authority_revision: 2, record,
    } if record == receipt.bytes()));
    document["dispatch_graphs"] = serde_json::json!([]);
    fs::write(&policy_path, serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(matches!(prepare(true).await, Err(error) if error.code == ErrorCode::Denied));
    let observer = must(prepare(false).await, &publications);
    assert_eq!(
        must(
            reconcile::observe(observer, &original, &publications).await,
            &publications
        ),
        reconcile::Outcome::Committed
    );
    // Another request planned at the same revision can no longer commit.
    let mut late = original.clone();
    late.request_id = id("late-request");
    let observer = must(prepare(false).await, &publications);
    assert_eq!(
        must(
            reconcile::observe(observer, &late, &publications).await,
            &publications
        ),
        reconcile::Outcome::NeverCommits
    );
    let mut mismatched = original;
    mismatched.expected_authority_revision += 1;
    let observer = must(prepare(false).await, &publications);
    let Err(error) = reconcile::observe(observer, &mismatched, &publications).await else {
        panic!("require the original revision");
    };
    assert_eq!(error.code, ErrorCode::IntegrityFailed);
    document["dispatch_graphs"] = serde_json::json!(["fixture-graph"]);
    fs::write(&policy_path, serde_json::to_vec(&document).unwrap()).unwrap();

    if case == ForegroundCase::Adoption {
        let adoption = |bytes: &[u8]| {
            DispatchStatement::Adopt(vec![crate::squash_adoption::Table {
                run: id(&run.run_id.0),
                effect: id(&effect_id.0),
                receipt: bytes.to_vec(),
                schema: "public".into(),
                table: "foreground_planned_table".into(),
            }])
        };
        let mut metadata_run = run.clone();
        metadata_run.request_id = OpaqueId("fixture-adopt-apply".into());
        metadata_run.run_id = run_store::run_id(&metadata_run.request_id, &metadata_run.plan);
        metadata_run.attempt_id = OpaqueId("fixture-adopt-attempt".into());
        let metadata_effect = OpaqueId("fixture-adopt-effect".into());
        metadata_run.effect_id = Some(metadata_effect.clone());
        let metadata_receipt = must(
            freeze_receipt(&registry, &metadata_run, Some(3), &publications),
            &publications,
        );
        let adopt = |statement| async {
            let (mut admitted, lease) = must(prepare(true).await, &publications);
            admitted
                .registration
                .scope
                .as_mut()
                .unwrap()
                .absent_relations
                .clear();
            dispatch(
                (admitted, lease),
                binding.clone(),
                statement,
                DispatchEffect {
                    run: &metadata_run,
                    receipt: &metadata_receipt,
                    revision: 2,
                    request: id(&metadata_run.request_id.0),
                    effect_id: metadata_effect.clone(),
                },
                no_evidence,
                &publications,
            )
            .await
        };
        assert!(
            matches!(adopt(adoption(b"a substituted receipt")).await, Err(error) if error.code == ErrorCode::Conflict)
        );
        must(adopt(adoption(receipt.bytes())).await, &publications);
        must(adopt(adoption(receipt.bytes())).await, &publications);
        return;
    }

    let mut reverse = run.clone();
    reverse.request_id = OpaqueId("fixture-reverse-apply".into());
    reverse.run_id = run_store::run_id(&reverse.request_id, &reverse.plan);
    reverse.attempt_id = OpaqueId("fixture-reverse-attempt".into());
    let reverse_effect = OpaqueId("fixture-reverse-effect".into());
    reverse.effect_id = Some(reverse_effect.clone());
    let reverse_receipt = must(
        freeze_receipt(&registry, &reverse, Some(3), &publications),
        &publications,
    );
    let reverse_table = || DispatchStatement::Reverse {
        witness: migra_adapter_postgres::ledger::ReverseWitness::Table(witness.clone()),
        origin: ScopedEffectOrigin {
            request: id(&run.request_id.0),
            run: id(&run.run_id.0),
            effect: id(&effect_id.0),
            revision: 2,
        },
    };
    let apply_reverse = || async {
        let (mut admitted, lease) = must(prepare(true).await, &publications);
        admitted
            .registration
            .scope
            .as_mut()
            .unwrap()
            .absent_relations
            .clear();
        dispatch(
            (admitted, lease),
            binding.clone(),
            reverse_table(),
            DispatchEffect {
                run: &reverse,
                receipt: &reverse_receipt,
                revision: 2,
                request: id(&reverse.request_id.0),
                effect_id: reverse_effect.clone(),
            },
            no_evidence,
            &publications,
        )
        .await
    };
    let insert = session
        .prepare(
            "INSERT INTO public.foreground_planned_table (id) VALUES (7)",
            &[],
            deadline,
        )
        .await
        .unwrap();
    session.execute(&insert, &[], deadline).await.unwrap();
    assert!(matches!(apply_reverse().await, Err(error) if error.code == ErrorCode::Conflict));
    let delete = session
        .prepare(
            "DELETE FROM public.foreground_planned_table WHERE id = 7",
            &[],
            deadline,
        )
        .await
        .unwrap();
    assert_eq!(
        session
            .execute(&delete, &[], deadline)
            .await
            .unwrap()
            .affected_rows,
        1
    );
    must(apply_reverse().await, &publications);
    must(apply_reverse().await, &publications);
    let check = session
        .prepare(
            "SELECT pg_catalog.to_regclass('public.foreground_planned_table') IS NULL",
            &[],
            deadline,
        )
        .await
        .unwrap();
    let absent = session
        .query(
            &check,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 32,
                total_bytes: 512,
            },
            deadline,
        )
        .await
        .unwrap();
    assert!(
        matches!(absent.rows(), [row] if matches!(row.as_slice(), [QueryValue::Boolean(true)]))
    );

    for sql in [
        "CREATE TABLE public.column_fixture (id INTEGER NOT NULL)",
        "INSERT INTO public.column_fixture (id) VALUES (41)",
    ] {
        let statement = session.prepare(sql, &[], deadline).await.unwrap();
        session.execute(&statement, &[], deadline).await.unwrap();
    }
    let (mut observer, _) = must(prepare(false).await, &publications);
    observer
        .registration
        .scope
        .as_mut()
        .unwrap()
        .absent_relations
        .clear();
    let witness = session
        .inspect_absent_column(
            scoped_target(&observer).unwrap(),
            &authority,
            3,
            ("public", "column_fixture"),
            "label",
            deadline,
        )
        .await
        .unwrap()
        .expect("exact column precondition");
    let mut column = run.clone();
    column.request_id = OpaqueId("fixture-add-column".into());
    column.run_id = run_store::run_id(&column.request_id, &column.plan);
    column.attempt_id = OpaqueId("fixture-column-attempt".into());
    let column_effect = OpaqueId("fixture-column-effect".into());
    column.effect_id = Some(column_effect.clone());
    let column_receipt = must(
        freeze_receipt(&registry, &column, Some(4), &publications),
        &publications,
    );
    let apply_column = |witness| async {
        let (mut admitted, lease) = must(prepare(true).await, &publications);
        admitted
            .registration
            .scope
            .as_mut()
            .unwrap()
            .absent_relations
            .clear();
        let statement = PayloadCodec.decode(PayloadClass::Transactional,
            br#"{"kind":"add_nullable_column","name":"label","scalar":"text","table":{"name":"column_fixture","schema":"public"}}"#,
            objects::limits(), SqlBuildLimits { statement_bytes: 65_536, columns: 1600 }).unwrap();
        dispatch(
            (admitted, lease),
            binding.clone(),
            DispatchStatement::NullableColumn { statement, witness },
            DispatchEffect {
                run: &column,
                receipt: &column_receipt,
                revision: 3,
                request: id(&column.request_id.0),
                effect_id: column_effect.clone(),
            },
            no_evidence,
            &publications,
        )
        .await
    };
    let mut changed_witness = witness.clone();
    changed_witness.relation.oid += 1;
    assert!(
        matches!(apply_column(changed_witness).await, Err(error) if error.code == ErrorCode::Conflict)
    );
    must(apply_column(witness.clone()).await, &publications);
    must(apply_column(witness).await, &publications);
    let observed = session
        .prepare(
            "SELECT id::bigint, label IS NULL FROM public.column_fixture",
            &[],
            deadline,
        )
        .await
        .unwrap();
    let result = session
        .query(
            &observed,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 32,
                total_bytes: 512,
            },
            deadline,
        )
        .await
        .unwrap();
    assert!(
        matches!(result.rows(), [row] if matches!(row.as_slice(), [QueryValue::Int64(41), QueryValue::Boolean(true)]))
    );
    let original_column = session
        .observe_reverse_witness(
            &authority,
            &id(&column.run_id.0),
            &id(&column_effect.0),
            true,
            deadline,
        )
        .await
        .unwrap_or_else(|_| panic!("could not read the added-column witness"))
        .expect("original column witness");
    assert!(
        session
            .inspect_reverse(&original_column, deadline)
            .await
            .unwrap()
    );
    assert!(
        session
            .observe_created_table(
                &authority,
                &id(&column.run_id.0),
                &id(&column_effect.0),
                deadline
            )
            .await
            .unwrap_or_else(|_| panic!("could not check the table witness slot"))
            .is_none()
    );

    let mut rollback = column.clone();
    rollback.request_id = OpaqueId("fixture-reverse-column".into());
    rollback.run_id = run_store::run_id(&rollback.request_id, &rollback.plan);
    rollback.attempt_id = OpaqueId("fixture-reverse-column-attempt".into());
    let rollback_effect = OpaqueId("fixture-reverse-column-effect".into());
    rollback.effect_id = Some(rollback_effect.clone());
    let receipt = must(
        freeze_receipt(&registry, &rollback, Some(5), &publications),
        &publications,
    );
    let reverse_column = || async {
        let (mut admitted, lease) = must(prepare(true).await, &publications);
        admitted
            .registration
            .scope
            .as_mut()
            .unwrap()
            .absent_relations
            .clear();
        dispatch(
            (admitted, lease),
            binding.clone(),
            DispatchStatement::Reverse {
                witness: original_column.clone(),
                origin: ScopedEffectOrigin {
                    request: id(&column.request_id.0),
                    run: id(&column.run_id.0),
                    effect: id(&column_effect.0),
                    revision: 4,
                },
            },
            DispatchEffect {
                run: &rollback,
                receipt: &receipt,
                revision: 4,
                request: id(&rollback.request_id.0),
                effect_id: rollback_effect.clone(),
            },
            no_evidence,
            &publications,
        )
        .await
    };
    let fill = session
        .prepare(
            "UPDATE public.column_fixture SET label = 'new information'",
            &[],
            deadline,
        )
        .await
        .unwrap();
    session.execute(&fill, &[], deadline).await.unwrap();
    assert!(
        !session
            .inspect_reverse(&original_column, deadline)
            .await
            .unwrap()
    );
    assert!(matches!(reverse_column().await, Err(error) if error.code == ErrorCode::Conflict));
    let clear = session
        .prepare(
            "UPDATE public.column_fixture SET label = NULL",
            &[],
            deadline,
        )
        .await
        .unwrap();
    session.execute(&clear, &[], deadline).await.unwrap();
    must(reverse_column().await, &publications);
    must(reverse_column().await, &publications);
    let remaining = session
        .prepare(
            "SELECT id::bigint FROM public.column_fixture",
            &[],
            deadline,
        )
        .await
        .unwrap();
    let rows = session
        .query(
            &remaining,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 32,
                total_bytes: 512,
            },
            deadline,
        )
        .await
        .unwrap();
    assert!(matches!(rows.rows(), [row] if matches!(row.as_slice(), [QueryValue::Int64(41)])));
    let expected_columns = serde_json::json!({"public":{"column_fixture":{
        "kind":"r", "persistence":"p", "partition":false, "row_security":false, "force_row_security":false,
        "columns":{"id":{"position":1,"type_schema":"pg_catalog","type":"int4","type_modifier":-1,
            "not_null":true,"has_default":false,"identity":"","generated":""}}
    }}});
    let mut baseline = run.clone();
    baseline.request_id = OpaqueId("fixture-existing-baseline".into());
    baseline.run_id = run_store::run_id(&baseline.request_id, &baseline.plan);
    baseline.attempt_id = OpaqueId("fixture-existing-baseline-attempt".into());
    let baseline_effect = OpaqueId("fixture-existing-baseline-effect".into());
    baseline.effect_id = Some(baseline_effect.clone());
    let receipt = must(
        freeze_receipt(&registry, &baseline, Some(6), &publications),
        &publications,
    );
    let record_baseline = |columns| async {
        let (mut admitted, lease) = must(prepare(true).await, &publications);
        admitted
            .registration
            .scope
            .as_mut()
            .unwrap()
            .absent_relations
            .clear();
        dispatch(
            (admitted, lease),
            binding.clone(),
            DispatchStatement::Baseline(columns),
            DispatchEffect {
                run: &baseline,
                receipt: &receipt,
                revision: 5,
                request: id(&baseline.request_id.0),
                effect_id: baseline_effect.clone(),
            },
            no_evidence,
            &publications,
        )
        .await
    };
    assert!(
        matches!(record_baseline(serde_json::json!({"public":{}})).await, Err(error) if error.code == ErrorCode::Conflict)
    );
    must(
        record_baseline(expected_columns.clone()).await,
        &publications,
    );
    must(record_baseline(expected_columns).await, &publications);
    let rows = session
        .query(
            &remaining,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 32,
                total_bytes: 512,
            },
            deadline,
        )
        .await
        .unwrap();
    assert!(matches!(rows.rows(), [row] if matches!(row.as_slice(), [QueryValue::Int64(41)])));
    assert!(
        session
            .prepare("SELECT label FROM public.column_fixture", &[], deadline)
            .await
            .is_err()
    );
    // The failed query invalidated the old session. The scope probe owns a
    // fresh session and the transition uses the same DB-wide migration guard.
    let mut observer = connect().await.unwrap();
    let create = observer
        .prepare("CREATE SCHEMA warehouse", &[], deadline)
        .await
        .unwrap();
    observer.execute(&create, &[], deadline).await.unwrap();
    let scope = |name: &str| {
        let selector = must(
            objects::freeze(
                &registry,
                "migra.data",
                serde_json::json!({"type":"postgresql.schemas","version":1,"names":[name]}),
                &publications,
            ),
            &publications,
        );
        migra_adapter_postgres::ledger::ScopeAdmission {
            project_id: OpaqueId("fixture-project".into()),
            scope_id: OpaqueId("warehouse".into()),
            revision: w::Revision("warehouse-r1".into()),
            extent: selector.artifact().clone(),
            schemas: vec![name.into()],
            graphs: vec![OpaqueId("warehouse-graph".into())],
        }
    };
    let desired = scope("warehouse");
    let overlap = scope("public");
    let scope_context = migra_app::execution::BootstrapContext {
        project_id: id("fixture-project"),
        scope_id: id("warehouse"),
        graph_id: None,
    };
    let desired_extent = w::raw_core::artifact(&desired.extent).unwrap();
    let overlap_extent = w::raw_core::artifact(&overlap.extent).unwrap();
    let target = |extent, schemas| ScopedLedgerTarget {
        endpoint: &endpoint,
        context: &scope_context,
        scope: extent,
        schemas,
        absent_relations: &[],
        codec: &codec,
    };
    let overlap_observed = observer
        .inspect_scope_transition(
            target(&overlap_extent, &overlap.schemas),
            &authority,
            &overlap,
            deadline,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!overlap_observed.eligible);
    let proposed = observer
        .inspect_scope_transition(
            target(&desired_extent, &desired.schemas),
            &authority,
            &desired,
            deadline,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(proposed.eligible && proposed.previous.is_none());
    assert_eq!(proposed.authority_revision, 6);
    let original = LedgerMutation {
        authority: authority.clone(),
        request_id: id("fixture-warehouse-scope"),
        meaning_digest: w::raw_core::digest(
            &w::codec::sha256(b"warehouse transition"),
            crate::plan_publication::MEANING,
        )
        .unwrap(),
        expected_authority_revision: 6,
        expected_record_revision: None,
        key: LedgerRecordKey::Effect {
            run_id: id("fixture-warehouse-run"),
            effect_id: id("fixture-warehouse-effect"),
        },
        record: b"warehouse scope receipt".to_vec(),
    };
    let acquired = DatabaseGuard::acquire(connect().await.unwrap(), deadline)
        .await
        .unwrap_or_else(|_| panic!("acquire fixture guard"));
    let Some(mut guarded) = acquired else {
        panic!("owned fixture guard");
    };
    assert!(matches!(
        guarded
            .prepare_scope_transition(
                original.clone(),
                target(&overlap_extent, &overlap.schemas),
                None,
                &overlap,
                deadline
            )
            .await
            .unwrap(),
        LedgerPreparation::Conflict
    ));
    let LedgerPreparation::Ready(pending) = guarded
        .prepare_scope_transition(
            original.clone(),
            target(&desired_extent, &desired.schemas),
            None,
            &desired,
            deadline,
        )
        .await
        .unwrap()
    else {
        panic!("eligible disjoint scope")
    };
    let LedgerWriteOutcome::Committed(receipt) = pending.commit(deadline).await else {
        panic!("scope commit");
    };
    assert_eq!(receipt.authority_revision, 7);
    assert!(
        matches!(guarded.prepare_scope_transition(original, target(&desired_extent, &desired.schemas),
        None, &desired, deadline).await.unwrap(), LedgerPreparation::Original(receipt)
        if receipt.authority_revision == 7 && receipt.record == b"warehouse scope receipt")
    );
    let active = observer
        .inspect_scope_transition(
            target(&desired_extent, &desired.schemas),
            &authority,
            &desired,
            deadline,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.previous.as_ref(), Some(&desired));
    guarded.release(deadline).await.unwrap();
    let existing = observer
        .prepare(
            "CREATE TABLE public.restore_existing (id bigint NOT NULL)",
            &[],
            deadline,
        )
        .await
        .unwrap();
    observer.execute(&existing, &[], deadline).await.unwrap();
    let existing = observer
        .prepare(
            "INSERT INTO public.restore_existing VALUES (41)",
            &[],
            deadline,
        )
        .await
        .unwrap();
    observer.execute(&existing, &[], deadline).await.unwrap();
    let data = "quoted 'text' with newline\nΩ";
    let restore = async |table_name: &str| {
        let table = migra_adapter_postgres::restore::TableRestore::admit(serde_json::from_value(serde_json::json!({
            "table":{"schema":"public","name":table_name}, "columns":[
                {"name":"id","scalar":"int64","nullable":false},{"name":"value","scalar":"text","nullable":true}
            ],
            "rows":[[{"type":"value","value":"-9223372036854775808"},{"type":"value","value":data}]]
        })).unwrap()).unwrap();
        let (mut admitted, lease) = must(prepare(true).await, &publications);
        admitted
            .registration
            .scope
            .as_mut()
            .unwrap()
            .absent_relations = vec![("public".into(), table_name.to_owned())];
        let mut run = run.clone();
        run.request_id = OpaqueId(format!("fixture-restore:{table_name}"));
        run.run_id = run_store::run_id(&run.request_id, &run.plan);
        let effect = OpaqueId(format!("fixture-restore-effect:{table_name}"));
        run.effect_id = Some(effect.clone());
        let receipt = must(
            freeze_receipt(&registry, &run, Some(8), &publications),
            &publications,
        );
        dispatch(
            (admitted, lease),
            binding.clone(),
            DispatchStatement::Restore(table),
            DispatchEffect {
                run: &run,
                receipt: &receipt,
                revision: 7,
                request: id(&run.request_id.0),
                effect_id: effect,
            },
            no_evidence,
            &publications,
        )
        .await
    };
    assert!(
        matches!(restore("restore_existing").await, Err(error) if error.code == ErrorCode::Conflict)
    );
    let kept = observer
        .prepare("SELECT id FROM public.restore_existing", &[], deadline)
        .await
        .unwrap();
    let reply = observer
        .query(
            &kept,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 256,
                total_bytes: 1024,
            },
            deadline,
        )
        .await
        .unwrap();
    assert!(matches!(reply.rows(), [row] if matches!(row.as_slice(), [QueryValue::Int64(41)])));
    must(restore("restored_rows").await, &publications);
    must(restore("restored_rows").await, &publications);
    let proof = observer
        .prepare("SELECT id, value FROM public.restored_rows", &[], deadline)
        .await
        .unwrap();
    let reply = observer
        .query(
            &proof,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 256,
                total_bytes: 1024,
            },
            deadline,
        )
        .await
        .unwrap();
    assert!(
        matches!(reply.rows(), [row] if matches!(row.as_slice(), [QueryValue::Int64(i64::MIN), QueryValue::Text(value)] if value == data))
    );
}

async fn verify_scope_removal(
    observer: &mut PgSession,
    writer: PgSession,
    endpoint: &Endpoint,
    codec: &PostgresRecordCodec,
    authority: AuthorityIdentity,
    prior: migra_adapter_postgres::ledger::ScopeAdmission,
    deadline: Instant,
) {
    let (wire, extent) =
        artifact(serde_json::json!({"type":"postgresql.schemas","version":1,"names":["public"]}));
    let next = migra_adapter_postgres::ledger::ScopeAdmission {
        revision: w::Revision(wire.digest.0.clone()),
        extent: wire,
        schemas: vec!["public".into()],
        ..prior.clone()
    };
    let context = BootstrapContext {
        project_id: id(&prior.project_id.0),
        scope_id: id(&prior.scope_id.0),
        graph_id: None,
    };
    let target = || ScopedLedgerTarget {
        endpoint,
        context: &context,
        scope: &extent,
        schemas: &next.schemas,
        absent_relations: &[],
        codec,
    };
    let observation = observer
        .inspect_scope_transition(target(), &authority, &next, deadline)
        .await
        .unwrap()
        .unwrap();
    assert!(observation.eligible);
    assert_eq!(observation.previous.as_ref(), Some(&prior));
    let mutation = LedgerMutation {
        authority,
        request_id: id("fixture-remove-unused-scope"),
        meaning_digest: w::raw_core::digest(
            &w::codec::sha256(b"release unused schema"),
            EFFECT_MEANING,
        )
        .unwrap(),
        expected_authority_revision: observation.authority_revision,
        expected_record_revision: None,
        key: LedgerRecordKey::Effect {
            run_id: id("scope-removal-run"),
            effect_id: id("scope-removal-effect"),
        },
        record: b"scope removal receipt".to_vec(),
    };
    let create = observer
        .prepare(
            "CREATE TABLE unused_fixture_scope.witness (id integer)",
            &[],
            deadline,
        )
        .await
        .unwrap();
    observer.execute(&create, &[], deadline).await.unwrap();
    let Some(mut writer) = DatabaseGuard::acquire(writer, deadline)
        .await
        .unwrap_or_else(|_| panic!("scope guard"))
    else {
        panic!("scope guard");
    };
    assert!(matches!(
        writer
            .prepare_scope_transition(mutation.clone(), target(), Some(&prior), &next, deadline)
            .await
            .unwrap(),
        LedgerPreparation::Conflict
    ));
    let drop_fixture = observer
        .prepare("DROP TABLE unused_fixture_scope.witness", &[], deadline)
        .await
        .unwrap();
    observer
        .execute(&drop_fixture, &[], deadline)
        .await
        .unwrap();
    let LedgerPreparation::Ready(pending) = writer
        .prepare_scope_transition(mutation.clone(), target(), Some(&prior), &next, deadline)
        .await
        .unwrap()
    else {
        panic!("empty extent can be released")
    };
    let LedgerWriteOutcome::Committed(receipt) = pending.commit(deadline).await else {
        panic!("commit scope removal");
    };
    assert_eq!(receipt.authority_revision, 2);
    assert!(matches!(
        writer.prepare_scope_transition(mutation, target(), Some(&prior), &next, deadline).await.unwrap(),
        LedgerPreparation::Original(replayed) if replayed.record == receipt.record
    ));
    writer.release(deadline).await.unwrap();
    let statement = observer
        .prepare(
            "SELECT pg_catalog.to_regnamespace('unused_fixture_scope') IS NOT NULL",
            &[],
            deadline,
        )
        .await
        .unwrap();
    let result = observer
        .query(
            &statement,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 32,
                total_bytes: 512,
            },
            deadline,
        )
        .await
        .unwrap();
    assert!(
        matches!(result.rows(), [row] if matches!(row.as_slice(), [QueryValue::Boolean(true)]))
    );
}
