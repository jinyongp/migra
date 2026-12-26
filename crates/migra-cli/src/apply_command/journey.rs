//! The product CLI performs the journey. The fixture provisions a private
//! release digest, a builtin profile and disposable database authorities.
use super::*;
use crate::{
    build_command,
    local_project_session::{self, Access},
    plan_publication::tests::{FixtureCli, admit_fixture_runtime},
};
use migra_app::storage::ProjectRecordWrite;
use migra_contracts::cli::SelectionInput;
use serde_json::{Value, json};

#[test]
#[ignore = "devtools run test:postgres-cli-journey provides a pinned disposable fixture"]
fn pinned_cli_retains_first_plan_and_run() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::Complete));
}

#[test]
#[ignore = "devtools run test:adapter-install provisions a pinned local fixture"]
fn pinned_fixture_admits_locked_builtin_adapter_bundle() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::LocalStore));
}

#[test]
#[ignore = "devtools run test:adapter-install provisions a pinned local fixture"]
fn pinned_fixture_inspects_and_compiles_with_a_locked_stdio_adapter() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::ExternalAdapter));
}

#[test]
#[ignore = "devtools run test:postgres-scope-cli provisions a pinned disposable database"]
fn pinned_cli_registers_a_disjoint_scope() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::Scope));
}

#[test]
#[ignore = "devtools run test:postgres-scope-removal-cli provisions a pinned disposable database"]
fn pinned_cli_releases_an_unused_scope_member() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::ScopeRemoval));
}

#[test]
#[ignore = "devtools run test:postgres-atomic-cli provisions a pinned disposable database"]
fn pinned_cli_commits_a_table_pair_as_one_atomic_effect() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::AtomicPair));
}

#[test]
#[ignore = "devtools run test:postgres-squash-cli provisions a pinned disposable database"]
fn pinned_cli_preserves_published_squash_lineage() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::Squash));
}

#[test]
#[ignore = "devtools run test:postgres-scenario provisions a pinned disposable fixture"]
fn pinned_cli_runs_an_owned_forward_scenario() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::Scenario));
}

#[test]
#[ignore = "devtools run test:postgres-sql-files-cli provisions a pinned disposable database"]
fn pinned_cli_continues_the_files_of_an_earlier_tool() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::SqlFiles));
}

#[test]
#[ignore = "devtools run test:postgres-sql-baseline-cli provisions a pinned disposable database"]
fn pinned_cli_starts_an_empty_schema_from_a_dump() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::SqlBaseline(Kept::OneRow)));
}

#[test]
#[ignore = "devtools run test:postgres-sql-rows-cli provisions a pinned disposable database"]
fn pinned_cli_keeps_a_row_for_each_file() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey(Journey::SqlBaseline(Kept::RowPerFile)));
}

/// How the tool that dumped its database keeps the versions of tern files.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Kept {
    OneRow,
    RowPerFile,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Journey {
    LocalStore,
    ExternalAdapter,
    Scope,
    ScopeRemoval,
    AtomicPair,
    Squash,
    Scenario,
    SqlFiles,
    SqlBaseline(Kept),
    Complete,
}

async fn journey(mode: Journey) {
    let files = PathBuf::from(std::env::var_os("MIGRA_PG_FIXTURE_FILES").unwrap());
    let binary = PathBuf::from(std::env::var_os("MIGRA_JOURNEY_CLI").unwrap());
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
    let source = files.join("checkout-journey");
    let home = files.join("home-journey");
    let state = home.join(".migra");
    private_dir(&source);
    private_dir(&home);
    let cli = FixtureCli {
        executable: &binary,
        source: &source,
        home: &home,
    };
    cli.invoke(&["init", "--project-id", "journey-project"]);
    let primary_schemas: &[&str] = if mode == Journey::ScopeRemoval {
        &["public", "unused_fixture_scope"]
    } else {
        &["public"]
    };
    fs::write(source.join("migra.toml"), format!(r#"kind = "migra.project"
project_id = "journey-project"
store_ref = "local"
sources = [{{ id = "authored", file = "change.toml" }}]
graphs = [{{ id = "fixture-graph", source_refs = ["authored"] }}]
environments = []
[[scopes]]
id = "fixture-scope"
adapter = "postgresql"
selector = {{ type = "postgresql.schemas", version = 1, names = {} }}
[[scopes]]
id = "warehouse-scope"
adapter = "postgresql"
selector = {{ type = "postgresql.schemas", version = 1, names = ["warehouse"] }}
[[connections]]
id = "fixture"
adapter = "postgresql"
endpoint = {{ kind = "tcp_database", host = "localhost", port = {}, database = "migra_fixture", user = "migra_fixture", tls = {{ kind = "verify_full", trust_ref = "fixture" }} }}
credential = {{ kind = "provider", provider = "local", reference = "fixture" }}
[[connections]]
id = "second-fixture"
adapter = "postgresql"
endpoint = {{ kind = "tcp_database", host = "localhost", port = {}, database = "migra_second_fixture", user = "migra_fixture", tls = {{ kind = "disabled", policy_ref = "fixture" }} }}
credential = {{ kind = "provider", provider = "local", reference = "fixture" }}
"#, json!(primary_schemas), address.port(), address.port())).unwrap();
    let declared = cli.invoke(&[
        "target",
        "register",
        "Fixture database",
        "--adapter",
        "postgresql",
        "--connection-ref",
        "fixture",
        "--scope-ref",
        "fixture-scope",
    ]);
    let target_id = declared["data"]["resource"]["id"]
        .as_str()
        .expect("registered target");
    let second = cli.invoke(&[
        "target",
        "register",
        "Second database",
        "--adapter",
        "postgresql",
        "--connection-ref",
        "second-fixture",
        "--scope-ref",
        "fixture-scope",
    ]);
    let second_target = second["data"]["resource"]["id"]
        .as_str()
        .expect("second registered target");
    let invocation = OpaqueId("pinned-cli-fixture-setup".into());
    let mut call = initialization_command::call(&invocation).unwrap();
    // The fixture keeps one storage context while independent CLI processes
    // run their own bounded invocations. Match the outer journey budget.
    call.deadline = Some(Instant::now() + Duration::from_secs(900));
    let catalog = Arc::new(DiagnosticCatalog::builtin().unwrap());
    let mut facts = catalog.input_facts(
        invocation,
        w::Program::Migra,
        vec!["plan".into(), "create".into()],
    );
    facts.origin = w::DiagnosticOrigin::Builtin {
        component: "migra-cli.pinned-fixture".into(),
    };
    let publications = Publications::new(
        catalog,
        Arc::new(DiagnosticArchive::new(4096, 8 * 1024 * 1024)),
        facts,
    )
    .unwrap();
    let registry = BuiltinRegistry::load(|failure: CodecFailure| CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let local_project_session::Session {
        owner,
        context,
        stores,
    } = must(
        local_project_session::open(
            initialization_command::native(&source),
            initialization_command::native(&state),
            call,
            &publications,
            Access::PublishArtifact,
        )
        .await,
        &publications,
    );
    let call = &context.call;
    let mut progress = Progress::default();
    let operation = id("fixture-install-profile");
    let freeze = |kind, value| {
        must(
            objects::freeze(&registry, kind, value, &publications),
            &publications,
        )
    };
    let runtime = freeze(
        "migra.data",
        json!({"fixture":"PostgreSQL builtin runtime"}),
    );
    let schema = freeze("migra.data", json!({"fixture":"builtin schema bundle"}));
    let worker_profile = freeze("migra.data", crate::worker_command::profile_document());
    let (payload_schema, operation_schema, receipt_schema) = schemas(&registry, &publications);
    let files_schema = freeze(
        "migra.schema",
        serde_json::from_str(w::postgres::MIGRATION_FILES_SCHEMA).unwrap(),
    );
    let files_schema: FixedSchema = (
        w::SchemaRef {
            id: "postgresql.migration.files.payload".into(),
            revision: 1,
            digest: files_schema.artifact().digest.clone(),
        },
        files_schema,
    );
    let descriptor = freeze(
        "migra.adapter",
        json!({
            "adapter_id":"migra.postgres","provider_id":"fixture-postgres","package":runtime.artifact(),
            "roles":["inspect","execute","bootstrap"],
            "operations":[{"key":{"namespace":"postgresql.schema","name":"transactional","semantic_revision":1},
                "payload_schema":payload_schema.0,"roles":["execute"],"supports_atomic_group":mode == Journey::AtomicPair,
                "supports_batch_chunk":false,"supports_state_satisfaction":false,"recovery_schema":receipt_schema.0},
                {"key":{"namespace":"postgresql.migration","name":"files","semantic_revision":1},
                "payload_schema":files_schema.0,"roles":["execute"],"supports_atomic_group":false,
                "supports_batch_chunk":false,"supports_state_satisfaction":false,"recovery_schema":receipt_schema.0}],
            "profiles":[{"profile_id":crate::execution_profile::POSTGRES_TCP_V1,
                "runtime_manifest":runtime.artifact(),
                "operations":[{"namespace":"postgresql.schema","name":"transactional","semantic_revision":1},
                    {"namespace":"postgresql.migration","name":"files","semantic_revision":1}],
                "capabilities":[],"requirements":schema.artifact()}],
        }),
    );
    for record in [
        &runtime,
        &schema,
        &payload_schema.1,
        &files_schema.1,
        &operation_schema.1,
        &receipt_schema.1,
        &descriptor,
        &worker_profile,
    ] {
        must(
            objects::publish(
                &stores,
                &registry,
                &operation,
                record,
                call,
                &publications,
                &mut progress,
            )
            .await,
            &publications,
        );
    }
    let profile = d::FixedRuntimeProfileRef {
        adapter_id: OpaqueId("migra.postgres".into()),
        descriptor: descriptor.artifact().clone(),
        profile_id: OpaqueId(crate::execution_profile::POSTGRES_TCP_V1.into()),
        runtime_manifest: runtime.artifact().clone(),
    };
    let profiles = json!({
            "cli_api_versions":[1],"installer_api_versions":[1],
            "schema_bundle":schema.artifact(),"reader_profiles":[{
                "id":profile.profile_id,"revision":1,"digest":runtime.artifact().digest,
            }],"writer_profiles":[],"control_profiles":[{
                "id":crate::worker_command::PROFILE_ID,"revision":1,"digest":worker_profile.artifact().digest,
            }],
    });
    let requirement = offline_cache::for_executable(&state, &binary, profiles);
    admit_fixture_runtime(owner.runtime(), &requirement, call);
    let mut lock = must(
        lock_command::read_lock(&registry, owner.roots(), &stores, call, &publications).await,
        &publications,
    )
    .document;
    let release = migra_host::cached_release::verify_cached_release(
        owner.roots().state(),
        &w::release::ExactVersion("1.2.3".into()),
        serde_json::from_value(json!(offline_cache::NATIVE_TARGET)).unwrap(),
        call,
    )
    .unwrap_or_else(|_| panic!("pinned runtime fixture"));
    lock.cli = Some(
        release
            .runtime_identity(1)
            .unwrap_or_else(|_| panic!("original runtime"))
            .pin()
            .clone(),
    );
    lock.profiles.push(profile.clone());
    let external = if matches!(mode, Journey::LocalStore | Journey::ExternalAdapter) {
        let external = fixture_external_adapter(
            &state,
            &registry,
            &stores,
            call,
            &publications,
            &mut progress,
        )
        .await;
        lock.profiles.push(external.0.clone());
        let reference = registry
            .contract(&w::commands::ContractId {
                kind: "migra.data".into(),
                revision: 1,
            })
            .unwrap()
            .clone();
        let schema = freeze("migra.schema", registry.schema_value(&reference).unwrap());
        must(
            objects::publish(
                &stores,
                &registry,
                &operation,
                &schema,
                call,
                &publications,
                &mut progress,
            )
            .await,
            &publications,
        );
        if mode == Journey::ExternalAdapter {
            lock.schemas.roots.push(reference.clone());
            lock.schemas.documents.push(d::ArtifactEntry {
                name: d::Name(reference.id.clone()),
                artifact: schema.artifact().clone(),
            });
            lock.writers.push(d::WriterBinding {
                id: OpaqueId("fixture-stdio-writer".into()),
                kind: d::WriterKind::External,
                component: d::PinnedComponent {
                    id: d::Name(external.0.adapter_id.0.clone()),
                    version: "2.0.0".into(),
                    manifest: external.0.descriptor.clone(),
                    assets: external.2.clone(),
                },
                input_schema: reference.clone(),
                output_schema: reference,
                allowed_effects: vec![],
            });
        }
        Some(external)
    } else {
        None
    };
    for (schema, object) in [
        &payload_schema,
        &files_schema,
        &operation_schema,
        &receipt_schema,
    ] {
        lock.schemas.roots.push(schema.clone());
        lock.schemas.documents.push(d::ArtifactEntry {
            name: d::Name(schema.id.clone()),
            artifact: object.artifact().clone(),
        });
    }
    for (kind, payload_schema) in [
        ("postgresql.schema.transactional", payload_schema.0),
        (w::postgres::MIGRATION_FILES, files_schema.0),
    ] {
        lock.operations.push(d::OperationRegistration {
            r#type: d::Name(kind.into()),
            version: d::PositiveInt(1),
            schema: operation_schema.0.clone(),
            payload_schema,
            profiles: vec![profile.profile_id.clone()],
            required_capabilities: vec![],
        });
    }
    let lock = freeze("migra.lock", serde_json::to_value(lock).unwrap());
    must(
        objects::publish(
            &stores,
            &registry,
            &operation,
            &lock,
            call,
            &publications,
            &mut progress,
        )
        .await,
        &publications,
    );
    let pin = must(
        build_command::retain(
            &stores,
            &operation,
            lock.artifact(),
            call,
            &publications,
            &mut progress,
        )
        .await,
        &publications,
    );
    must(
        build_command::effect(
            stores
                .projects
                .compare_put(ProjectRecordWrite {
                    operation_id: id("fixture-retain-profile-lock"),
                    project_id: stores.project_id().clone(),
                    key: lock_command::worktree_key(owner.roots()),
                    schema: w::raw_core::schema(lock.schema()).unwrap(),
                    payload: w::raw_core::artifact(lock.artifact()).unwrap(),
                    references: w::protocol::ProtocolCodec::new(&registry)
                        .artifact_references(lock.artifact(), lock.bytes(), objects::limits())
                        .unwrap(),
                    expected: c::ExpectedRevision::Absent,
                    runtime_pin_ids: vec![pin],
                    ctx: call.clone(),
                })
                .await,
            &publications,
            &mut progress,
        ),
        &publications,
    );
    fs::write(source.join("migra.lock.json"), lock.bytes()).unwrap();
    let adapters = cli.invoke(&["adapter", "list"]);
    assert_eq!(adapters["data"]["items"][0]["id"], "migra.postgres");
    assert_eq!(adapters["data"]["items"][0]["installed"], true);
    let adapter = cli.invoke(&["adapter", "show", "migra.postgres", "--version", "1.2.3"]);
    assert_eq!(adapter["data"]["trust"], "satisfied");
    let checked = cli.invoke(&["adapter", "check"]);
    assert_eq!(checked["data"]["checks"][0]["status"], "satisfied");
    let locked_install = cli.invoke(&["adapter", "install", "--locked"]);
    assert_eq!(
        locked_install["data"]["adapters"][0]["id"],
        "migra.postgres"
    );
    assert!(
        locked_install["data"]["reused"]
            .as_array()
            .is_some_and(|bytes| !bytes.is_empty())
    );
    fs::write(source.join("export-adapter.json"), serde_json::to_vec(&json!({
        "api_version": 1, "command": ["artifact", "export"],
        "body": {"artifact": {"type":"exact", "artifact": descriptor.artifact()}, "out": "adapter.migra"},
    })).unwrap()).unwrap();
    cli.invoke(&["artifact", "export", "--input", "export-adapter.json"]);
    let bundle_install = [
        "adapter",
        "install",
        "--bundle",
        "adapter.migra",
        "--request-id",
        "journey-builtin-adapter",
    ];
    let imported = cli.invoke(&bundle_install);
    assert_eq!(imported["data"]["adapters"][0]["installed"], true);
    assert_eq!(
        cli.invoke(&bundle_install)["data"]["receipt_ref"],
        imported["data"]["receipt_ref"]
    );
    assert_eq!(
        cli.invoke(&["request", "show", "journey-builtin-adapter"])["data"]["disposition"],
        "committed"
    );
    let adapter_lock = cli.invoke(&["lock", "check", "--adapter", "migra.postgres"]);
    assert_eq!(adapter_lock["condition_status"], "satisfied");
    if matches!(mode, Journey::LocalStore | Journey::ExternalAdapter) {
        let (external, registration, _) = external.expect("locked stdio fixture");
        fs::write(source.join("export-stdio.json"), serde_json::to_vec(&json!({
            "api_version": 1, "command": ["artifact", "export"],
            "body": {"artifact": {"type":"exact", "artifact": external.descriptor}, "out": "stdio.migra"},
        })).unwrap()).unwrap();
        cli.invoke(&["artifact", "export", "--input", "export-stdio.json"]);
        let install = [
            "adapter",
            "install",
            "--bundle",
            "stdio.migra",
            "--request-id",
            "journey-stdio-adapter",
        ];
        let installed = cli.invoke(&install);
        assert_eq!(installed["data"]["adapters"][0]["packaging"], "stdio");
        assert_eq!(installed["data"]["adapters"][0]["installed"], true);
        assert_eq!(
            cli.invoke(&install)["data"]["receipt_ref"],
            installed["data"]["receipt_ref"]
        );
        if mode == Journey::ExternalAdapter {
            check_external_inspection(&cli, &source);
            check_external_writer(&cli, &source);
            return;
        }
        let saved = fs::read(&registration).unwrap();
        fs::write(&registration, b"{}").unwrap();
        let rejected = [
            "adapter",
            "install",
            "--bundle",
            "stdio.migra",
            "--request-id",
            "journey-stdio-revoked",
        ];
        assert_eq!(cli.invoke_status(&rejected, 8)["effect_status"], "none");
        fs::write(&registration, saved).unwrap();
        let deletion = freeze(
            "migra.data",
            json!({"fixture":"explicit local prune target"}),
        );
        let publication = must(
            objects::publish(
                &stores,
                &registry,
                &id("journey-prune-source"),
                &deletion,
                call,
                &publications,
                &mut progress,
            )
            .await,
            &publications,
        );
        let pin = publication.publication_pin.unwrap();
        let evidence = pin.evidence_refs.clone();
        assert!(!evidence.is_empty());
        must(
            build_command::effect(
                stores
                    .pins
                    .transition(migra_app::storage::PinTransitionRequest {
                        operation_id: id("journey-release-prune-source"),
                        pin_id: w::raw_core::identity(&pin.id).unwrap(),
                        expected: w::raw_core::revision(&pin.revision).unwrap(),
                        next: w::storage::PinState::Released {
                            release_evidence: evidence.clone(),
                        },
                        evidence_refs: evidence
                            .iter()
                            .map(|item| w::raw_core::artifact(item).unwrap())
                            .collect(),
                        ctx: call.clone(),
                    })
                    .await,
                &publications,
                &mut progress,
            ),
            &publications,
        );
        drop(stores);
        drop(owner);
        check_rebase_authoring(&cli, &source);
        let capabilities = cli.invoke(&["capabilities"]);
        assert!(capabilities["data"]["live"].is_null());
        assert!(capabilities["data"]["static"].is_array());
        let refused = cli.invoke_status(&["capabilities", "--live"], 2);
        assert_eq!(refused["effect_status"], "none");
        assert!(refused["data"].is_null());
        check_local_prune(&cli, &source, deletion.artifact(), descriptor.artifact());
        return;
    }
    let selection = SelectionInput {
        target: Some(OpaqueId(target_id.into())),
        scope: Some(OpaqueId("fixture-scope".into())),
        graph: Some(OpaqueId("fixture-graph".into())),
        ..Default::default()
    };
    // Without this file the runner may not serve this checkout.
    let endpoint = w::codec::canonical_json(
        "migra/local-runner-control/1/jcs-rfc8785-v1",
        &json!({"host":owner.roots().host_id().as_str(),"runner":RUNNER}),
    )
    .unwrap()
    .digest;
    let runners = state.join("runners");
    let enrollment_dir = runners.join(&endpoint.0[7..]);
    private_dir(&runners);
    private_dir(&enrollment_dir);
    let enrollment = enrollment_dir.join("enrollment.json");
    private_file(&enrollment, &serde_json::to_vec(&json!({
        "runner":RUNNER,"project":"journey-project","worktree":owner.roots().worktree_id().as_str(),
        "declared_profile":worker_profile.artifact(),"runtime":requirement,
        "valid_until":"2099-01-01T00:00:00Z",
    })).unwrap());
    for (target, database) in [
        (target_id, "migra_fixture"),
        (second_target, "migra_second_fixture"),
    ]
    .into_iter()
    .take(match mode {
        Journey::Scope | Journey::ScopeRemoval | Journey::SqlFiles => 1,
        _ => 2,
    }) {
        let selected = SelectionInput {
            target: Some(OpaqueId(target.into())),
            ..selection.clone()
        };
        // The complete journey adopts its second database with business data.
        let authority = match mode {
            Journey::SqlFiles => Authority::AdoptForFiles,
            Journey::SqlBaseline(kept) if database == "migra_fixture" => Authority::AdoptTool(kept),
            Journey::Complete if database == "migra_second_fixture" => Authority::Adopt,
            _ => Authority::Initialize,
        };
        initialize_authority(
            (&files, &state),
            (address, major, database),
            &selected,
            &cli,
            authority,
            primary_schemas,
        )
        .await;
    }
    if mode == Journey::SqlFiles {
        return;
    }
    if let Journey::SqlBaseline(kept) = mode {
        let fresh = SelectionInput {
            target: Some(OpaqueId(second_target.into())),
            ..selection.clone()
        };
        check_sql_baseline(&cli, &files, (address, major), [&selection, &fresh], kept).await;
        if kept == Kept::RowPerFile {
            check_scope_change(&cli, (&files, &state), (address, major), primary_schemas).await;
        }
        return;
    }
    if mode == Journey::AtomicPair {
        let executable = cli.executable.to_owned();
        let source = cli.source.to_owned();
        let home = cli.home.to_owned();
        let second_target = second_target.to_owned();
        // Let the fixture runtime close its own PostgreSQL connections while
        // the independent pinned CLI checks exclusive use of the destination.
        tokio::task::spawn_blocking(move || {
            let cli = FixtureCli {
                executable: &executable,
                source: &source,
                home: &home,
            };
            check_atomic_table_pair(&cli, &selection, &second_target);
        })
        .await
        .unwrap();
        return;
    }
    if mode == Journey::ScopeRemoval {
        let (plan, selected, revision) = plan_scope_change(
            &cli,
            (&files, &state),
            (address, major),
            ("fixture", "migra_fixture"),
            (primary_schemas, &["public"]),
        )
        .await;
        let apply = [
            "apply",
            "--plan",
            &plan,
            "--request-id",
            "journey-contract-scope-apply",
        ];
        let result = cli.invoke(&apply);
        assert_eq!(result["data"]["run"]["status"], "succeeded");
        let receipt = &result["data"]["receipt_ref"];
        assert!(receipt.is_object());
        assert_eq!(&cli.invoke(&apply)["data"]["receipt_ref"], receipt);
        assert_eq!(
            &cli.invoke(&["request", "show", "journey-contract-scope-apply"])["data"]["receipt_ref"],
            receipt,
        );
        let status = inspect_live_status(
            &cli,
            &SelectionInput {
                graph: Some(OpaqueId("fixture-graph".into())),
                ..selected
            },
        );
        assert_eq!(status["authority_state"], "initialized");
        assert_eq!(status["selection"]["selection"]["scope_revision"], revision);
        return;
    }
    let warehouse = cli.invoke(&[
        "target",
        "register",
        "Warehouse schema",
        "--adapter",
        "postgresql",
        "--connection-ref",
        "fixture",
        "--scope-ref",
        "warehouse-scope",
    ]);
    let warehouse_id = warehouse["data"]["resource"]["id"].as_str().unwrap();
    let warehouse_revision = &warehouse["data"]["resource"]["scope_snapshots"][0]["revision"];
    let warehouse_selection = SelectionInput {
        target: Some(OpaqueId(warehouse_id.into())),
        scope: Some(OpaqueId("warehouse-scope".into())),
        graph: None,
        ..Default::default()
    };
    let incarnation = initialize_authority(
        (&files, &state),
        (address, major, "migra_fixture"),
        &warehouse_selection,
        &cli,
        Authority::Existing,
        &["warehouse"],
    )
    .await;
    let request = source.join("warehouse-scope.json");
    fs::write(&request, serde_json::to_vec(&json!({
        "api_version":1,"command":["plan","create"],"request_id":"journey-warehouse-scope",
        "body":{"intent":{"type":"scope","scope":"warehouse-scope","to_scope_revision":warehouse_revision},
            "selection":{"type":"scalar","selection":warehouse_selection}},
    })).unwrap()).unwrap();
    let scope_plan = cli.invoke(&["plan", "create", "--input", request.to_str().unwrap()]);
    assert_eq!(scope_plan["data"]["plan"]["intent"], "scope");
    let scope_id = scope_plan["data"]["plan"]["id"].as_str().unwrap();
    let scope_applied = cli.invoke(&["apply", "--plan", scope_id]);
    assert_eq!(scope_applied["data"]["run"]["status"], "succeeded");
    assert_eq!(
        cli.invoke(&["apply", "--plan", scope_id])["data"]["receipt_ref"],
        scope_applied["data"]["receipt_ref"]
    );
    let warehouse_state = cli.invoke(&[
        "inspect",
        "--target",
        warehouse_id,
        "--scope",
        "warehouse-scope",
        "--graph",
        "fixture-graph",
    ]);
    assert_eq!(
        warehouse_state["data"]["selection"]["selection"]["target_incarnation"],
        incarnation
    );
    assert_eq!(
        warehouse_state["data"]["selection"]["selection"]["scope_id"],
        "warehouse-scope"
    );
    let changes = cli.invoke(&["run", "list", "--target", warehouse_id]);
    assert!(
        changes["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|run| run["plan_id"] == scope_id)
    );
    let backup = freeze(
        "migra.data",
        json!({
            "kind":"migra.postgres_table_backup","version":1,"project_id":"journey-project",
            "table":{"schema":"warehouse","name":"restored_fixture"},
            "columns":[{"name":"id","scalar":"int64","nullable":false}],
            "rows":[[{"type":"value","value":"41"}]]
        }),
    );
    let restore_policy = freeze(
        "migra.data",
        json!({"kind":"migra.restore_absent_table","version":1}),
    );
    for item in [&backup, &restore_policy] {
        must(
            objects::publish(
                &stores,
                &registry,
                &id("fixture-restore-inputs"),
                item,
                call,
                &publications,
                &mut progress,
            )
            .await,
            &publications,
        );
    }
    let restore_selection = SelectionInput {
        graph: Some(OpaqueId("fixture-graph".into())),
        ..warehouse_selection
    };
    let pending_forward = (mode == Journey::Scope)
        .then(|| check_interleaved_scopes(&cli, &source, &selection, &restore_selection));
    fs::write(&request, serde_json::to_vec(&json!({
        "api_version":1,"command":["plan","create"],"request_id":"journey-restore-backup",
        "body":{"intent":{"type":"restore","backup":backup.artifact(),"new_writes_policy":restore_policy.artifact()},
            "selection":{"type":"scalar","selection":restore_selection}},
    })).unwrap()).unwrap();
    let restore = cli.invoke(&["plan", "create", "--input", request.to_str().unwrap()]);
    let restore_id = restore["data"]["plan"]["id"].as_str().unwrap();
    assert_eq!(restore["data"]["plan"]["intent"], "restore");
    let recorded = cli.invoke(&["apply", "--plan", restore_id]);
    assert_eq!(recorded["data"]["run"]["status"], "succeeded");
    assert_eq!(
        cli.invoke(&["apply", "--plan", restore_id])["data"]["receipt_ref"],
        recorded["data"]["receipt_ref"]
    );
    if let Some(pending_forward) = pending_forward {
        // This restore advances the authority but supplies no typed
        // single-table creation footprint. The next plan must treat the gap
        // as unresolved even though the physical schemas are disjoint.
        let status = inspect_live_status(&cli, &selection);
        assert_eq!(status["authority_state"], "initialized");
        assert_eq!(status["frontier"], json!([]));
        assert!(
            status["coverage"].as_array().unwrap().iter().any(|check| {
                check["code"] == "target_frontier" && check["status"] == "unknown"
            })
        );
        let refused = cli.invoke_status(
            &[
                "plan",
                "create",
                "--input",
                pending_forward.to_str().unwrap(),
            ],
            4,
        );
        assert_eq!(refused["effect_status"], "none");
        assert!(refused["data"].is_null());
        return;
    }
    let diagnosed = cli.invoke(&[
        "doctor",
        "--live",
        "--target",
        target_id,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    assert_eq!(diagnosed["effect_status"], "none");
    assert_eq!(diagnosed["data"]["repairs_performed"], false);
    assert!(
        diagnosed["data"]["gate"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["code"] == "target.authority" && entry["status"] == "satisfied")
    );
    let worktree_id = owner.roots().worktree_id().as_str().to_owned();
    drop(stores);
    drop(owner);

    fs::write(source.join("change.toml"), EDIT).unwrap();
    fs::write(source.join("payload.json"), PAYLOAD).unwrap();
    let draft = cli.invoke(&[
        "change",
        "new",
        "--name",
        "First table",
        "--source-file",
        "change.toml",
    ]);
    let draft_id = draft["data"]["resource"]["id"].as_str().unwrap();
    let revision = draft["data"]["resource"]["revision"].as_str().unwrap();
    let candidate = cli.invoke(&[
        "change",
        "build",
        draft_id,
        "--if-revision",
        revision,
        "--request-id",
        "journey-build",
    ]);
    if mode == Journey::Scenario {
        check_scenario(
            &cli,
            &state,
            &worktree_id,
            second_target,
            &candidate["data"]["candidate"],
        );
        return;
    }
    let request = source.join("plan-input.json");
    fs::write(&request, serde_json::to_vec(&json!({
        "api_version":1,"command":["plan","create"],"request_id":"journey-plan",
        "body":{"intent":{"type":"forward","to":{"type":"exact","artifact":candidate["data"]["candidate"]}},
            "selection":{"type":"scalar","selection":selection},"check":false},
    })).unwrap()).unwrap();
    let planned = cli.invoke(&["plan", "create", "--input", request.to_str().unwrap()]);
    let plan_id = planned["data"]["plan"]["id"]
        .as_str()
        .expect("created fixed plan");
    let first_plan = plan_id.to_owned();
    assert_eq!(planned["data"]["plan"]["has_changes"], true);
    let policy = cli.invoke(&["policy", "check", "--plan-id", plan_id]);
    assert_eq!(policy["condition_status"], "satisfied");
    assert_eq!(policy["data"]["decisions"][0]["result"], "allow");
    assert_eq!(policy["effect_status"], "none");
    let inspect_request = source.join("inspect-input.json");
    fs::write(
        &inspect_request,
        serde_json::to_vec(&json!({
            "api_version": 1, "command": ["inspect"],
            "body": {"selection": selection, "coverage": ["relations_and_columns"]},
        }))
        .unwrap(),
    )
    .unwrap();
    let inspection = cli.invoke(&["inspect", "--input", inspect_request.to_str().unwrap()]);
    assert_eq!(inspection["effect_status"], "none");
    assert!(inspection["data"]["observation_ref"]["digest"].is_string());
    let capabilities = cli.invoke(&[
        "capabilities",
        "--live",
        "--target",
        target_id,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    assert_eq!(capabilities["effect_status"], "none");
    let live = &capabilities["data"]["live"];
    assert_eq!(live["profile"]["digest"], profile.runtime_manifest.digest.0);
    assert!(live["coverage_ref"]["digest"].is_string());
    let checks = live["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|check| check["code"] == "profile" && check["status"] == "satisfied")
    );
    assert!(
        checks
            .iter()
            .any(|check| check["code"] == "session_affinity" && check["status"] == "unknown")
    );
    let verified = cli.invoke(&[
        "verify",
        "--target",
        target_id,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
        "--contract-ref",
        plan_id,
        "--predicate",
        "target.identity_scope_and_profile",
    ]);
    assert_eq!(verified["condition_status"], "satisfied");
    assert_eq!(verified["effect_status"], "none");
    assert_eq!(verified["data"]["gate"]["checks"][0]["status"], "satisfied");
    let shown = cli.invoke(&[
        "policy",
        "show",
        "--target",
        target_id,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    assert_eq!(shown["data"]["decisions"][0]["result"], "allow", "{shown}");
    let apply = ["apply", "--plan", plan_id, "--request-id", "journey-apply"];
    let applied = if mode == Journey::Complete {
        // Every finding of this plan is satisfied, so there is none to waive.
        assert_eq!(cli.invoke(&["waiver", "list"])["data"]["items"], json!([]));
        let refused = cli.invoke_status(
            &[
                "waiver",
                "request",
                "--plan-id",
                plan_id,
                "--finding",
                "target.identity_scope_and_profile",
                "--justification",
                "Nothing to waive.",
                "--expires-at",
                "2099-01-01T00:00:00Z",
            ],
            2,
        );
        assert!(refused.to_string().contains("waiver.finding"), "{refused}");
        let run = stop_reserved(&cli, &apply, "journey-apply");
        cli.invoke(&["run", "resume", &run])
    } else {
        cli.invoke(&apply)
    };
    if mode == Journey::Squash {
        check_squash_retirement(
            &cli,
            &source,
            plan_id,
            target_id,
            second_target,
            &candidate["data"]["candidate"],
        );
        return;
    }
    let run_id = applied["data"]["run"]["id"].as_str().expect("original run");
    let diff_request = source.join("diff-input.json");
    fs::write(&diff_request, serde_json::to_vec(&json!({
        "api_version": 1, "command": ["diff"],
        "body": {
            "left": {"type": "observation", "ref": inspection["data"]["observation_ref"]},
            "right": {"type": "live", "selection": selection, "coverage": ["relations_and_columns"]},
        },
    })).unwrap()).unwrap();
    let diff = cli.invoke(&["diff", "--input", diff_request.to_str().unwrap()]);
    assert!(
        diff["data"]["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| {
                change["path"] == "/relations_and_columns/public/cli_journey_table"
                    && change["change"] == "added"
            })
    );
    let shown = cli.invoke(&["run", "show", run_id]);
    assert_eq!(shown["data"]["run"]["status"], "succeeded");
    let requested = cli.invoke(&["request", "show", "journey-apply"]);
    let replay = cli.invoke(&["apply", "--plan", plan_id, "--request-id", "journey-apply"]);
    assert_eq!(requested["data"]["run_id"], run_id);
    assert_eq!(
        requested["data"]["receipt_ref"],
        shown["data"]["receipt_ref"]
    );
    assert_eq!(replay["data"]["receipt_ref"], shown["data"]["receipt_ref"]);
    assert_eq!(replay["data"]["replayed"], true);

    let payload = std::str::from_utf8(PAYLOAD)
        .unwrap()
        .replace("cli_journey_table", "cli_worker_table");
    fs::write(source.join("payload.json"), payload).unwrap();
    let revised = cli.invoke(&["change", "show", draft_id]);
    let revision = revised["data"]["revision"].as_str().unwrap();
    let candidate = cli.invoke(&[
        "change",
        "build",
        draft_id,
        "--if-revision",
        revision,
        "--request-id",
        "journey-worker-build",
    ]);
    fs::write(&request, serde_json::to_vec(&json!({
        "api_version":1,"command":["plan","create"],"request_id":"journey-worker-plan",
        "body":{"intent":{"type":"forward","to":{"type":"exact","artifact":candidate["data"]["candidate"]}},
            "selection":{"type":"scalar","selection":selection},"check":false},
    })).unwrap()).unwrap();
    let planned = cli.invoke(&["plan", "create", "--input", request.to_str().unwrap()]);
    let plan_id = planned["data"]["plan"]["id"].as_str().unwrap();
    let mut worker = WorkerProcess::serve(&cli);
    let detach = [
        "apply",
        "--plan",
        plan_id,
        "--detach",
        "--runner",
        RUNNER,
        "--request-id",
        "journey-detached",
    ];
    let accepted = worker.accept(&cli, &detach);
    assert_eq!(accepted["effect_status"], "none");
    let run_id = accepted["data"]["run"]["id"].as_str().unwrap();
    hold_project_catalog(&home, std::time::Duration::from_secs(1));
    let wait = cli.output(&["run", "wait", run_id, "--until", "completed"]);
    if !wait.status.success() {
        let worker_status = worker.0.try_wait().unwrap();
        if worker_status.is_none() {
            let _ = worker.0.kill();
        }
        worker.0.wait().unwrap();
        let (stdout, stderr) = worker.collect_output();
        panic!(
            "detached run wait exited {}\nwait stdout: {}\nwait stderr: {}\nworker status before cleanup: {worker_status:?}\nworker stdout: {stdout}\nworker stderr: {stderr}",
            wait.status,
            String::from_utf8_lossy(&wait.stdout),
            String::from_utf8_lossy(&wait.stderr)
        );
    }
    let completed: Value = serde_json::from_slice(&wait.stdout).unwrap();
    assert_eq!(completed["data"]["run"]["status"], "succeeded");
    fs::remove_file(enrollment).unwrap();
    let final_worker = worker.finish();
    assert_eq!(final_worker["data"]["state"], "stopped");
    let original = cli.invoke(&detach);
    assert_eq!(original["data"]["run"], accepted["data"]["run"]);
    assert_eq!(
        original["data"]["receipt_ref"],
        accepted["data"]["receipt_ref"]
    );
    assert_eq!(original["data"]["replayed"], true);
    let squash_command = [
        "squash",
        "create",
        "--from",
        first_plan.as_str(),
        "--to",
        plan_id,
        "--request-id",
        "journey-squash",
    ];
    let squash = cli.invoke(&squash_command);
    let manifest_id = squash["data"]["id"].as_str().unwrap();
    let prepared_revision = squash["data"]["catalog_revision"].as_str().unwrap();
    assert_eq!(squash["data"]["originals"].as_array().unwrap().len(), 2);
    assert_eq!(
        cli.invoke(&["squash", "check", manifest_id])["data"]["checks"][0]["status"],
        "satisfied"
    );
    cli.invoke_status(
        &[
            "squash",
            "create",
            "--from",
            plan_id,
            "--to",
            first_plan.as_str(),
        ],
        4,
    );
    let publish = [
        "squash",
        "publish",
        manifest_id,
        "--if-revision",
        prepared_revision,
        "--request-id",
        "journey-squash-publish",
    ];
    let published = cli.invoke(&publish);
    assert_eq!(published["data"]["resource"]["lifecycle"], "published");
    assert_eq!(cli.invoke(&publish)["data"]["replayed"], true);
    assert_eq!(
        cli.invoke(&["squash", "show", manifest_id])["data"],
        published["data"]["resource"]
    );
    assert_eq!(cli.invoke(&squash_command)["data"], squash["data"]);
    let restore = [
        "squash",
        "restore-source",
        manifest_id,
        "--request-id",
        "journey-restore-source",
    ];
    let reclaimed = cli.invoke(&restore);
    assert!(reclaimed["data"]["reused"].as_array().unwrap().len() > 2);
    assert_eq!(reclaimed["data"]["recovered"], json!([]));
    assert_eq!(cli.invoke(&restore)["data"], reclaimed["data"]);
    assert_eq!(
        cli.invoke(&["request", "show", "journey-restore-source"])["data"]["receipt_ref"],
        reclaimed["data"]["receipt_ref"]
    );
    let explained = cli.invoke(&[
        "squash",
        "explain",
        manifest_id,
        "--target",
        target_id,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    assert_eq!(
        explained["data"]["reusable_receipts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(explained["data"]["route"].is_null());
    let reversal = cli.invoke(&[
        "plan",
        "create",
        "--intent",
        "down",
        "--to",
        first_plan.as_str(),
        "--target",
        target_id,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    assert_eq!(reversal["data"]["plan"]["intent"], "down");
    let rollback = reversal["data"]["plan"]["id"].as_str().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut fixture_database = PgSession::connect(
        Endpoint {
            address: (*address.ip()).into(),
            port: address.port(),
            server_name: "localhost".into(),
            database: "migra_fixture".into(),
            user: "migra_fixture".into(),
            application_name: "migra rollback fixture".into(),
            connect_timeout: Duration::from_secs(5),
        },
        Password::new(fs::read(files.join("password")).unwrap()).unwrap(),
        Protection::Tls(
            TlsTrust::new(
                vec![fs::read(files.join("ca.der")).unwrap()],
                builtin_provider(),
            )
            .unwrap(),
        ),
        ServerRequirement {
            major,
            minimum_version_num: u32::from(major) * 10_000,
        },
        DriverLimits {
            statement_bytes: 65_536,
            parameters: 16,
            columns: 16,
            response_frame_bytes: 1_048_576,
            response_bytes: 4_194_304,
        },
        deadline,
    )
    .await
    .unwrap();
    let insert = fixture_database
        .prepare(
            "INSERT INTO public.cli_worker_table (id) VALUES (7)",
            &[],
            deadline,
        )
        .await
        .unwrap();
    fixture_database
        .execute(&insert, &[], deadline)
        .await
        .unwrap();
    cli.invoke_status(
        &[
            "apply",
            "--plan",
            rollback,
            "--request-id",
            "journey-nonempty-refusal",
        ],
        4,
    );
    let delete = fixture_database
        .prepare(
            "DELETE FROM public.cli_worker_table WHERE id = 7",
            &[],
            deadline,
        )
        .await
        .unwrap();
    assert_eq!(
        fixture_database
            .execute(&delete, &[], deadline)
            .await
            .unwrap()
            .affected_rows,
        1
    );
    cli.invoke_status(
        &[
            "apply",
            "--plan",
            rollback,
            "--request-id",
            "journey-same-rejected-plan",
        ],
        4,
    );
    let replanned = cli.invoke(&[
        "plan",
        "create",
        "--intent",
        "down",
        "--to",
        first_plan.as_str(),
        "--target",
        target_id,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    let rollback = replanned["data"]["plan"]["id"].as_str().unwrap();
    let apply_rollback = [
        "apply",
        "--plan",
        rollback,
        "--request-id",
        "journey-rollback",
    ];
    let reverted = cli.invoke(&apply_rollback);
    assert_eq!(reverted["data"]["run"]["status"], "succeeded");
    assert_eq!(
        cli.invoke(&apply_rollback)["data"]["receipt_ref"],
        reverted["data"]["receipt_ref"]
    );
    let both = fixture_database.prepare("SELECT pg_catalog.to_regclass('public.cli_journey_table') IS NOT NULL, pg_catalog.to_regclass('public.cli_worker_table') IS NULL", &[], deadline).await.unwrap();
    let tables = fixture_database
        .query(
            &both,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 16,
                total_bytes: 512,
            },
            deadline,
        )
        .await
        .unwrap();
    assert!(
        matches!(tables.rows(), [row] if matches!(row.as_slice(), [QueryValue::Boolean(true), QueryValue::Boolean(true)]))
    );
    let historical_squash = cli.invoke(&[
        "squash",
        "create",
        "--from",
        first_plan.as_str(),
        "--to",
        plan_id,
        "--request-id",
        "journey-squash-after-rollback",
    ]);
    assert_eq!(
        historical_squash["data"]["originals"],
        squash["data"]["originals"]
    );

    let payload = std::str::from_utf8(PAYLOAD)
        .unwrap()
        .replace("cli_journey_table", "cli_adopted_table");
    fs::write(source.join("payload.json"), payload).unwrap();
    let revised = cli.invoke(&["change", "show", draft_id]);
    let revision = revised["data"]["revision"].as_str().unwrap();
    let candidate = cli.invoke(&["change", "build", draft_id, "--if-revision", revision]);
    fs::write(&request, serde_json::to_vec(&json!({
        "api_version":1,"command":["plan","create"],"request_id":"journey-adoption-original-plan",
        "body":{"intent":{"type":"forward","to":{"type":"exact","artifact":candidate["data"]["candidate"]}},
            "selection":{"type":"scalar","selection":selection},"check":false},
    })).unwrap()).unwrap();
    let original = cli.invoke(&["plan", "create", "--input", request.to_str().unwrap()]);
    let original = original["data"]["plan"]["id"].as_str().unwrap();
    let original_receipt = cli.invoke(&[
        "apply",
        "--plan",
        original,
        "--request-id",
        "journey-adoption-original",
    ]);
    let package = cli.invoke(&["squash", "create", "--from", original, "--to", original]);
    let package_id = package["data"]["id"].as_str().unwrap();
    let package_rev = package["data"]["catalog_revision"].as_str().unwrap();
    cli.invoke(&[
        "squash",
        "publish",
        package_id,
        "--if-revision",
        package_rev,
    ]);
    let plan = cli.invoke(&[
        "plan",
        "create",
        "--intent",
        "adopt",
        "--squash",
        package_id,
        "--target",
        target_id,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    assert_eq!(plan["data"]["plan"]["intent"], "adopt");
    let adoption = plan["data"]["plan"]["id"].as_str().unwrap();
    let apply_adoption = ["apply", "--plan", adoption, "--request-id", "journey-adopt"];
    let adopted = cli.invoke(&apply_adoption);
    assert_eq!(adopted["data"]["run"]["status"], "succeeded");
    assert_ne!(
        adopted["data"]["receipt_ref"],
        original_receipt["data"]["receipt_ref"]
    );
    assert_eq!(
        cli.invoke(&apply_adoption)["data"]["receipt_ref"],
        adopted["data"]["receipt_ref"]
    );

    fs::write(
        source.join("payload.json"),
        serde_json::to_vec(&json!({
            "kind": "add_nullable_column", "name": "label", "scalar": "text",
            "table": { "schema": "public", "name": "cli_adopted_table" },
        }))
        .unwrap(),
    )
    .unwrap();
    let revised = cli.invoke(&["change", "show", draft_id]);
    let candidate = cli.invoke(&[
        "change",
        "build",
        draft_id,
        "--if-revision",
        revised["data"]["revision"].as_str().unwrap(),
    ]);
    fs::write(&request, serde_json::to_vec(&json!({
        "api_version":1,"command":["plan","create"],"request_id":"journey-column-plan",
        "body":{"intent":{"type":"forward","to":{"type":"exact","artifact":candidate["data"]["candidate"]}},
            "selection":{"type":"scalar","selection":selection},"check":false},
    })).unwrap()).unwrap();
    let planned = cli.invoke(&["plan", "create", "--input", request.to_str().unwrap()]);
    let plan_id = planned["data"]["plan"]["id"].as_str().unwrap();
    let added = cli.invoke(&[
        "apply",
        "--plan",
        plan_id,
        "--request-id",
        "journey-column-apply",
    ]);
    assert_eq!(added["data"]["run"]["status"], "succeeded");
    fs::write(&request, serde_json::to_vec(&json!({
        "api_version": 1, "command": ["plan", "create"], "request_id": "journey-column-repair-plan",
        "body": {"intent": {"type": "repair", "from_run": added["data"]["run"]["id"],
            "correction_evidence": [added["data"]["receipt_ref"]]}, "selection": {"type": "scalar", "selection": selection}},
    })).unwrap()).unwrap();
    let repair = cli.invoke(&["plan", "create", "--input", request.to_str().unwrap()]);
    assert_eq!(repair["data"]["plan"]["intent"], "repair");
    let repaired = cli.invoke(&[
        "apply",
        "--plan",
        repair["data"]["plan"]["id"].as_str().unwrap(),
    ]);
    assert_eq!(
        repaired["data"]["receipt_ref"],
        added["data"]["receipt_ref"]
    );
    let older_candidate = candidate["data"]["candidate"].clone();
    fs::write(&request, serde_json::to_vec(&json!({
        "api_version": 1, "command": ["plan", "create"], "request_id": "journey-reverse-column",
        "body": {"intent": {"type": "down"}, "selection": {"type": "scalar", "selection": selection}},
    })).unwrap()).unwrap();
    let reverse = cli.invoke(&["plan", "create", "--input", request.to_str().unwrap()]);
    assert_eq!(reverse["data"]["plan"]["intent"], "down");
    let reversed = cli.invoke(&[
        "apply",
        "--plan",
        reverse["data"]["plan"]["id"].as_str().unwrap(),
    ]);
    assert_eq!(reversed["data"]["run"]["status"], "succeeded");
    let state = cli.invoke(&["inspect", "--input", inspect_request.to_str().unwrap()]);
    fs::write(&request, serde_json::to_vec(&json!({
        "api_version": 1, "command": ["plan", "create"], "request_id": "journey-existing-baseline",
        "body": {
            "intent": {"type": "baseline", "state": state["data"]["observation_ref"],
                "management_scope": state["data"]["selection"]["selection"]["resolved_extent"]},
            "selection": {"type": "scalar", "selection": selection}
        }
    })).unwrap()).unwrap();
    let baseline = cli.invoke(&["plan", "create", "--input", request.to_str().unwrap()]);
    assert_eq!(baseline["data"]["plan"]["intent"], "baseline");
    assert_eq!(baseline["data"]["plan"]["has_changes"], true);
    let baseline_id = baseline["data"]["plan"]["id"].as_str().unwrap();
    let recorded = cli.invoke(&["apply", "--plan", baseline_id]);
    assert_eq!(recorded["data"]["run"]["status"], "succeeded");
    assert_eq!(
        cli.invoke(&["apply", "--plan", baseline_id])["data"]["receipt_ref"],
        recorded["data"]["receipt_ref"]
    );

    let payload = std::str::from_utf8(PAYLOAD)
        .unwrap()
        .replace("cli_journey_table", "cli_independent_targets");
    fs::write(source.join("payload.json"), payload).unwrap();
    let draft = cli.invoke(&["change", "show", draft_id]);
    let candidate = cli.invoke(&[
        "change",
        "build",
        draft_id,
        "--if-revision",
        draft["data"]["revision"].as_str().unwrap(),
    ]);
    let targets = json!([
        { "id": "tenant-eu", "target": second_target, "scope": "fixture-scope", "graph": "fixture-graph" },
        { "id": "regional-preview", "target": target_id, "scope": "fixture-scope", "graph": "fixture-graph" },
    ]);
    fs::write(&request, serde_json::to_vec(&json!({
        "api_version": 1, "command": ["plan", "create"], "request_id": "journey-target-set",
        "body": {"intent": {"type": "forward", "to": {"type":"exact", "artifact": candidate["data"]["candidate"] }},
            "selection": {"type": "targets", "targets": targets}},
    })).unwrap()).unwrap();
    let set = cli.invoke(&["plan", "create", "--input", request.to_str().unwrap()]);
    let children = set["data"]["children"].as_array().unwrap();
    assert_eq!(children[0]["input_id"], "tenant-eu");
    assert_eq!(children[1]["input_id"], "regional-preview");
    let first = &children[0]["child"];
    let second = &children[1]["child"];
    assert_ne!(
        first["selection"]["selection"]["physical_target_id"],
        second["selection"]["selection"]["physical_target_id"]
    );
    let first_id = first["id"].as_str().unwrap();
    let second_id = second["id"].as_str().unwrap();
    let executed_first = cli.invoke(&["apply", "--plan", first_id]);
    assert_eq!(executed_first["data"]["run"]["status"], "succeeded");
    let second_originals = cli.invoke(&["run", "list", "--target", target_id]);
    assert!(
        !second_originals["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|run| run["plan_id"] == second_id)
    );
    let executed_second = cli.invoke(&["apply", "--plan", second_id]);
    assert_eq!(executed_second["data"]["run"]["status"], "succeeded");
    assert_ne!(
        executed_first["data"]["run"]["id"],
        executed_second["data"]["run"]["id"]
    );

    fs::write(
        source.join("payload.json"),
        std::str::from_utf8(PAYLOAD)
            .unwrap()
            .replace("cli_journey_table", "cli_rebased_target"),
    )
    .unwrap();
    let mut draft = cli.invoke(&["change", "show", draft_id]);
    for (id, base, expected_exit) in [
        ("older", &older_candidate, 4),
        ("current", &candidate["data"]["candidate"], 0),
    ] {
        fs::write(&request, serde_json::to_vec(&json!({
            "api_version": 1, "command": ["change", "rebase"], "request_id": format!("journey-rebase-{id}"),
            "body": {"draft": draft_id, "if_revision": draft["data"]["revision"],
                "onto": {"type": "exact", "artifact": base}},
        })).unwrap()).unwrap();
        let rebased = cli.invoke(&["change", "rebase", "--input", request.to_str().unwrap()]);
        let new = cli.invoke(&[
            "change",
            "build",
            draft_id,
            "--if-revision",
            rebased["data"]["resource"]["revision"].as_str().unwrap(),
        ]);
        fs::write(&request, serde_json::to_vec(&json!({
            "api_version": 1, "command": ["plan", "create"], "request_id": format!("journey-rebased-plan-{id}"),
            "body": {"intent": {"type": "forward", "to": {"type": "exact", "artifact": new["data"]["candidate"]}},
                "selection": {"type": "scalar", "selection": selection}},
        })).unwrap()).unwrap();
        let planned = cli.invoke_status(
            &["plan", "create", "--input", request.to_str().unwrap()],
            expected_exit,
        );
        if expected_exit == 0 {
            let applied = cli.invoke(&[
                "apply",
                "--plan",
                planned["data"]["plan"]["id"].as_str().unwrap(),
            ]);
            assert_eq!(applied["data"]["run"]["status"], "succeeded");
        } else {
            assert_eq!(
                planned["diagnostics"][0]["code"], "migra.storage.transition_conflict",
                "{planned}"
            );
        }
        draft = cli.invoke(&["change", "show", draft_id]);
    }
}

async fn fixture_external_adapter<E: Fn(CodecFailure) -> CodecError>(
    state: &Path,
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> (
    d::FixedRuntimeProfileRef,
    std::path::PathBuf,
    Vec<d::ArtifactEntry>,
) {
    let freeze = |kind, value| {
        must(
            objects::freeze(registry, kind, value, publications),
            publications,
        )
    };
    let image =
        fs::read(std::env::var_os("MIGRA_STDIO_FIXTURE_IMAGE").expect("native fixture image"))
            .unwrap();
    let binary = crate::archive_file::blob_ref(&image);
    let executable = freeze("migra.data", json!({"fixture":"stdio image metadata"}));
    let runtime = freeze("migra.data", json!({"fixture":"stdio runtime"}));
    let cwd = must(
        crate::adapter_command::empty_working_directory(registry, publications),
        publications,
    );
    let limits = "1048576";
    let arguments = json!([]);
    let policy = freeze(
        "migra.data",
        json!({
            "kind": "migra.native_program_policy", "role": "adapter", "binary": binary,
            "input_limit": limits, "output_limit": limits, "executable": executable.artifact(),
            "runtime": runtime.artifact(), "cwd_snapshot": cwd.artifact(), "arguments": arguments,
            "environment_names": [], "public_environment": {},
        }),
    );
    let program = json!({
        "executable": executable.artifact(), "runtime":runtime.artifact(),
        "cwd_snapshot":cwd.artifact(), "arguments":arguments, "environment_names":[],
        "public_environment":{}, "policy":policy.artifact(),
    });
    let package = freeze(
        "migra.stdio_adapter_package",
        json!({
            "kind":"migra.stdio_adapter_package","version":"2.0.0","program":program,"binary":binary,
        }),
    );
    let descriptor = freeze(
        "migra.adapter",
        json!({
            "adapter_id":"zz.fixture","provider_id":"fixture","package":package.artifact(),
            "roles":["inspect", "writer"], "operations":[],
            "profiles":[{"profile_id":"stdio-fixture","runtime_manifest":runtime.artifact(),
                "operations":[],"capabilities":[],"requirements":runtime.artifact()}],
        }),
    );
    let path = w::codec::canonical_json(
        "migra/program-registration-path/1/jcs-rfc8785-v1",
        &json!({"program":executable.artifact()}),
    )
    .unwrap()
    .digest;
    let programs = state.join("trusted-programs");
    let registration = programs.join(&path.0[7..]);
    let bin = registration.join("image");
    for directory in [&programs, &registration, &bin] {
        private_dir(directory);
    }
    let filename = if cfg!(windows) {
        "program.exe"
    } else {
        "program"
    };
    private_file(&bin.join(filename), &image);
    let policy_file = registration.join("policy.json");
    private_file(&policy_file, &serde_json::to_vec(&json!({
        "program":program,"binary":binary,"role":"adapter","input_limit":limits,"output_limit":limits,
    })).unwrap());
    let operation = id("fixture-stdio-adapter");
    must(
        crate::documents::mutation::upload(
            stores,
            &operation,
            &binary,
            &image,
            call,
            publications,
            progress,
        )
        .await,
        publications,
    );
    for record in [&executable, &runtime, &cwd, &policy, &package, &descriptor] {
        must(
            objects::publish(
                stores,
                registry,
                &operation,
                record,
                call,
                publications,
                progress,
            )
            .await,
            publications,
        );
    }
    (
        d::FixedRuntimeProfileRef {
            adapter_id: OpaqueId("zz.fixture".into()),
            descriptor: descriptor.artifact().clone(),
            profile_id: OpaqueId("stdio-fixture".into()),
            runtime_manifest: runtime.artifact().clone(),
        },
        policy_file,
        vec![
            d::ArtifactEntry {
                name: d::Name("executable".into()),
                artifact: executable.artifact().clone(),
            },
            d::ArtifactEntry {
                name: d::Name("runtime".into()),
                artifact: runtime.artifact().clone(),
            },
        ],
    )
}

fn check_external_inspection(cli: &FixtureCli<'_>, source: &Path) {
    let config = source.join("migra.toml");
    let original = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{original}{}", r#"
[[scopes]]
id = "external-scope"
adapter = "zz.fixture"
selector = { type = "fixture.scope", version = 1, payload = { file = "fixture.json", bindings = {} } }
[[connections]]
id = "external-target"
adapter = "zz.fixture"
endpoint = { kind = "local_database", path = "fixture.db", profile_ref = "stdio-fixture" }
credential = { kind = "none" }
"#)).unwrap();
    let target = cli.invoke(&[
        "target",
        "register",
        "External fixture",
        "--adapter",
        "zz.fixture",
        "--connection-ref",
        "external-target",
        "--scope-ref",
        "external-scope",
    ]);
    let id = target["data"]["resource"]["id"].as_str().unwrap();
    let arguments = [
        "inspect",
        "--target",
        id,
        "--scope",
        "external-scope",
        "--graph",
        "fixture-graph",
    ];
    let inspected = cli.invoke(&arguments);
    assert_eq!(
        inspected["data"]["selection"]["selection"]["physical_target_id"], "external-fixture-db",
        "{inspected}"
    );
    assert_eq!(
        inspected["data"]["gate"]["checks"][0]["status"],
        "satisfied"
    );
    fs::write(&config, original).unwrap();
}

fn check_external_writer(cli: &FixtureCli<'_>, source: &Path) {
    fs::write(source.join("change.toml"), EDIT).unwrap();
    fs::write(source.join("payload.json"), PAYLOAD).unwrap();
    let draft = cli.invoke(&[
        "change",
        "new",
        "--name",
        "External writer draft",
        "--source-file",
        "change.toml",
    ]);
    let draft_id = draft["data"]["resource"]["id"].as_str().unwrap();
    let revision = draft["data"]["resource"]["revision"].as_str().unwrap();
    let arguments = [
        "change",
        "build",
        draft_id,
        "--if-revision",
        revision,
        "--execute-writer",
        "fixture-stdio-writer",
        "--request-id",
        "journey-external-build",
    ];
    let built = cli.invoke(&arguments);
    assert_eq!(built["outcome"], "succeeded");
    assert_eq!(
        cli.invoke(&arguments)["data"]["candidate"],
        built["data"]["candidate"]
    );
}

/// Holds the project catalog's write lock while a detached run goes on. The
/// runner has to wait for it, as it does for any other command.
fn hold_project_catalog(home: &Path, duration: std::time::Duration) {
    let mut connection = project_catalog(home);
    let lock = connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    std::thread::sleep(duration);
    lock.rollback().unwrap();
}

/// Starts `command` and kills it once its run is reserved, before the run can
/// go on. Gives back the run.
fn stop_reserved(cli: &FixtureCli<'_>, command: &[&str], request: &str) -> String {
    let mut catalog = project_catalog(cli.home);
    let runs = |catalog: &rusqlite::Connection| -> i64 {
        let sql = "SELECT count(*) FROM catalog_rows \
             WHERE instr(record, CAST('migra.run.run:' AS BLOB)) > 0";
        catalog.query_row(sql, [], |row| row.get(0)).unwrap()
    };
    let before = runs(&catalog);
    let mut child = cli.start(command);
    while runs(&catalog) == before {
        assert!(child.try_wait().unwrap().is_none(), "ended without a run");
    }
    // The run needs the catalog before it sends anything to the database.
    let lock = catalog
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    lock.rollback().unwrap();
    let run = cli.invoke(&["request", "show", request])["data"]["run_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let shown = cli.invoke(&["run", "show", &run]);
    assert_eq!(shown["data"]["run"]["status"], "accepted", "{shown}");
    run
}

fn project_catalog(home: &Path) -> rusqlite::Connection {
    let catalogs: Vec<_> = fs::read_dir(home.join(".migra"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            name.starts_with("project-") && name.ends_with(".sqlite")
        })
        .collect();
    let [catalog] = catalogs.as_slice() else {
        panic!("expected one project catalog: {catalogs:?}");
    };
    // Open it the way the catalog does: closing a connection that does not
    // persist the WAL deletes the WAL and shared memory under the worker.
    let connection = rusqlite::Connection::open_with_flags(
        catalog,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let mut persistent_wal = 1;
    connection
        .file_control(
            rusqlite::DEFAULT_NAME,
            rusqlite::FileControl::PersistWal(&mut persistent_wal),
        )
        .unwrap();
    // Wait out a write the worker may have in progress.
    connection
        .busy_timeout(std::time::Duration::from_secs(30))
        .unwrap();
    connection
}

const RUNNER: &str = "journey-runner";

struct WorkerProcess(std::process::Child);

impl WorkerProcess {
    /// Starts the runner and waits until it takes runs.
    fn serve(cli: &FixtureCli<'_>) -> Self {
        let mut worker = Self(cli.start(&["worker", "serve", "--runner", RUNNER]));
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if worker.0.try_wait().unwrap().is_some() {
                let final_state = worker.finish();
                panic!("worker stopped before serving: {final_state}");
            }
            let state = cli.invoke(&["worker", "show", RUNNER, "--live"]);
            if state["data"]["state"] == "serving" {
                return worker;
            }
            assert!(Instant::now() < deadline, "worker did not serve: {state}");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    /// Hands a run to the runner. When a slow runner does not take it in time,
    /// the same request asks again, as an operator would.
    #[track_caller]
    fn accept(&mut self, cli: &FixtureCli<'_>, detach: &[&str]) -> Value {
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let output = cli.output(detach).stdout;
            let answer: Value = serde_json::from_slice(&output).unwrap();
            if answer["data"]["run"]["status"] == "accepted" {
                return answer;
            }
            let late = answer.to_string().contains("worker.original-acceptance");
            let ended = self.0.try_wait().unwrap();
            assert!(
                late && ended.is_none() && Instant::now() < deadline,
                "worker {ended:?}: {answer}"
            );
        }
    }

    /// Waits for the runner to stop once its enrollment is gone.
    #[track_caller]
    fn finish(mut self) -> Value {
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "worker did not stop after enrollment withdrawal"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let (stdout, stderr) = self.collect_output();
        assert!(status.success(), "{stderr}\n{stdout}");
        serde_json::from_str(&stdout).unwrap()
    }

    fn collect_output(&mut self) -> (String, String) {
        use std::io::Read;
        let mut stderr = String::new();
        self.0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        let mut stdout = String::new();
        self.0
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        (stdout, stderr)
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const EDIT: &str = r#"kind = "migra.change"
dsl_version = 1
change_id = "journey_first_table"
resources = [{ name = "database", kind = "sql_database" }]
inputs = []
obligations = []
[[steps]]
id = "first"
kind = "invoke"
needs = []
[steps.operation]
type = "postgresql.schema.transactional"
version = 1
resource = "database"
effects = []
transaction = "required"
completion = "effect_receipt"
recovery = { strategy = "transaction_receipt", receipt_schema = "migra.plan_run_receipt" }
payload = { file = "payload.json", bindings = {} }
"#;
const PAYLOAD: &[u8] = br#"{"kind":"create_table","table":{"schema":"public","name":"cli_journey_table"},"columns":[{"name":"id","scalar":"int64","nullable":false}]}"#;

fn check_atomic_table_pair(cli: &FixtureCli<'_>, selection: &SelectionInput, second: &str) {
    let (header, create) = EDIT.split_once("[[steps]]").unwrap();
    let create = create.replace("[steps.operation]", "[steps.steps.operation]");
    let add = create
        .replace("id = \"first\"", "id = \"second\"")
        .replace("needs = []", "needs = [\"first\"]")
        .replace("payload.json", "add.json");
    fs::write(cli.source.join("change.toml"), format!(
        "{header}[[steps]]\nid = \"table-group\"\nkind = \"atomic\"\nresource = \"database\"\nneeds = []\nbindings = {{}}\noutputs = {{}}\n[[steps.steps]]{create}[[steps.steps]]{add}",
    )).unwrap();
    fs::write(cli.source.join("payload.json"), PAYLOAD).unwrap();
    fs::write(cli.source.join("add.json"), br#"{"kind":"add_nullable_column","table":{"schema":"public","name":"cli_journey_table"},"name":"label","scalar":"text"}"#).unwrap();
    let draft = cli.invoke(&[
        "change",
        "new",
        "--name",
        "Atomic table",
        "--source-file",
        "change.toml",
    ]);
    let id = draft["data"]["resource"]["id"].as_str().unwrap();
    let draft = cli.invoke(&["change", "show", id]);
    let built = cli.invoke(&[
        "change",
        "build",
        id,
        "--if-revision",
        draft["data"]["revision"].as_str().unwrap(),
    ]);
    let candidate = &built["data"]["candidate"];
    let input = cli.source.join("atomic-table-plan.json");
    let plan_args = ["plan", "create", "--input", input.to_str().unwrap()];
    fs::write(
        &input,
        serde_json::to_vec(&json!({
            "api_version":1,"command":["plan","create"],"request_id":"journey-atomic-plan",
            "body":{"intent":{"type":"forward","to":{"type":"exact","artifact":candidate}},
                "selection":{"type":"scalar","selection":selection}},
        }))
        .unwrap(),
    )
    .unwrap();
    let plan = cli.invoke(&plan_args);
    let plan_id = plan["data"]["plan"]["id"].as_str().unwrap();
    let apply = [
        "apply",
        "--plan",
        plan_id,
        "--request-id",
        "journey-atomic-apply",
    ];
    let receipt = cli.invoke(&apply);
    assert_eq!(receipt["data"]["run"]["status"], "succeeded");
    assert_eq!(
        cli.invoke(&apply)["data"]["receipt_ref"],
        receipt["data"]["receipt_ref"]
    );
    let status = inspect_live_status(cli, selection);
    assert_eq!(status["frontier"], json!([candidate]));
    let squash = cli.invoke(&[
        "squash", "create", "--mode", "optimize", "--from", plan_id, "--to", plan_id,
    ]);
    let id = squash["data"]["id"].as_str().unwrap();
    let check = cli.invoke(&["squash", "check", id]);
    assert!(
        check["data"]["unchecked_layers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|layer| {
                layer["layer"] == "squash.bootstrap_rewrite"
                    && layer["reason"]
                        .as_str()
                        .unwrap()
                        .contains("committed in one transaction")
            })
    );

    let bootstrap = cli.invoke(&[
        "squash",
        "create",
        "--mode",
        "bootstrap",
        "--from",
        plan_id,
        "--to",
        plan_id,
    ]);
    let package = &bootstrap["data"];
    let package_id = package["id"].as_str().unwrap();
    let selection_second = SelectionInput {
        target: Some(OpaqueId(second.into())),
        ..selection.clone()
    };
    let mut bootstrap_plan = json!({
        "api_version":1,"command":["plan","create"],"request_id":"journey-bootstrap-plan",
        "body":{"intent":{"type":"forward","to":{"type":"exact","artifact":package["manifest"]}},
            "selection":{"type":"scalar","selection":selection_second}},
    });
    let write_plan = |value: &Value| fs::write(&input, serde_json::to_vec(value).unwrap()).unwrap();
    write_plan(&bootstrap_plan);
    assert_eq!(cli.invoke_status(&plan_args, 4)["effect_status"], "none");
    cli.invoke(&[
        "squash",
        "publish",
        package_id,
        "--if-revision",
        package["catalog_revision"].as_str().unwrap(),
    ]);
    let checked = cli.invoke(&["squash", "check", package_id]);
    assert!(
        checked["data"]["checked_layers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|layer| layer == "squash.bootstrap_rewrite")
    );
    bootstrap_plan["body"]["selection"]["selection"] = serde_json::to_value(selection).unwrap();
    write_plan(&bootstrap_plan);
    assert_eq!(cli.invoke_status(&plan_args, 4)["effect_status"], "none");
    bootstrap_plan["body"]["selection"]["selection"] =
        serde_json::to_value(&selection_second).unwrap();
    let bootstrap = cli.invoke(&[
        "plan",
        "create",
        "--to",
        package_id,
        "--target",
        second,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
        "--request-id",
        "journey-bootstrap-plan",
    ]);
    let bootstrap = bootstrap["data"]["plan"]["id"].as_str().unwrap();
    let apply_bootstrap = [
        "apply",
        "--plan",
        bootstrap,
        "--request-id",
        "journey-bootstrap-apply",
    ];
    let applied_bootstrap = cli.invoke(&apply_bootstrap);
    assert_eq!(applied_bootstrap["data"]["run"]["status"], "succeeded");
    assert_ne!(
        applied_bootstrap["data"]["receipt_ref"],
        receipt["data"]["receipt_ref"]
    );
    assert_eq!(
        cli.invoke(&apply_bootstrap)["data"]["receipt_ref"],
        applied_bootstrap["data"]["receipt_ref"]
    );
    assert_eq!(
        cli.invoke(&["request", "show", "journey-bootstrap-apply"])["data"]["receipt_ref"],
        applied_bootstrap["data"]["receipt_ref"]
    );
    // A successor authored before squash still names the exact original base.
    fs::write(
        cli.source.join("change.toml"),
        EDIT.replace("journey_first_table", "bootstrap_successor"),
    )
    .unwrap();
    fs::write(
        cli.source.join("payload.json"),
        std::str::from_utf8(PAYLOAD)
            .unwrap()
            .replace("cli_journey_table", "cli_bootstrap_successor"),
    )
    .unwrap();
    let successor = cli.invoke(&[
        "change",
        "new",
        "--name",
        "Bootstrap successor",
        "--source-file",
        "change.toml",
    ]);
    let draft = &successor["data"]["resource"];
    write_plan(&json!({
        "api_version":1, "command":["change","rebase"], "request_id":"journey-bootstrap-rebase",
        "body":{"draft":draft["id"],"if_revision":draft["revision"],"onto":{"type":"exact","artifact":candidate}},
    }));
    let rebased = cli.invoke(&["change", "rebase", "--input", input.to_str().unwrap()]);
    let successor = cli.invoke(&[
        "change",
        "build",
        draft["id"].as_str().unwrap(),
        "--if-revision",
        rebased["data"]["resource"]["revision"].as_str().unwrap(),
    ]);
    write_plan(&json!({
        "api_version":1,"command":["plan","create"],"request_id":"journey-bootstrap-successor",
        "body":{"intent":{"type":"forward","to":{"type":"exact","artifact":successor["data"]["candidate"]}},
            "selection":{"type":"scalar","selection":selection_second}},
    }));
    assert_eq!(cli.invoke(&plan_args)["data"]["plan"]["ready"], true);

    let mut reverse_bootstrap = json!({
        "api_version":1,"command":["plan","create"],"request_id":"journey-bootstrap-reverse",
        "body":{"intent":{"type":"down"},"selection":{"type":"scalar","selection":selection_second}},
    });
    write_plan(&reverse_bootstrap);
    let rollback_plan = cli.invoke(&plan_args);
    let reverted = cli.invoke(&[
        "apply",
        "--plan",
        rollback_plan["data"]["plan"]["id"].as_str().unwrap(),
    ]);
    assert_eq!(reverted["data"]["run"]["status"], "succeeded");
    reverse_bootstrap["body"]["intent"] = bootstrap_plan["body"]["intent"].clone();
    reverse_bootstrap["request_id"] = json!("journey-bootstrap-rejected-after-reverse");
    write_plan(&reverse_bootstrap);
    assert_eq!(cli.invoke_status(&plan_args, 4)["effect_status"], "none");

    // Whole-table reversal uses the witness recorded after the last member.
    fs::write(
        &input,
        serde_json::to_vec(&json!({
            "api_version":1,"command":["plan","create"],"request_id":"journey-atomic-reverse-plan",
            "body":{"intent":{"type":"down"},"selection":{"type":"scalar","selection":selection}},
        }))
        .unwrap(),
    )
    .unwrap();
    let reverse = cli.invoke(&plan_args);
    let reversed = cli.invoke(&[
        "apply",
        "--plan",
        reverse["data"]["plan"]["id"].as_str().unwrap(),
    ]);
    assert_eq!(reversed["data"]["run"]["status"], "succeeded");

    fs::write(
        &input,
        serde_json::to_vec(&json!({
            "api_version":1,"command":["plan","create"],"request_id":"journey-atomic-later-plan",
            "body":{"intent":{"type":"forward","to":{"type":"exact","artifact":candidate}},
                "selection":{"type":"scalar","selection":selection}},
        }))
        .unwrap(),
    )
    .unwrap();
    let later = cli.invoke(&plan_args);
    let later_id = later["data"]["plan"]["id"].as_str().unwrap();
    assert_eq!(
        cli.invoke(&["apply", "--plan", later_id])["data"]["run"]["status"],
        "succeeded"
    );
    let later = cli.invoke(&[
        "squash", "create", "--mode", "optimize", "--from", later_id, "--to", later_id,
    ]);
    let check = cli.invoke(&["squash", "check", later["data"]["id"].as_str().unwrap()]);
    assert!(
        check["data"]["unchecked_layers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|layer| {
                layer["layer"] == "squash.bootstrap_rewrite"
                    && layer["reason"]
                        .as_str()
                        .unwrap()
                        .contains("first authority transaction")
            })
    );
}

fn check_scenario(
    cli: &FixtureCli<'_>,
    state: &Path,
    worktree: &str,
    target: &str,
    candidate: &Value,
) {
    let identity = cli.invoke(&[
        "inspect",
        "--target",
        target,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    let binding = &identity["data"]["selection"]["selection"];
    let suite = cli.source.join("fixture-test.toml");
    fs::write(&suite, format!(r#"kind = "migra.test_suite"
dsl_version = 1
suite_id = "private-forward"
[[scenarios]]
id = "first-table"
entry = {{ kind = "empty" }}
candidate = {{ kind = "artifact", artifact = {{ kind = "migra.candidate", format_revision = 1, digest = {}, byte_length = {} }} }}
fixtures = []
runner = {{ runtime_ref = "migra.builtin", executable = "migra", argv = [], cwd = "fixture", env = {{}}, effects = [] }}
expectations = [{{ kind = "success", phase = "migration" }}]
cleanup = {{kind = "retain" }}
checks = ["forward"]
"#, candidate["digest"], candidate["byte_length"])).unwrap();
    let fixture = "private-fixture";
    let suite = suite.to_str().unwrap();
    let declaration = cli.invoke(&["test", "list", "--suite", suite]);
    let command = [
        "test",
        "run",
        "--suite",
        suite,
        "--fixture",
        fixture,
        "--request-id",
        "fixture-test",
    ];
    let missing = cli.invoke_status(&command, 8);
    assert_eq!(missing["effect_status"], "none");
    let folder = state.join("fixtures");
    let key = migra_host::fixture_registration::enrollment_key(
        &id("journey-project"),
        &OpaqueId(fixture.into()),
    )
    .unwrap();
    let enrolled = folder.join(key);
    private_dir(&folder);
    private_dir(&enrolled);
    private_file(&enrolled.join("enrollment.json"), &serde_json::to_vec(&json!({
        "fixture_id": fixture, "project_id": "journey-project", "worktree_id": worktree,
        "suite": declaration["data"]["suite_ref"],
        "selection": {"target": target, "scope": "fixture-scope", "graph": "fixture-graph"},
        "physical_target_id": binding["physical_target_id"], "target_incarnation": binding["target_incarnation"],
        "valid_until": "2099-01-01T00:00:00Z",
    })).unwrap());
    let result = cli.invoke(&command);
    assert_eq!(result["data"]["fixture_retained"], true);
    assert_eq!(
        result["data"]["cases"][0]["assertion"]["checks"][0]["status"],
        "satisfied"
    );
    assert_eq!(
        result["data"]["cases"][0]["run_ids"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let again = cli.invoke(&command);
    assert_eq!(again["data"], result["data"]);
    assert_eq!(
        cli.invoke(&["request", "show", "fixture-test"])["data"]["receipt_ref"],
        result["data"]["result_ref"],
    );
}

fn check_squash_retirement(
    cli: &FixtureCli<'_>,
    source: &Path,
    original: &str,
    target: &str,
    second: &str,
    candidate: &Value,
) {
    let prepared = cli.invoke(&[
        "squash", "create", "--from", original, "--to", original, "--mode", "optimize",
    ]);
    let data = &prepared["data"];
    let id = data["id"].as_str().unwrap();
    let revision = data["catalog_revision"].as_str().unwrap();
    let check = cli.invoke(&["squash", "check", id]);
    assert_eq!(
        check["data"]["checked_layers"],
        json!(["squash.original_lineage"])
    );
    assert!(
        check["data"]["unchecked_layers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|layer| layer["layer"] == "squash.bootstrap_rewrite"
                && layer["reason"] == "requires_two_original_operations")
    );
    let published = cli.invoke(&["squash", "publish", id, "--if-revision", revision]);
    let revision = published["data"]["revision"].as_str().unwrap();
    assert_eq!(
        cli.invoke(&["squash", "check", id])["data"]["checked_layers"],
        json!(["squash.original_lineage", "squash.archive"])
    );

    let path = source.join("retire-request.json");
    let mut retire = json!({
        "api_version": 1, "command": ["squash", "retire"], "request_id": "fixture-retire-notice",
        "body": {"squash_id": id, "if_revision": revision,
            "support_policy": {"type": "exact", "artifact": data["validation"][1]}},
    });
    fs::write(&path, serde_json::to_vec(&retire).unwrap()).unwrap();
    let command = ["squash", "retire", "--input", path.to_str().unwrap()];
    let pending = cli.invoke(&command);
    assert_eq!(pending["data"]["resource"]["lifecycle"], "published");
    assert!(pending["data"]["resource"]["retirement_eligible_at"].is_string());
    let replay = cli.invoke(&command);
    assert_eq!(replay["data"]["replayed"], true);
    assert_eq!(pending["data"]["resource"], replay["data"]["resource"]);
    retire["request_id"] = json!("fixture-retire-early");
    retire["body"]["if_revision"] = pending["data"]["revision"].clone();
    fs::write(&path, serde_json::to_vec(&retire).unwrap()).unwrap();
    cli.invoke_status(&command, 4);

    let explained = cli.invoke(&[
        "squash",
        "explain",
        id,
        "--target",
        target,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    assert_eq!(
        explained["data"]["reusable_receipts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let restored = cli.invoke(&["squash", "restore-source", id]);
    assert!(restored["data"]["reused"].as_array().unwrap().len() > 1);

    let explain_second = [
        "squash",
        "explain",
        id,
        "--target",
        second,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ];
    let missing = cli.invoke_status(&explain_second, 6);
    assert_eq!(missing["data"]["gate"]["checks"][0]["status"], "unknown");
    assert_eq!(missing["data"]["reusable_receipts"], json!([]));
    assert_eq!(missing["diagnostics"][0]["code"], "migra.condition.unknown");
    let input = source.join("squash-local-history.json");
    fs::write(&input, serde_json::to_vec(&json!({
        "api_version":1,"command":["plan","create"],"request_id":"squash-other-plan",
        "body":{"intent":{"type":"forward","to":{"type":"exact","artifact":candidate}},
            "selection":{"type":"scalar","selection":{"target":second,"scope":"fixture-scope","graph":"fixture-graph"}},
            "check":false},
    })).unwrap()).unwrap();
    let plan = cli.invoke(&["plan", "create", "--input", input.to_str().unwrap()]);
    let local = cli.invoke(&[
        "apply",
        "--plan",
        plan["data"]["plan"]["id"].as_str().unwrap(),
    ]);
    let covered = cli.invoke(&explain_second);
    assert_eq!(covered["data"]["gate"]["checks"][0]["status"], "satisfied");
    assert_eq!(
        covered["data"]["reusable_receipts"],
        json!([local["data"]["receipt_ref"]])
    );
    assert_ne!(
        covered["data"]["reusable_receipts"],
        explained["data"]["reusable_receipts"]
    );
}

fn check_local_prune(
    cli: &FixtureCli<'_>,
    source: &Path,
    target: &w::ArtifactRef,
    pinned: &w::ArtifactRef,
) {
    let request = source.join("prune-input.json");
    let write = |id, artifact: &w::ArtifactRef| {
        fs::write(&request, serde_json::to_vec(&json!({
            "api_version":1,"command":["plan","create"],"request_id":id,
            "body":{"intent":{"type":"prune","scope":{"type":"objects",
                "objects":[{"type":"artifact_copy","artifact":artifact,"location_id":"project.objects"}]}},
                "selection":{"type":"storage"}}
        })).unwrap()).unwrap()
    };
    let arguments = ["plan", "create", "--input", request.to_str().unwrap()];
    write("journey-prune-pinned", pinned);
    let blocked = cli.invoke(&arguments);
    assert_eq!(blocked["data"]["plan"]["ready"], false);
    let blocked_id = blocked["data"]["plan"]["id"].as_str().unwrap();
    cli.invoke_status(&["apply", "--plan", blocked_id], 4);
    write("journey-prune-plan", target);
    let planned = cli.invoke(&arguments);
    assert_eq!(planned["data"]["plan"]["ready"], true);
    assert_eq!(planned["data"]["plan"]["intent"], "prune");
    let plan = planned["data"]["plan"]["id"].as_str().unwrap();
    assert_eq!(
        cli.invoke(&["plan", "show", plan])["data"]["summary"]["selection"],
        planned["data"]["plan"]["selection"]
    );
    write("journey-prune-current", target);
    let current = cli.invoke(&arguments);
    let stale = cli.invoke_status(&["apply", "--plan", plan], 4);
    assert_eq!(stale["effect_status"], "none");
    let plan = current["data"]["plan"]["id"].as_str().unwrap();
    let first = cli.invoke(&[
        "apply",
        "--plan",
        plan,
        "--request-id",
        "journey-prune-apply",
    ]);
    let replay = cli.invoke(&[
        "apply",
        "--plan",
        plan,
        "--request-id",
        "journey-prune-alias",
    ]);
    assert_eq!(first["data"]["run"]["status"], "succeeded");
    assert_eq!(replay["data"]["replayed"], true);
    assert_eq!(first["data"]["receipt_ref"], replay["data"]["receipt_ref"]);
    let run = first["data"]["run"]["id"].as_str().unwrap();
    assert_eq!(
        cli.invoke(&["run", "show", run])["data"]["receipt_ref"],
        first["data"]["receipt_ref"]
    );
    assert_eq!(
        cli.invoke(&["request", "show", "journey-prune-alias"])["data"]["receipt_ref"],
        first["data"]["receipt_ref"]
    );
    assert!(cli.invoke(&["plan", "list"])["data"]["items"].is_array());
    write("journey-after-prune", target);
    let refused = cli.invoke_status(&arguments, 4);
    assert!(refused["data"].is_null());
}

fn check_interleaved_scopes(
    cli: &FixtureCli<'_>,
    source: &Path,
    primary: &SelectionInput,
    secondary: &SelectionInput,
) -> PathBuf {
    fs::write(source.join("change.toml"), EDIT).unwrap();
    fs::write(source.join("payload.json"), PAYLOAD).unwrap();
    let draft = cli.invoke(&[
        "change",
        "new",
        "--name",
        "Interleaved scope fixture",
        "--source-file",
        "change.toml",
    ]);
    let draft_id = draft["data"]["resource"]["id"].as_str().unwrap();
    let request = source.join("interleaved-scope-plan.json");
    let write_plan = |id, candidate: &Value, selection: &SelectionInput| {
        fs::write(
            &request,
            serde_json::to_vec(&json!({
                "api_version":1,"command":["plan","create"],"request_id":id,
                "body":{"intent":{"type":"forward","to":{"type":"exact","artifact":candidate}},
                    "selection":{"type":"scalar","selection":selection}},
            }))
            .unwrap(),
        )
        .unwrap();
    };
    let plan_args = ["plan", "create", "--input", request.to_str().unwrap()];
    let build = || {
        let draft = cli.invoke(&["change", "show", draft_id]);
        cli.invoke(&[
            "change",
            "build",
            draft_id,
            "--if-revision",
            draft["data"]["revision"].as_str().unwrap(),
        ])["data"]["candidate"]
            .clone()
    };
    let apply = |id, candidate: &Value, selection: &SelectionInput| {
        write_plan(id, candidate, selection);
        let plan = cli.invoke(&plan_args);
        let plan_id = plan["data"]["plan"]["id"].as_str().unwrap();
        let result = cli.invoke(&["apply", "--plan", plan_id]);
        assert_eq!(result["data"]["run"]["status"], "succeeded");
        (plan_id.to_owned(), result["data"]["receipt_ref"].clone())
    };
    let payload = std::str::from_utf8(PAYLOAD).unwrap();
    let base = build();
    let (first, receipt) = apply("scope-primary-base", &base, primary);
    fs::write(
        source.join("payload.json"),
        payload
            .replace("public", "warehouse")
            .replace("cli_journey_table", "scope_other"),
    )
    .unwrap();
    apply("scope-secondary-change", &build(), secondary);
    fs::write(
        source.join("payload.json"),
        payload
            .replace("public", "warehouse")
            .replace("cli_journey_table", "scope_other_next"),
    )
    .unwrap();
    let secondary_next = build();
    fs::write(
        source.join("payload.json"),
        payload.replace("cli_journey_table", "scope_primary_anchor"),
    )
    .unwrap();
    let primary_anchor = build();

    let next = |id, schema, table, onto: &Value| {
        fs::write(
            source.join("payload.json"),
            payload
                .replace("public", schema)
                .replace("cli_journey_table", table),
        )
        .unwrap();
        let draft = cli.invoke(&["change", "show", draft_id]);
        let rebase = source.join("interleaved-scope-rebase.json");
        fs::write(
            &rebase,
            serde_json::to_vec(&json!({
                "api_version":1,"command":["change","rebase"],"request_id":id,
                "body":{"draft":draft_id,"if_revision":draft["data"]["revision"],
                    "onto":{"type":"exact","artifact":onto}},
            }))
            .unwrap(),
        )
        .unwrap();
        cli.invoke(&["change", "rebase", "--input", rebase.to_str().unwrap()]);
        build()
    };
    let child = next("scope-primary-rebase", "public", "scope_child", &base);
    apply("scope-primary-after-secondary", &child, primary);
    assert_eq!(
        cli.invoke(&["apply", "--plan", &first])["data"]["receipt_ref"],
        receipt
    );
    let reverse =
        |id| {
            fs::write(&request, serde_json::to_vec(&json!({
            "api_version":1,"command":["plan","create"],"request_id":id,
            "body":{"intent":{"type":"down"},"selection":{"type":"scalar","selection":primary}},
        })).unwrap()).unwrap();
            cli.invoke(&plan_args)["data"]["plan"]["id"]
                .as_str()
                .unwrap()
                .to_owned()
        };
    let stale = reverse("scope-reverse-before-secondary");
    apply("scope-secondary-before-reverse", &secondary_next, secondary);
    let primary_status = inspect_live_status(cli, primary);
    let secondary_status = inspect_live_status(cli, secondary);
    assert_eq!(primary_status["authority_state"], "initialized");
    assert_eq!(primary_status["frontier"], json!([child]));
    assert_eq!(secondary_status["frontier"], json!([secondary_next]));
    assert_ne!(
        primary_status["history_key"],
        secondary_status["history_key"]
    );
    let refusal = cli.invoke_status(
        &[
            "apply",
            "--plan",
            &stale,
            "--request-id",
            "scope-stale-reverse",
        ],
        4,
    );
    assert_eq!(refusal["effect_status"], "none");

    let plan = reverse("scope-reverse-after-secondary");
    let applied = cli.invoke(&["apply", "--plan", &plan]);
    assert_eq!(applied["data"]["run"]["status"], "succeeded");
    assert_eq!(
        cli.invoke(&["apply", "--plan", &plan])["data"]["receipt_ref"],
        applied["data"]["receipt_ref"]
    );
    write_plan(
        "scope-secondary-table-preserved",
        &secondary_next,
        secondary,
    );
    let still_present = cli.invoke_status(&plan_args, 4);
    assert_eq!(still_present["effect_status"], "none");
    assert_eq!(conflict_reason(&still_present), "target.relation-exists");

    apply(
        "scope-primary-before-unattributed",
        &primary_anchor,
        primary,
    );
    let grandchild = next(
        "scope-primary-next-rebase",
        "public",
        "scope_grandchild",
        &primary_anchor,
    );
    write_plan("scope-primary-after-unattributed", &grandchild, primary);
    request
}

fn inspect_live_status(cli: &FixtureCli<'_>, selection: &SelectionInput) -> Value {
    let status = cli.invoke(&[
        "status",
        "--live",
        "--target",
        &selection.target.as_ref().unwrap().0,
        "--scope",
        &selection.scope.as_ref().unwrap().0,
        "--graph",
        &selection.graph.as_ref().unwrap().0,
    ]);
    assert_eq!(status["effect_status"], "none");
    assert_eq!(status["data"]["consistency"]["type"], "live");
    status["data"]["items"][0].clone()
}

fn check_rebase_authoring(cli: &FixtureCli<'_>, source: &Path) {
    fs::write(source.join("change.toml"), EDIT).unwrap();
    fs::write(source.join("payload.json"), PAYLOAD).unwrap();
    let draft = cli.invoke(&[
        "change",
        "new",
        "--name",
        "Rebase draft",
        "--source-file",
        "change.toml",
    ]);
    let draft_id = draft["data"]["resource"]["id"].as_str().unwrap();
    let revision = draft["data"]["resource"]["revision"].as_str().unwrap();
    let original = cli.invoke(&["change", "build", draft_id, "--if-revision", revision]);
    let base = &original["data"]["candidate"];
    fs::write(
        source.join("payload.json"),
        std::str::from_utf8(PAYLOAD)
            .unwrap()
            .replace("cli_journey_table", "cli_rebased_table"),
    )
    .unwrap();
    let current = cli.invoke(&["change", "show", draft_id]);
    let request = source.join("rebase.json");
    let write_request = |id, revision| {
        fs::write(&request, serde_json::to_vec(&json!({
            "api_version": 1, "command": ["change", "rebase"], "request_id": id,
            "body": {"draft": draft_id, "if_revision": revision, "onto": {"type": "exact", "artifact": base}},
        })).unwrap()).unwrap();
    };
    let arguments = ["change", "rebase", "--input", request.to_str().unwrap()];
    write_request("rebase-stale", revision);
    let stale = cli.invoke_status(&arguments, 4);
    assert_eq!(
        stale["diagnostics"][0]["code"], "migra.storage.transition_conflict",
        "{stale}"
    );
    write_request(
        "rebase-original",
        current["data"]["revision"].as_str().unwrap(),
    );
    let rebased = cli.invoke(&arguments);
    let new = &rebased["data"]["resource"];
    assert_eq!(&new["base_candidate"], base);
    assert_ne!(new["revision"], current["data"]["revision"]);
    assert_eq!(cli.invoke(&arguments)["data"]["resource"], *new);
    assert_eq!(
        cli.invoke(&["request", "show", "rebase-original"])["data"]["receipt_ref"],
        rebased["data"]["receipt_ref"]
    );
    let next = cli.invoke(&[
        "change",
        "build",
        draft_id,
        "--if-revision",
        new["revision"].as_str().unwrap(),
    ]);
    assert_ne!(&next["data"]["candidate"], base);
    fs::write(
        &request,
        serde_json::to_vec(&json!({
            "api_version": 1, "command": ["artifact", "show"],
            "body": {"artifact": {"type": "exact", "artifact": next["data"]["candidate"]}},
        }))
        .unwrap(),
    )
    .unwrap();
    let shown = cli.invoke(&["artifact", "show", "--input", request.to_str().unwrap()]);
    assert!(shown["data"]["closure"].as_array().unwrap().contains(base));
}

type FixedSchema = (w::SchemaRef, w::protocol::FrozenProtocolArtifact);
fn schemas<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    publications: &Publications,
) -> (FixedSchema, FixedSchema, FixedSchema) {
    use w::commands::ContractId;
    let raw = serde_json::from_str(include_str!(
        "../../../migra-adapter-postgres/schemas/payloads-v1.schema.json"
    ))
    .unwrap();
    let payload = w::codec::schema_slice(&raw, "TransactionalPayload").unwrap();
    let freeze = |value| {
        must(
            objects::freeze(registry, "migra.schema", value, publications),
            publications,
        )
    };
    let payload_ref =
        w::semantic_json::schema_ref(&PayloadClass::Transactional.schema().unwrap()).unwrap();
    let schema = |id: &str| {
        let reference = registry
            .contract(&ContractId {
                kind: id.into(),
                revision: 1,
            })
            .unwrap();
        (
            reference.clone(),
            freeze(registry.schema_value(reference).unwrap()),
        )
    };
    (
        (payload_ref, freeze(payload)),
        schema("migra.operation"),
        schema("migra.plan_run_receipt"),
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Authority {
    /// Authority already exists; only the permission is given.
    Existing,
    /// Empty database initialized by an explicit baseline plan.
    Initialize,
    /// Database with business objects adopted through `--adopt-existing`.
    Adopt,
    /// The same, and the SQL files of its earlier tools continued.
    AdoptForFiles,
    /// Database the runner filled the way an earlier tool would, adopted with
    /// that tool's history.
    AdoptTool(Kept),
}

fn fixture_endpoint(address: SocketAddrV4, database: &str) -> Endpoint {
    Endpoint {
        address: (*address.ip()).into(),
        port: address.port(),
        server_name: "localhost".into(),
        database: database.into(),
        user: "migra_fixture".into(),
        application_name: "migra isolated journey bootstrap".into(),
        connect_timeout: Duration::from_secs(5),
    }
}

async fn fixture_session(
    endpoint: &Endpoint,
    (password, ca, major): (&[u8], &[u8], u16),
    deadline: Instant,
) -> PgSession {
    PgSession::connect(
        endpoint.clone(),
        Password::new(password.to_vec()).unwrap(),
        Protection::Tls(TlsTrust::new(vec![ca.to_vec()], builtin_provider()).unwrap()),
        ServerRequirement {
            major,
            minimum_version_num: u32::from(major) * 10_000,
        },
        DriverLimits {
            statement_bytes: 65_536,
            parameters: 16,
            columns: 16,
            response_frame_bytes: 1_048_576,
            response_bytes: 4_194_304,
        },
        deadline,
    )
    .await
    .unwrap()
}

/// Run one statement and give back the session it ran in.
async fn fixture_run(
    endpoint: &Endpoint,
    credentials: (&[u8], &[u8], u16),
    sql: &str,
) -> PgSession {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut session = fixture_session(endpoint, credentials, deadline).await;
    let command = session.prepare(sql, &[], deadline).await.unwrap();
    session.execute(&command, &[], deadline).await.unwrap();
    session
}

/// Wait until `count` finds something while `child` runs.
async fn until(
    endpoint: &Endpoint,
    credentials: (&[u8], &[u8], u16),
    count: &str,
    child: &mut std::process::Child,
) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while fixture_count(endpoint, credentials, count).await == 0 {
        assert!(child.try_wait().unwrap().is_none(), "ended before {count}");
        assert!(Instant::now() < deadline, "never saw {count}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Run `command`, whose commit the server keeps but never answers: it ends the
/// session while the commit waits for a standby that does not exist.
async fn lose_answer(
    cli: &FixtureCli<'_>,
    endpoint: &Endpoint,
    credentials: (&[u8], &[u8], u16),
    command: &[&str],
) {
    let set = async |sql: &str| {
        fixture_run(endpoint, credentials, sql).await;
        let reload = "SELECT count(pg_catalog.pg_reload_conf())::int8";
        assert_eq!(fixture_count(endpoint, credentials, reload).await, 1);
    };
    set("ALTER SYSTEM SET synchronous_standby_names = 'nobody'").await;
    let mut child = cli.start(command);
    let waiting = "SELECT count(*)::int8 FROM pg_catalog.pg_stat_activity \
         WHERE wait_event = 'SyncRep'";
    until(endpoint, credentials, waiting, &mut child).await;
    let ended = "SELECT count(pg_catalog.pg_terminate_backend(pid))::int8 \
         FROM pg_catalog.pg_stat_activity WHERE wait_event = 'SyncRep'";
    assert_eq!(fixture_count(endpoint, credentials, ended).await, 1);
    let lost = child.wait_with_output().unwrap();
    set("ALTER SYSTEM RESET synchronous_standby_names").await;
    let lost: Value = serde_json::from_slice(&lost.stdout).unwrap();
    assert_eq!(lost["effect_status"], "unknown", "{lost}");
}

async fn fixture_count(endpoint: &Endpoint, credentials: (&[u8], &[u8], u16), sql: &str) -> i64 {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut session = fixture_session(endpoint, credentials, deadline).await;
    let statement = session.prepare(sql, &[], deadline).await.unwrap();
    let rows = session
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
    let [row] = rows.rows() else {
        panic!("one count row")
    };
    let [QueryValue::Int64(count)] = row.as_slice() else {
        panic!("int8 count")
    };
    *count
}

/// Give a selection what `mode` says, with nothing but the CLI, and return the
/// incarnation of its history.
async fn initialize_authority(
    (files, state): (&Path, &Path),
    (address, major, database): (SocketAddrV4, u16, &str),
    selection: &SelectionInput,
    cli: &FixtureCli<'_>,
    mode: Authority,
    schemas: &[&str],
) -> String {
    let initialize = mode != Authority::Existing;
    let adopts = matches!(mode, Authority::Adopt | Authority::AdoptForFiles);
    let target_id = selection.target.as_ref().unwrap();
    let endpoint = fixture_endpoint(address, database);
    let ca = fs::read(files.join("ca.der")).unwrap();
    let password = fs::read(files.join("password")).unwrap();
    let credentials = (password.as_slice(), ca.as_slice(), major);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut session = fixture_session(&endpoint, credentials, deadline).await;
    let deadline = Instant::now() + Duration::from_secs(15);
    let identity = session.prepare(
        "SELECT system_identifier, d.oid::pg_catalog.int8 FROM pg_catalog.pg_control_system(), pg_catalog.pg_database AS d WHERE d.datname = pg_catalog.current_database()",
        &[], deadline,
    ).await.unwrap();
    let rows = session
        .query(
            &identity,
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
    let [row_identity] = rows.rows() else {
        panic!("fixture database identity")
    };
    let [QueryValue::Int64(cluster), QueryValue::Int64(oid)] = row_identity.as_slice() else {
        panic!("fixture physical fields")
    };
    let mut bytes = cluster.to_be_bytes().to_vec();
    bytes.extend_from_slice(&u32::try_from(*oid).unwrap().to_be_bytes());
    let digest = w::codec::domain_digest("migra/postgresql-database-identity/1", &bytes).unwrap();
    let physical = format!("postgresql:{}", &digest.0[7..]);
    if schemas == ["warehouse"] {
        let command = session
            .prepare("CREATE SCHEMA warehouse", &[], deadline)
            .await
            .unwrap();
        session.execute(&command, &[], deadline).await.unwrap();
    }
    if adopts {
        for sql in [
            "CREATE TABLE public.adopted_orders (id bigint PRIMARY KEY, note text NOT NULL)",
            "INSERT INTO public.adopted_orders VALUES (1, 'before adoption')",
            "CREATE FUNCTION public.adopted_touch() RETURNS trigger LANGUAGE plpgsql \
             AS $$BEGIN RETURN NEW; END$$",
            "CREATE TRIGGER adopted_orders_touch BEFORE UPDATE ON public.adopted_orders \
             FOR EACH ROW EXECUTE FUNCTION public.adopted_touch()",
            // More columns than one record holds.
            "DO $$BEGIN FOR n IN 1..60 LOOP EXECUTE format('CREATE TABLE public.adopted_%s (%s)', n, \
             (SELECT string_agg(format('c%s text', c), ', ') FROM generate_series(1, 20) AS c)); \
             END LOOP; END$$",
            // An earlier tool's ledger outside the registered schemas.
            "CREATE SCHEMA legacy",
            "CREATE TABLE legacy.schema_migrations (version bigint PRIMARY KEY, \
             dirty boolean NOT NULL)",
            "INSERT INTO legacy.schema_migrations VALUES (3, false)",
            // SQLx 0.8.6 creates its ledger where search_path points.
            "CREATE TABLE public._sqlx_migrations (version BIGINT PRIMARY KEY, \
             description TEXT NOT NULL, installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), \
             success BOOLEAN NOT NULL, checksum BYTEA NOT NULL, execution_time BIGINT NOT NULL)",
        ] {
            let command = session.prepare(sql, &[], deadline).await.unwrap();
            session.execute(&command, &[], deadline).await.unwrap();
        }
        use sha2::{Digest as _, Sha384};
        let file = "CREATE TABLE sqlx_note (id bigint);\n";
        fs::create_dir_all(cli.source.join("sqlx")).unwrap();
        fs::write(cli.source.join("sqlx/20240101000000_init.sql"), file).unwrap();
        fs::write(cli.source.join("sqlx/20240102000000_next.sql"), file).unwrap();
        let hex: String = Sha384::digest(file.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let insert = format!(
            "INSERT INTO public._sqlx_migrations VALUES (20240101000000, 'init', \
             '2024-01-01 00:00:00.123456+00', true, decode('{hex}', 'hex'), 1500)"
        );
        let command = session.prepare(&insert, &[], deadline).await.unwrap();
        session.execute(&command, &[], deadline).await.unwrap();
    }
    drop(session);
    let policy = policy_directory(state, selection);
    let secrets = policy.join("credentials");
    let file = |name: &str| files.join(name).to_str().unwrap().to_owned();
    let (secret, authority) = (file("password"), file("ca.pem"));
    // The second database is reached in plaintext at a loopback address, the
    // others over TLS at the address their name has.
    let plaintext = database == "migra_second_fixture";
    let access = if plaintext {
        ["--secret-file", &secret, "--address", "127.0.0.1"]
    } else {
        ["--secret-file", &secret, "--ca-file", &authority]
    };
    if initialize && !plaintext {
        let password = std::str::from_utf8(&password).unwrap();
        let empty = mode == Authority::Initialize;
        check_refusals(cli, selection, (state, password), &access, empty);
    }
    let allow = match mode {
        Authority::Existing => &["--allow-apply"][..],
        Authority::AdoptTool(_) => &["--allow-initialize", "--allow-apply"],
        _ => &["--allow-initialize"],
    };
    let allowed = authorize(cli, selection, &[&access[..], allow].concat(), 0);
    let data = &allowed["data"];
    assert_eq!(data["physical_target_id"], physical, "{allowed}");
    let incarnation = data["target_incarnation"].as_str().unwrap().to_owned();
    if !initialize {
        // The history does not have what a plan is about to add to it.
        assert_eq!(data["authority_state"], "initialized", "{allowed}");
        assert_eq!(data["missing_from_history"], true, "{allowed}");
        return incarnation;
    }
    assert_eq!(data["authority_state"], "uninitialized", "{allowed}");
    let adopt = |request: &str| {
        [
            "plan",
            "create",
            "--adopt-existing",
            "--target",
            &target_id.0,
            "--scope",
            "fixture-scope",
            "--graph",
            "fixture-graph",
            "--request-id",
            request,
        ]
        .map(String::from)
    };
    fn strings(values: &[String]) -> Vec<&str> {
        values.iter().map(String::as_str).collect()
    }
    if let Authority::AdoptTool(kept) = mode {
        let (layout, columns) = match kept {
            Kept::OneRow => ("checkpoint", json!({"key":["version"]})),
            Kept::RowPerFile => (
                "entries",
                json!({"key":["version"],"checksum":{"column":"file_sha256",
                    "algorithm":"sha256","scope":"file_bytes","encoding":"text"}}),
            ),
        };
        fs::write(
            cli.source.join("tool-map.json"),
            serde_json::to_vec(&json!({
                "kind":"migra.external_history_table_map","format_revision":1,
                "source_id":"tool","table":{"schema":"public","name":"schema_version"},
                "layout":layout,"columns":columns
            }))
            .unwrap(),
        )
        .unwrap();
        let mut args = adopt("journey-adopt-tool-plan").to_vec();
        args.extend(["--history-table-map".into(), "tool-map.json".into()]);
        let plan = cli.invoke(&strings(&args));
        let plan = plan["data"]["plan"]["id"].as_str().unwrap();
        let command = [
            "apply",
            "--plan",
            plan,
            "--request-id",
            "journey-adopt-tool",
        ];
        let adopted = cli.invoke(&command);
        assert_eq!(adopted["data"]["run"]["status"], "succeeded", "{adopted}");
    } else if adopts {
        let business =
            "SELECT count(*)::int8 FROM public.adopted_orders WHERE note = 'before adoption'";
        let authority =
            "SELECT count(*)::int8 FROM pg_catalog.pg_namespace WHERE nspname = '_migra'";
        fs::write(
            cli.source.join("legacy-map.json"),
            serde_json::to_vec(&json!({
                "kind":"migra.external_history_table_map","format_revision":1,
                "source_id":"legacy","table":{"schema":"legacy","name":"schema_migrations"},
                "layout":"checkpoint","columns":{"key":["version"],"dirty":"dirty"}
            }))
            .unwrap(),
        )
        .unwrap();
        let mapped = |request: &str| {
            let mut args = adopt(request).to_vec();
            args.extend(["--history-table-map".into(), "legacy-map.json".into()]);
            // The only registered schema holds the SQLx ledger.
            args.extend([
                "--sqlx-history".into(),
                "--sqlx-migrations-dir".into(),
                "sqlx".into(),
            ]);
            args
        };
        // A ledger outside the registered schemas needs the operator's allowance.
        let unallowed = cli.invoke_status(&strings(&mapped("journey-adopt-unallowed")), 3);
        assert_eq!(unallowed["effect_status"], "partial", "{unallowed}");
        assert_eq!(
            unallowed["diagnostics"][0]["parameters"]["action"]["value"],
            "adoption.ledger-not-allowed",
            "{unallowed}"
        );
        // A wrong password reads differently from a server out of reach.
        fs::write(secrets.join("password"), "not-the-password").unwrap();
        let refused = cli.invoke_status(&strings(&mapped("journey-adopt-sign-in")), 8);
        assert_eq!(
            refused["diagnostics"][0]["parameters"]["dependency"]["value"], "connection.sign-in",
            "{refused}"
        );
        fs::write(secrets.join("password"), &password).unwrap();
        assert_eq!(fixture_count(&endpoint, credentials, authority).await, 0);
        let written: Value =
            serde_json::from_slice(&fs::read(policy.join("policy.json")).unwrap()).unwrap();
        private_file(
            &policy.join("external-history-policy.json"),
            &serde_json::to_vec(&json!({
                "format_revision":1,"target_binding":written["target"]["binding"],
                "target_revision":written["target"]["binding_revision"],
                "graph_id":"fixture-graph",
                "valid_until":"2099-01-01T00:00:00Z",
                "tables":[{"schema":"legacy","table":"schema_migrations",
                    "columns":["version","dirty"]}]
            }))
            .unwrap(),
        );
        // --sqlx-schema names where the deployment's search_path put the
        // ledger; `legacy` is allowed only for the mapped table.
        let mut elsewhere = mapped("journey-adopt-sqlx-schema");
        elsewhere.extend(["--sqlx-schema".into(), "legacy".into()]);
        let denied = cli.invoke_status(&strings(&elsewhere), 3);
        assert_eq!(denied["effect_status"], "partial", "{denied}");
        let plan_request = format!("journey-adopt-plan:{database}");
        let plan_args = mapped(&plan_request);
        let plan = cli.invoke(&strings(&plan_args));
        assert_eq!(plan["data"]["plan"]["intent"], "adopt_existing");
        let plan_id = plan["data"]["plan"]["id"].as_str().unwrap().to_owned();
        // Planning only reads the database and fixes local artifacts.
        assert_eq!(fixture_count(&endpoint, credentials, authority).await, 0);
        assert_eq!(fixture_count(&endpoint, credentials, business).await, 1);
        assert_eq!(
            inspect_live_status(cli, selection)["authority_state"],
            "uninitialized"
        );
        assert_eq!(
            cli.invoke(&strings(&plan_args))["data"]["plan"]["id"],
            plan_id.as_str()
        );
        let mut changed = strings(&plan_args);
        changed.push("--check");
        assert_eq!(cli.invoke_status(&changed, 4)["effect_status"], "none");
        let combined_args = adopt("journey-adopt-combined");
        let mut combined = strings(&combined_args);
        combined.extend(["--intent", "forward"]);
        cli.invoke_status(&combined, 2);
        let shown = cli.invoke(&["plan", "show", &plan_id]);
        let adoption = &shown["data"]["adoption"];
        assert_eq!(adoption["physical_target_id"], physical);
        assert_eq!(adoption["intended_incarnation"], incarnation);
        let history = &shown["data"]["external_history"];
        assert_eq!(history["schema_state"], "current", "{shown}");
        // The built-in SQLx reader comes before table maps: one applied
        // version with microseconds kept, one forward file not yet applied.
        let sqlx = &history["sources"][0];
        assert_eq!(sqlx["source_id"], "sqlx", "{history}");
        assert_eq!(sqlx["source_type"], "sqlx");
        assert_eq!(sqlx["provenance"], "live_ledger");
        assert_eq!(sqlx["entry_count"], "2");
        assert_eq!(sqlx["checksum_matched"], true);
        assert_eq!(
            sqlx["table"],
            json!({"schema":"public","table":"_sqlx_migrations"})
        );
        let legacy = &history["sources"][1];
        assert_eq!(legacy["source_id"], "legacy");
        assert_eq!(legacy["provenance"], "live_ledger");
        assert_eq!(legacy["layout"], "checkpoint");
        assert_eq!(legacy["heads"], json!([["3"]]));
        assert_eq!(
            legacy["table"],
            json!({"schema":"legacy","table":"schema_migrations"})
        );
        assert!(adoption.get("external_history_ref").is_some(), "{adoption}");
        assert_eq!(adoption["evidence_ref"]["kind"], "migra.adoption_evidence");
        assert_eq!(
            shown["data"]["core"]["intent"]["state"],
            adoption["evidence_ref"]
        );
        let evidence = adoption["evidence_ref"].clone();
        // A changed business schema after planning is drift, refused before dispatch.
        // A trigger function body is outside the relation inventory and is
        // compared through the business schema evidence.
        let drift = [
            "ALTER TABLE public.adopted_orders ADD COLUMN drift integer",
            "ALTER TABLE public.adopted_orders DROP COLUMN drift",
            "CREATE OR REPLACE FUNCTION public.adopted_touch() RETURNS trigger \
             LANGUAGE plpgsql AS $$BEGIN RETURN OLD; END$$",
            "CREATE OR REPLACE FUNCTION public.adopted_touch() RETURNS trigger \
             LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$",
        ];
        let alter = |sql: &'static str| fixture_run(&endpoint, credentials, sql);
        alter(drift[0]).await;
        let drifted = cli.invoke_status(
            &[
                "apply",
                "--plan",
                &plan_id,
                "--request-id",
                "journey-adopt-drift",
            ],
            4,
        );
        assert_eq!(drifted["effect_status"], "none");
        assert_eq!(fixture_count(&endpoint, credentials, authority).await, 0);
        alter(drift[1]).await;
        alter(drift[2]).await;
        let drifted = cli.invoke_status(
            &[
                "apply",
                "--plan",
                &plan_id,
                "--request-id",
                "journey-adopt-function-drift",
            ],
            4,
        );
        assert_eq!(drifted["effect_status"], "none");
        assert_eq!(fixture_count(&endpoint, credentials, authority).await, 0);
        alter(drift[3]).await;
        // The fixed ledger is compared again inside the bootstrap transaction.
        alter("UPDATE legacy.schema_migrations SET version = 4").await;
        let drifted = cli.invoke_status(
            &[
                "apply",
                "--plan",
                &plan_id,
                "--request-id",
                "journey-adopt-ledger-drift",
            ],
            4,
        );
        assert_eq!(drifted["effect_status"], "none", "{drifted}");
        assert_eq!(fixture_count(&endpoint, credentials, authority).await, 0);
        alter("UPDATE legacy.schema_migrations SET version = 3").await;
        let request_id = format!("journey-adopt-apply:{database}");
        let command = ["apply", "--plan", &plan_id, "--request-id", &request_id];
        let created = cli.invoke(&command);
        assert_eq!(created["data"]["run"]["status"], "succeeded");
        // The same request returns the original receipt; changed content conflicts.
        assert_eq!(
            cli.invoke(&command)["data"]["receipt_ref"],
            created["data"]["receipt_ref"]
        );
        let mut detached = command.to_vec();
        detached.extend(["--detach", "--runner", "journey-adopt-runner"]);
        assert_eq!(cli.invoke_status(&detached, 4)["effect_status"], "none");
        let requested = cli.invoke(&["request", "show", &request_id]);
        assert_eq!(requested["data"]["run_id"], created["data"]["run"]["id"]);
        assert_eq!(
            requested["data"]["receipt_ref"],
            created["data"]["receipt_ref"]
        );
        let status = inspect_live_status(cli, selection);
        assert_eq!(status["authority_state"], "initialized");
        assert_eq!(status["adoption_ref"], evidence);
        assert_eq!(
            status["external_history"]["schema_state"], "current",
            "{status}"
        );
        let ledger_state = || {
            inspect_live_status(cli, selection)["external_history"]["sources"][1]["state"].clone()
        };
        if mode == Authority::Adopt {
            // Privileges are part of the adopted schema, and `diff` compares the
            // paged catalog that records them.
            let read = |command: &str, body: Value| {
                let input = cli.source.join(format!("adopted-{command}.json"));
                let document = json!({"api_version":1,"command":[command],"body":body});
                fs::write(&input, serde_json::to_vec(&document).unwrap()).unwrap();
                cli.invoke(&[command, "--input", input.to_str().unwrap()])["data"].clone()
            };
            let observe = || {
                let body = json!({"selection":selection,"coverage":["relations_and_columns"]});
                json!({"type":"observation","ref":read("inspect", body)["observation_ref"]})
            };
            let schema_state =
                || inspect_live_status(cli, selection)["external_history"]["schema_state"].clone();
            let adopted = observe();
            alter("GRANT SELECT ON public.adopted_orders TO PUBLIC").await;
            assert_eq!(schema_state(), "drift");
            let changed = read("diff", json!({"left":adopted,"right":observe()}));
            assert_eq!(changed["changes"].as_array().unwrap().len(), 1, "{changed}");
            assert_eq!(changed["changes"][0]["path"], "/catalog/objects");
            alter("REVOKE SELECT ON public.adopted_orders FROM PUBLIC").await;
            assert_eq!(schema_state(), "current");
            let restored = read("diff", json!({"left":adopted,"right":observe()}));
            assert_eq!(restored["has_changes"], false, "{restored}");
            // The live ledger is read again: rows only added by the earlier tool
            // are an external advance; a changed fixed row is drift.
            assert_eq!(ledger_state(), "current");
            // A version SQLx adds after adoption is an external advance.
            let sqlx_state = || {
                inspect_live_status(cli, selection)["external_history"]["sources"][0]["state"]
                    .clone()
            };
            assert_eq!(sqlx_state(), "current");
            alter(
                "INSERT INTO public._sqlx_migrations VALUES (20240102000000, 'next', now(), \
             true, decode(repeat('00', 48), 'hex'), -1)",
            )
            .await;
            assert_eq!(sqlx_state(), "external_advance");
            alter("DELETE FROM public._sqlx_migrations WHERE version = 20240102000000").await;
            assert_eq!(sqlx_state(), "current");
            alter("INSERT INTO legacy.schema_migrations VALUES (5, false)").await;
            assert_eq!(ledger_state(), "external_advance");
            alter("DELETE FROM legacy.schema_migrations WHERE version = 3").await;
            assert_eq!(ledger_state(), "ledger_drift");
            alter("INSERT INTO legacy.schema_migrations VALUES (3, false)").await;
            alter("DELETE FROM legacy.schema_migrations WHERE version = 5").await;
            assert_eq!(ledger_state(), "current");
        } else {
            // The earlier tool's next file is planned from the adopted rows.
            fs::create_dir_all(cli.source.join("legacy-files")).unwrap();
            for (name, text) in [
                ("003_applied.sql", "SELECT 3;\n"),
                (
                    "007_labels.sql",
                    "CREATE TABLE {{.name}} (id bigint);\n\nINSERT INTO labels VALUES (1);\n\
                 ---- create above / drop below ----\nDROP TABLE labels;\n",
                ),
                ("009_later.sql", "SELECT 9;\n"),
            ] {
                fs::write(cli.source.join("legacy-files").join(name), text).unwrap();
            }
            fs::write(
                cli.source.join("legacy-files.json"),
                serde_json::to_vec(&json!({
                    "kind":"migra.sql_source","format_revision":1,"source_id":"legacy",
                    "directory":"legacy-files","format":"tern","record":{"type":"advance"},
                    "values":{"name":{"type":"identifier","value":"labels"}}
                }))
                .unwrap(),
            )
            .unwrap();
            let sql_plan = |file: &str, request: &str| {
                let mut args = adopt(request).to_vec();
                args.splice(
                    2..3,
                    ["--sql-source", "legacy-files.json", "--sql-next", file].map(String::from),
                );
                args
            };
            let refuse = |file: &str, request: &str, exit: i32, reason: &str| {
                let output = cli.invoke_status(&strings(&sql_plan(file, request)), exit);
                assert!(output.to_string().contains(reason), "{reason}: {output}");
            };
            let next = "007_labels.sql";
            refuse(next, "journey-sql-unallowed", 3, "plan.sql-file-policy");
            let allow = |table: &str| allow_history(cli, selection, table);
            allow("legacy.schema_migrations");
            refuse("003_applied.sql", "journey-sql-old", 2, "file-applied");
            refuse("009_later.sql", "journey-sql-later", 2, "file-not-next");
            // Rows or a schema that changed after the adoption stop the plan.
            alter("UPDATE legacy.schema_migrations SET version = 4").await;
            refuse(next, "journey-sql-rows", 4, "history-drift");
            alter("UPDATE legacy.schema_migrations SET version = 3").await;
            alter(drift[0]).await;
            refuse(next, "journey-sql-schema", 4, "schema-drift");
            alter(drift[1]).await;
            let sql_request = format!("journey-sql-plan:{database}");
            let planned = cli.invoke(&strings(&sql_plan(next, &sql_request)));
            assert_eq!(planned["data"]["plan"]["intent"], "sql_forward");
            let sql_id = planned["data"]["plan"]["id"].as_str().unwrap();
            let shown = cli.invoke(&["plan", "show", sql_id]);
            assert_eq!(
                shown["data"]["external_history"]["schema_state"], "current",
                "{shown}"
            );
            assert!(shown["data"].get("external_file").is_none(), "{shown}");
            let files = &shown["data"]["sql_files"];
            assert_eq!(files["origin_ref"], evidence);
            assert_eq!(files["schema_basis"], "adopted");
            assert_eq!(
                files["table"],
                json!({"schema":"legacy","table":"schema_migrations"})
            );
            assert_eq!(files["search_path"], json!(["public"]));
            assert_eq!(files["lock"], "9628173550095224");
            assert_eq!(
                files["files"],
                json!([{
                    "name":next,"version":"7","line":"1","statement_count":"2",
                    "sha256":"7f5202a7036da08dfea5ceabe0f5bb1e16f9bbf00f46d151ed3a0e919c1d39d7",
                    "sql":"CREATE TABLE labels (id bigint);\n\nINSERT INTO labels VALUES (1);",
                    "checks":[]
                }])
            );
            // Planning leaves the database as it was.
            let labels = "SELECT count(*)::int8 FROM pg_catalog.pg_class WHERE relname = 'labels'";
            assert_eq!(fixture_count(&endpoint, credentials, labels).await, 0);
            assert_eq!(ledger_state(), "current");
            let run = |plan: &str, request: &str, exit: i32| {
                cli.invoke_status(&["apply", "--plan", plan, "--request-id", request], exit)
            };
            // SQLx adds a row for every file and keeps the checksums of old ones.
            let source = cli.source.join("legacy-files.json");
            let tern = fs::read(&source).unwrap();
            let mut sqlx = json!({
                "kind":"migra.sql_source","format_revision":1,"source_id":"sqlx",
                "directory":"sqlx","format":"plain","record":{"type":"insert","columns":{
                    "version":{"type":"version"},
                    "description":{"type":"constant","value":"by migra"},
                    "success":{"type":"constant","value":"true"},
                    "checksum":{"type":"checksum","of":"file","algorithm":"sha384",
                        "encoding":"bytes"}}}
            });
            fs::write(&source, sqlx.to_string()).unwrap();
            let next = "20240102000000_next.sql";
            refuse(next, "journey-sqlx-unallowed", 3, "plan.sql-file-ledger");
            allow("public._sqlx_migrations");
            // `installed_on` fills itself; `execution_time` has to be named.
            refuse(next, "journey-sqlx-column", 2, "columns/execution_time");
            sqlx["record"]["columns"]["execution_time"] = json!({"type":"constant","value":"-1"});
            // The file new installations start from is no file to catch up on.
            let base = "sqlx/20230101000000_base.sql";
            fs::write(cli.source.join(base), "SELECT 1;\n").unwrap();
            sqlx["baseline"] =
                json!({"file":base,"version":"20230101000000","history":{"type":"sqlx"}});
            let sqlx = sqlx.to_string();
            fs::write(&source, &sqlx).unwrap();
            let first = cli.source.join("sqlx/20240101000000_init.sql");
            let original = fs::read(&first).unwrap();
            fs::write(&first, "SELECT 1;\n").unwrap();
            refuse(next, "journey-sqlx-changed", 2, "file-changed");
            fs::write(&first, original).unwrap();
            let planned = cli.invoke(&strings(&sql_plan(next, "journey-sqlx-plan")));
            let sqlx_id = planned["data"]["plan"]["id"].as_str().unwrap();
            let shown = cli.invoke(&["plan", "show", sqlx_id]);
            let files = &shown["data"]["sql_files"];
            assert_eq!(files["files"][0]["version"], "20240102000000", "{shown}");
            assert!(files.get("lock").is_none(), "{shown}");
            // Only Migra metadata was written; business rows are unchanged.
            assert_eq!(fixture_count(&endpoint, credentials, authority).await, 1);
            assert_eq!(fixture_count(&endpoint, credentials, business).await, 1);
            // A file that fails half way leaves nothing, and its plan is used up.
            fs::write(&source, &tern).unwrap();
            allow("legacy.schema_migrations");
            let next = "007_labels.sql";
            let file = cli.source.join("legacy-files").join(next);
            let original = fs::read(&file).unwrap();
            for (broken, code, parameters) in [
                (
                    "SELECT 1 / 0;",
                    "sql_statement_failed",
                    &[
                        ("file", "007_labels.sql"),
                        ("statement", "2"),
                        ("line", "5"),
                        ("sqlstate", "22012"),
                    ][..],
                ),
                (
                    "UPDATE legacy.schema_migrations SET version = 7;",
                    "sql_file_refused",
                    &[
                        ("file", "007_labels.sql"),
                        ("rule", "history-written-by-file"),
                        ("object", "legacy.schema_migrations"),
                    ],
                ),
            ] {
                let text = format!("\nCREATE TABLE {{{{.name}}}} (id bigint);\n\n\n{broken}\n");
                fs::write(&file, text).unwrap();
                let request = format!("journey-{code}");
                let planned = cli.invoke(&strings(&sql_plan(next, &format!("{request}-plan"))));
                let plan = planned["data"]["plan"]["id"].as_str().unwrap();
                let failed = run(plan, &request, 4);
                assert_eq!(failed["effect_status"], "none", "{failed}");
                assert_eq!(run(plan, &request, 4)["effect_status"], "none");
                let diagnostic = &failed["diagnostics"][0];
                assert_eq!(
                    diagnostic["code"],
                    format!("migra.execution.{code}"),
                    "{failed}"
                );
                for (parameter, expected) in parameters {
                    assert_eq!(
                        diagnostic["parameters"][parameter]["value"], *expected,
                        "{failed}"
                    );
                }
                assert_eq!(fixture_count(&endpoint, credentials, labels).await, 0);
            }
            // A file that outlives its time is stopped on the server as well.
            fs::write(
                &file,
                "CREATE TABLE {{.name}} (id bigint);\nSELECT pg_sleep(600);\n",
            )
            .unwrap();
            let mut args = sql_plan(next, "journey-sql-slow-plan");
            args.extend(["--sql-timeout-seconds".into(), "1".into()]);
            let planned = cli.invoke(&strings(&args));
            let slow = planned["data"]["plan"]["id"].as_str().unwrap();
            let stopped = run(slow, "journey-sql-slow", 8);
            assert_eq!(stopped["effect_status"], "none", "{stopped}");
            assert!(
                stopped.to_string().contains("apply.sql-timeout"),
                "{stopped}"
            );
            let sleeping = "SELECT count(*)::int8 FROM pg_catalog.pg_stat_activity \
             WHERE state = 'active' AND query LIKE '%pg_sleep(600)%' \
             AND pid <> pg_catalog.pg_backend_pid()";
            assert_eq!(fixture_count(&endpoint, credentials, sleeping).await, 0);
            assert_eq!(fixture_count(&endpoint, credentials, labels).await, 0);
            assert_eq!(ledger_state(), "current");
            fs::write(&file, original).unwrap();
            // The operator's permission is read again when the plan runs.
            let denied = run(sqlx_id, "journey-sqlx-run", 3);
            assert!(
                denied.to_string().contains("apply.sql-file-policy"),
                "{denied}"
            );
            allow("public._sqlx_migrations");
            // The tool is writing its history: this plan is used up, not the other.
            fs::write(&source, &sqlx).unwrap();
            let next = "20240102000000_next.sql";
            let planned = cli.invoke(&strings(&sql_plan(next, "journey-sqlx-busy-plan")));
            let busy_id = planned["data"]["plan"]["id"].as_str().unwrap();
            assert_ne!(busy_id, sqlx_id);
            let mut tool = alter("BEGIN").await;
            let deadline = Instant::now() + Duration::from_secs(15);
            let lock = "LOCK TABLE public._sqlx_migrations IN ROW EXCLUSIVE MODE";
            let lock = tool.prepare(lock, &[], deadline).await.unwrap();
            tool.execute(&lock, &[], deadline).await.unwrap();
            let busy = run(busy_id, "journey-sqlx-busy", 4);
            assert_eq!(busy["effect_status"], "none", "{busy}");
            let parameters = &busy["diagnostics"][0]["parameters"];
            assert_eq!(parameters["rule"]["value"], "history-in-use", "{busy}");
            assert_eq!(
                parameters["object"]["value"], "public._sqlx_migrations",
                "{busy}"
            );
            let deadline = Instant::now() + Duration::from_secs(15);
            let release = tool.prepare("ROLLBACK", &[], deadline).await.unwrap();
            tool.execute(&release, &[], deadline).await.unwrap();
            assert_eq!(
                run(busy_id, "journey-sqlx-busy-again", 4)["effect_status"],
                "none"
            );
            let applied = run(sqlx_id, "journey-sqlx-run", 0);
            assert_eq!(applied["effect_status"], "complete", "{applied}");
            assert_eq!(applied["data"]["run"]["status"], "succeeded", "{applied}");
            assert_eq!(
                run(sqlx_id, "journey-sqlx-run", 0)["data"]["receipt_ref"],
                applied["data"]["receipt_ref"]
            );
            // The other plan was made for the schema before this file.
            allow("legacy.schema_migrations");
            assert_eq!(run(sql_id, "journey-sql-run", 4)["effect_status"], "none");

            // The next file continues from the schema and the row that one left.
            fs::write(&source, &tern).unwrap();
            let last = "20240103000000_last.sql";
            fs::write(
                cli.source.join("sqlx").join(last),
                "CREATE INDEX sqlx_note_id ON sqlx_note (id);\n",
            )
            .unwrap();
            refuse(
                "007_labels.sql",
                "journey-sql-switched",
                2,
                "source-changed",
            );
            fs::write(&source, &sqlx).unwrap();
            allow("public._sqlx_migrations");
            refuse(
                "20240102000000_next.sql",
                "journey-sqlx-again",
                2,
                "file-applied",
            );
            alter(
                "INSERT INTO public._sqlx_migrations VALUES (20240103000000, 'last', now(), \
             true, decode(repeat('00', 48), 'hex'), -1)",
            )
            .await;
            // The state of the schema and of the history the files go on in.
            let compared = || {
                let history = inspect_live_status(cli, selection)["external_history"].clone();
                json!([history["schema_state"], history["sources"][0]["state"]])
            };
            assert_eq!(compared(), json!(["current", "external_advance"]));
            refuse(last, "journey-sqlx-rows", 4, "history-drift");
            alter("DELETE FROM public._sqlx_migrations WHERE version = 20240103000000").await;
            for (change, undo) in [
                (drift[0], drift[1]),
                (
                    "GRANT SELECT ON public.sqlx_note TO PUBLIC",
                    "REVOKE SELECT ON public.sqlx_note FROM PUBLIC",
                ),
            ] {
                let request = format!("journey-sqlx-{}", change.len());
                let planned = cli.invoke(&strings(&sql_plan(last, &format!("{request}-before"))));
                alter(change).await;
                assert_eq!(compared(), json!(["drift", "current"]));
                refuse(last, &request, 4, "schema-drift");
                let changed = run(planned["data"]["plan"]["id"].as_str().unwrap(), &request, 4);
                assert!(
                    changed.to_string().contains("changed-after-plan"),
                    "{changed}"
                );
                alter(undo).await;
            }
            let planned = cli.invoke(&strings(&sql_plan(last, "journey-sqlx-last-plan")));
            let last_id = planned["data"]["plan"]["id"].as_str().unwrap();
            let shown = cli.invoke(&["plan", "show", last_id]);
            assert_eq!(
                shown["data"]["sql_files"]["schema_basis"], "last_file",
                "{shown}"
            );
            let applied = run(last_id, "journey-sqlx-last", 0);
            assert_eq!(applied["data"]["run"]["status"], "succeeded", "{applied}");
            for (count, expected) in [
                (
                    "SELECT count(*)::int8 FROM pg_catalog.pg_class WHERE relname = 'sqlx_note_id'",
                    1,
                ),
                // The checksums are the ones SQLx compares with its files.
                (
                    "SELECT count(*)::int8 FROM public._sqlx_migrations JOIN (VALUES \
                 (20240102000000, E'CREATE TABLE sqlx_note (id bigint);\\n'), \
                 (20240103000000, E'CREATE INDEX sqlx_note_id ON sqlx_note (id);\\n')) \
                 AS file (version, body) USING (version) WHERE success \
                 AND checksum = sha384(convert_to(body, 'UTF8')) AND description = 'by migra' \
                 AND execution_time = -1 AND installed_on > now() - interval '10 minutes'",
                    2,
                ),
                ("SELECT count(*)::int8 FROM public._sqlx_migrations", 3),
                (
                    "SELECT count(*)::int8 FROM _migra.records WHERE id_right = 'migra.file-state/1'",
                    2,
                ),
                (business, 1),
            ] {
                assert_eq!(
                    fixture_count(&endpoint, credentials, count).await,
                    expected,
                    "{count}"
                );
            }

            // A column and a grant on it, first without the role it is for.
            let write = |name: &str, text: &str| {
                fs::write(cli.source.join("sqlx").join(name), text).unwrap();
            };
            let planned = |name: &str, request: &str| {
                cli.invoke(&strings(&sql_plan(name, request)))["data"]["plan"]["id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            };
            let label = "20240104000000_label.sql";
            write(
                label,
                "SET LOCAL lock_timeout = '5s';\n\
                 ALTER TABLE public.adopted_orders ADD COLUMN label text;\n\
                 GRANT SELECT (label) ON public.adopted_orders TO report_reader;\n",
            );
            let labelled = "SELECT count(*)::int8 FROM pg_catalog.pg_attribute \
                 WHERE attrelid = 'public.adopted_orders'::pg_catalog.regclass \
                 AND attname = 'label' AND attacl::pg_catalog.text LIKE '%report_reader=r%'";
            let column = "SELECT count(*)::int8 FROM pg_catalog.pg_attribute \
                 WHERE attrelid = 'public.adopted_orders'::pg_catalog.regclass \
                 AND attname = 'label'";
            let recorded = "SELECT count(*)::int8 FROM public._sqlx_migrations";
            let journal = "SELECT count(*)::int8 FROM _migra.journal";
            let receipts = fixture_count(&endpoint, credentials, journal).await;
            let failed = run(&planned(label, "journey-grant-plan"), "journey-grant", 4);
            assert_eq!(failed["effect_status"], "none", "{failed}");
            let parameters = &failed["diagnostics"][0]["parameters"];
            assert_eq!(parameters["statement"]["value"], "3", "{failed}");
            assert_eq!(parameters["sqlstate"]["value"], "42704", "{failed}");
            for (count, expected) in [(column, 0), (recorded, 3), (journal, receipts)] {
                assert_eq!(
                    fixture_count(&endpoint, credentials, count).await,
                    expected,
                    "{count}"
                );
            }
            assert_eq!(compared(), json!(["current", "current"]));

            // The file commits, but the answer never arrives.
            alter("CREATE ROLE report_reader").await;
            let label_plan = planned(label, "journey-label-plan");
            let command = [
                "apply",
                "--plan",
                &label_plan,
                "--request-id",
                "journey-label",
            ];
            lose_answer(cli, &endpoint, credentials, &command).await;
            // Nothing goes on before the original result is known.
            assert_eq!(compared(), json!(["unknown", "unknown"]));
            write("20240105000000_note.sql", "SELECT 1;\n");
            refuse(
                "20240105000000_note.sql",
                "journey-label-early",
                4,
                "run-unresolved",
            );
            let run_of = |request: &str| {
                cli.invoke(&["request", "show", request])["data"]["run_id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            };
            let found = cli.invoke(&["run", "reconcile", &run_of("journey-label")]);
            assert_eq!(found["data"]["run"]["status"], "succeeded", "{found}");
            let again = cli.invoke(&command);
            assert_eq!(again["data"]["replayed"], true, "{again}");
            assert_eq!(
                again["data"]["receipt_ref"], found["data"]["receipt_ref"],
                "{again}"
            );
            for (count, expected) in [(labelled, 1), (recorded, 4), (journal, receipts + 1)] {
                assert_eq!(
                    fixture_count(&endpoint, credentials, count).await,
                    expected,
                    "{count}"
                );
            }
            assert_eq!(compared(), json!(["current", "current"]));

            // A runner that is busy with a file does not take another run in
            // time, so that one stays queued and can be cancelled.
            let note = "20240105000000_note.sql";
            write(
                note,
                "CREATE TABLE file_note (id bigint);\nSELECT pg_sleep(600);\n",
            );
            let killed_plan = planned(note, "journey-killed-plan");
            let queued_plan = planned(note, "journey-queued-plan");
            let detach = |plan, request| {
                let command = ["apply", "--plan", plan, "--request-id", request];
                [&command[..], &["--detach", "--runner", RUNNER]].concat()
            };
            let mut worker = WorkerProcess::serve(cli);
            let killed_command = detach(&killed_plan, "journey-killed");
            let accepted = worker.accept(cli, &killed_command)["data"]["run"].clone();
            until(&endpoint, credentials, sleeping, &mut worker.0).await;
            let queued = cli.invoke_status(&detach(&queued_plan, "journey-queued"), 6);
            assert!(
                queued.to_string().contains("worker.original-acceptance"),
                "{queued}"
            );
            let queued = run_of("journey-queued");
            let refused = cli.invoke_status(&["run", "resume", &queued], 4);
            assert!(
                refused.to_string().contains("run.queued-for-runner"),
                "{refused}"
            );
            for _ in 0..2 {
                let cancelled = cli.invoke(&["run", "cancel", &queued, "--wait"]);
                let data = &cancelled["data"];
                assert_eq!(data["run"]["status"], "cancelled", "{cancelled}");
                assert_eq!(data["confirmed_terminal"], true, "{cancelled}");
            }
            // The runner dies while the file runs. Nobody knows the outcome yet.
            drop(worker);
            let killed = run_of("journey-killed");
            let open = cli.output(&["run", "reconcile", &killed]);
            let open: Value = serde_json::from_slice(&open.stdout).unwrap();
            assert_eq!(open["data"]["run"]["status"], "unknown", "{open}");
            // The server still runs the statement, so the file cannot run twice.
            write(note, "CREATE TABLE file_note (id bigint);\n");
            let busy = run(
                &planned(note, "journey-note-busy-plan"),
                "journey-note-busy",
                4,
            );
            assert!(busy.to_string().contains("history-in-use"), "{busy}");
            let ended = "SELECT count(pg_catalog.pg_terminate_backend(pid))::int8 \
                 FROM pg_catalog.pg_stat_activity WHERE query LIKE '%pg_sleep(600)%' \
                 AND pid <> pg_catalog.pg_backend_pid()";
            assert_eq!(fixture_count(&endpoint, credentials, ended).await, 1);
            let deadline = Instant::now() + Duration::from_secs(30);
            while fixture_count(&endpoint, credentials, sleeping).await != 0 {
                assert!(Instant::now() < deadline, "the session did not end");
                std::thread::sleep(Duration::from_millis(100));
            }
            // Only one of the two can commit. Once it has, the other is settled.
            let applied = run(&planned(note, "journey-note-plan"), "journey-note", 0);
            assert_eq!(applied["data"]["run"]["status"], "succeeded", "{applied}");
            let settled = cli.output(&["run", "reconcile", &killed]);
            let settled: Value = serde_json::from_slice(&settled.stdout).unwrap();
            assert_eq!(settled["data"]["run"]["status"], "failed", "{settled}");
            assert_eq!(settled["data"]["run"]["effect_status"], "none", "{settled}");
            // The request gives its original answer and runs nothing.
            assert_eq!(cli.invoke(&killed_command)["data"]["run"], accepted);
            let notes =
                "SELECT count(*)::int8 FROM pg_catalog.pg_class WHERE relname = 'file_note'";
            for (count, expected) in [(notes, 1), (recorded, 5), (journal, receipts + 2)] {
                assert_eq!(
                    fixture_count(&endpoint, credentials, count).await,
                    expected,
                    "{count}"
                );
            }
            assert_eq!(compared(), json!(["current", "current"]));

            // Several files in one transaction, each with its own record.
            let names = ["type", "value", "index"]
                .into_iter()
                .zip(6..)
                .map(|(name, day)| format!("202401{day:02}000000_{name}.sql"))
                .collect::<Vec<_>>();
            let [first, second, third] = names.as_slice() else {
                panic!("three files");
            };
            write(
                first,
                "CREATE TYPE kind AS ENUM ('a');\nALTER TABLE file_note ADD COLUMN k kind;\n",
            );
            write(second, "\nSELECT 1;\nVACUUM;\n");
            write(third, "CREATE INDEX file_note_k ON file_note (k);\n");
            let range = |request: &str, last: &str| {
                let mut args = sql_plan(first, request);
                args.extend(["--sql-through".into(), last.into()]);
                args
            };
            let refused = |request: &str, last: &str, reason: &str| {
                let output = cli.invoke_status(&strings(&range(request, last)), 2);
                assert!(output.to_string().contains(reason), "{reason}: {output}");
            };
            refused("journey-range-old", note, "through_name");
            // One file that needs its own commit keeps all of them out.
            refused(
                "journey-range-outside",
                third,
                "directory/20240107000000/statements/2/lines/3",
            );
            write(
                second,
                "SELECT 1;\nINSERT INTO file_note (k) VALUES ('b');\n",
            );
            let planned = |request: &str| {
                cli.invoke(&strings(&range(request, third)))["data"]["plan"]["id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            };
            let failed = run(&planned("journey-range-bad-plan"), "journey-range-bad", 4);
            assert_eq!(failed["effect_status"], "none", "{failed}");
            let parameters = &failed["diagnostics"][0]["parameters"];
            for (parameter, expected) in [
                ("file", second.as_str()),
                ("statement", "2"),
                ("line", "2"),
                ("sqlstate", "22P02"),
            ] {
                assert_eq!(parameters[parameter]["value"], expected, "{failed}");
            }
            assert_eq!(compared(), json!(["current", "current"]));
            write(second, "INSERT INTO file_note (k) VALUES ('a');\n");
            let plan = planned("journey-range-plan");
            let shown = cli.invoke(&["plan", "show", &plan]);
            let files = &shown["data"]["sql_files"];
            let shown: Vec<_> = files["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|file| file["name"].as_str().unwrap())
                .collect();
            assert_eq!(shown, names);
            assert_eq!(files["schema_basis"], "last_file");
            let applied = run(&plan, "journey-range", 0);
            assert_eq!(applied["data"]["run"]["status"], "succeeded", "{applied}");
            let rows = "SELECT count(*)::int8 FROM public.file_note WHERE k = 'a'";
            for (count, expected) in [(rows, 1), (recorded, 8), (journal, receipts + 3)] {
                assert_eq!(
                    fixture_count(&endpoint, credentials, count).await,
                    expected,
                    "{count}"
                );
            }
            assert_eq!(compared(), json!(["current", "current"]));

            // Checks guard the files after the range against the data they find
            // and the data they leave.
            let [fill, index] = ["20240109000000_fill", "20240110000000_index"];
            let [filled, indexed] = [fill, index].map(|name| format!("{name}.sql"));
            write(
                &filled,
                "ALTER TABLE file_note ADD COLUMN label text;\n\
                 UPDATE file_note SET label = 'x' WHERE k = 'a';\n",
            );
            write(
                &indexed,
                "CREATE UNIQUE INDEX file_note_id ON file_note (id);\n",
            );
            let unique =
                "SELECT NOT EXISTS (\n  SELECT FROM file_note GROUP BY id HAVING count(*) > 1\n)";
            let checks = |unique: &str| {
                format!(
                    "[[checks]]\nname = \"ids-unique\"\nwhen = \"before\"\nsql = \"\"\"\n{unique};\n\"\"\"\n\n\
                     [[checks]]\nname = \"labels-filled\"\nwhen = \"after\"\n\
                     sql = \"SELECT count(*) = count(label) FROM file_note\"\n"
                )
            };
            let guards = format!("{fill}.checks.toml");
            write(
                &format!("{index}.checks.toml"),
                "[[checks]]\nname = \"labels-exist\"\nwhen = \"before\"\n\
                 sql = \"SELECT count(label) > 0 FROM file_note\"\n",
            );
            let range = |request: &str| {
                let mut args = sql_plan(&filled, request);
                args.extend(["--sql-through".into(), indexed.clone()]);
                args
            };
            for (text, reason) in [
                ("[[checks]]\nname =\n", "file_name/checks/lines/2"),
                ("[[checks]]\nname = \"a\"\n", "checks-shape"),
                (
                    &checks("WITH gone AS (DELETE FROM file_note RETURNING 1) SELECT true"),
                    "file_name/checks/0/sql",
                ),
            ] {
                write(&guards, text);
                let output = cli.invoke_status(&strings(&range("journey-checks-bad")), 2);
                assert!(output.to_string().contains(reason), "{reason}: {output}");
            }
            write(&guards, &checks(unique));
            // The plan and what each check found when it was made.
            let planned = |request: &str| {
                let planned = cli.invoke(&strings(&range(request)));
                let plan = planned["data"]["plan"]["id"].as_str().unwrap().to_owned();
                let shown = cli.invoke(&["plan", "show", &plan]);
                let files = shown["data"]["sql_files"]["files"].as_array().unwrap();
                let checks = files
                    .iter()
                    .flat_map(|file| file["checks"].as_array().unwrap());
                (plan, checks.cloned().collect::<Vec<_>>())
            };
            let blocked = |plan: &str, request: &str, check: &str, when: &str| {
                let failed = run(plan, request, 4);
                assert_eq!(failed["effect_status"], "none", "{failed}");
                let diagnostic = &failed["diagnostics"][0];
                assert_eq!(diagnostic["code"], "migra.execution.sql_check_failed");
                for (parameter, expected) in [
                    ("file", filled.as_str()),
                    ("check", check),
                    ("when", when),
                    ("status", "failed"),
                    ("reason", "false_result"),
                ] {
                    let given = &diagnostic["parameters"][parameter]["value"];
                    assert_eq!(given, expected, "{failed}");
                }
            };
            let (plan, found) = planned("journey-checks-plan");
            assert_eq!(found[0]["name"], "ids-unique");
            assert_eq!(found[0]["when"], "before");
            assert_eq!(found[0]["sql"], unique);
            let outcomes: Vec<_> = found.iter().map(|check| &check["planned"]).collect();
            assert_eq!(
                json!(outcomes),
                json!([
                    {"status":"passed"},
                    {"status":"deferred","reason":"after_effect"},
                    {"status":"deferred","reason":"later_file"}
                ])
            );
            // Duplicates that came after the plan.
            alter("INSERT INTO public.file_note (id, k) VALUES (1, 'a'), (1, 'a')").await;
            blocked(&plan, "journey-checks-twice", "ids-unique", "before");
            let (_, found) = planned("journey-checks-failed-plan");
            assert_eq!(found[0]["planned"], json!({"status":"failed"}));
            // A row the backfill does not reach.
            alter(
                "UPDATE public.file_note SET id = 2, k = NULL WHERE ctid = \
                 (SELECT max(ctid) FROM public.file_note)",
            )
            .await;
            let (plan, _) = planned("journey-checks-partial-plan");
            blocked(&plan, "journey-checks-partial", "labels-filled", "after");
            let label = "SELECT count(*)::int8 FROM pg_catalog.pg_attribute \
                 WHERE attrelid = 'public.file_note'::pg_catalog.regclass AND attname = 'label'";
            for (count, expected) in [(label, 0), (recorded, 8), (journal, receipts + 3)] {
                let found = fixture_count(&endpoint, credentials, count).await;
                assert_eq!(found, expected, "{count}");
            }
            assert_eq!(compared(), json!(["current", "current"]));
            alter("UPDATE public.file_note SET k = 'a' WHERE id = 2").await;
            let (plan, _) = planned("journey-checks-good-plan");
            let applied = run(&plan, "journey-checks-good", 0);
            assert_eq!(applied["data"]["run"]["status"], "succeeded", "{applied}");
            for (count, expected) in [(label, 1), (recorded, 10), (journal, receipts + 4)] {
                let found = fixture_count(&endpoint, credentials, count).await;
                assert_eq!(found, expected, "{count}");
            }
            assert_eq!(compared(), json!(["current", "current"]));
            // The next file goes on after the last one of the range.
            let next = "20240111000000_next.sql";
            write(next, "SELECT 1;\n");
            cli.invoke(&strings(&sql_plan(next, "journey-range-next")));
        }
        let again = cli.invoke_status(&strings(&adopt("journey-adopt-again")), 4);
        assert_eq!(again["effect_status"], "none");
        assert_eq!(conflict_reason(&again), "adoption.authority-present");
    } else {
        // An empty database is initialized, not adopted.
        assert_eq!(
            cli.invoke_status(
                &strings(&adopt(&format!("journey-adopt-empty:{database}"))),
                2
            )["effect_status"],
            "none"
        );
        initialize_baseline(cli, (&target_id.0, database), selection).await;
        // Existing Migra history continues through its own paths.
        assert_eq!(
            cli.invoke_status(
                &strings(&adopt(&format!("journey-adopt-initialized:{database}"))),
                4
            )["effect_status"],
            "none"
        );
    }
    // Starting the history is over. The adopted tool's database got both at once.
    if !matches!(mode, Authority::AdoptTool(_)) {
        let allowed = authorize(cli, selection, &["--allow-apply"], 0);
        let data = &allowed["data"];
        assert_eq!(data["allowed"], json!(["observe", "apply"]), "{allowed}");
        assert_eq!(data["authority_state"], "initialized", "{allowed}");
        assert_eq!(data["target_incarnation"], incarnation, "{allowed}");
        assert_eq!(data["missing_from_history"], false, "{allowed}");
    }
    incarnation
}

/// What the command refuses, and what the files it writes do not allow.
fn check_refusals(
    cli: &FixtureCli<'_>,
    selection: &SelectionInput,
    (state, password): (&Path, &str),
    access: &[&str],
    empty: bool,
) {
    let policy = policy_directory(state, selection);
    let refuse = |options: &[&str], exit: i32, reason: &str| {
        let refused = authorize(cli, selection, options, exit);
        assert_eq!(refused["effect_status"], "none", "{refused}");
        assert!(refused.to_string().contains(reason), "{reason}: {refused}");
    };
    let given = |options: &[&'static str]| [access, options].concat();
    fs::write(cli.source.join("wrong"), "not-the-password\n").unwrap();
    let wrong = [&["--secret-file", "wrong"], &access[2..]].concat();
    refuse(&wrong, 8, "connection.sign-in");
    refuse(&access[..2], 2, "authorize.ca-required");
    refuse(&access[2..], 2, "authorize.secret-required");
    refuse(&given(&["--allow-apply"]), 4, "authorize.no-history");
    refuse(&given(&["--root", "."]), 2, "authorize.unused-root");
    let endless = given(&["--valid-for", "99999999999999999d"]);
    refuse(&endless, 2, "authorize.valid-for");
    refuse(&given(&["--address", "here"]), 2, "authorize.address");
    let own = given(&["--allow-sql-files", "_migra.records"]);
    refuse(&own, 2, "authorize.sql-file-table");
    assert!(!policy.exists());

    let target = &selection.target.as_ref().unwrap().0;
    let run = |command: &[&str], exit: i32| {
        let mut args = command.to_vec();
        args.extend(["--target", target, "--scope", "fixture-scope"]);
        args.extend(["--graph", "fixture-graph"]);
        cli.invoke_status(&args, exit)
    };
    // Reading alone starts no history, and an expired file allows nothing.
    let observing = authorize(cli, selection, access, 0);
    assert_eq!(observing["data"]["allowed"], json!(["observe"]));
    assert_eq!(observing["data"]["authority_state"], "uninitialized");
    assert!(observing["data"]["target_incarnation"].is_null());
    run(&["inspect"], 0);
    // An empty database is refused before that, because nothing is adopted.
    let adopt = ["plan", "create", "--adopt-existing"];
    run(&adopt, if empty { 2 } else { 3 });
    let brief = ["--allow-initialize", "--valid-for", "1s"];
    authorize(cli, selection, &brief, 0);
    std::thread::sleep(Duration::from_secs(2));
    run(&["inspect"], 3);

    // The password is where the policy looks for it and nowhere else.
    let mut directories = vec![state.to_owned(), cli.source.to_owned()];
    let mut holders = vec![];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                directories.push(entry.path());
            } else if String::from_utf8_lossy(&fs::read(entry.path()).unwrap()).contains(password) {
                holders.push(entry.path());
            }
        }
    }
    assert_eq!(holders, [policy.join("credentials").join("password")]);
}

fn policy_directory(state: &Path, selection: &SelectionInput) -> PathBuf {
    let key = w::codec::canonical_json(
        "migra/connection-policy-path/1/jcs-rfc8785-v1",
        &json!({
            "project":"journey-project","target":selection.target,"scope":selection.scope
        }),
    )
    .unwrap()
    .digest;
    state.join("connection-policies").join(&key.0[7..])
}

/// Run `target authorize` for one selection.
fn authorize(
    cli: &FixtureCli<'_>,
    selection: &SelectionInput,
    options: &[&str],
    exit: i32,
) -> Value {
    let id = |part: &Option<OpaqueId>| part.as_ref().unwrap().0.clone();
    let (target, scope) = (id(&selection.target), id(&selection.scope));
    let mut args = vec!["target", "authorize", "--target", &target];
    args.extend(["--scope", &scope, "--graph", "fixture-graph"]);
    args.extend(options);
    cli.invoke_status(&args, exit)
}

/// Let SQL files of this connection write one history.
fn allow_history(cli: &FixtureCli<'_>, selection: &SelectionInput, table: &str) {
    let options = ["--allow-apply", "--allow-sql-files", table];
    let allowed = authorize(cli, selection, &options, 0);
    assert_eq!(
        allowed["data"]["allowed"],
        json!(["observe", "apply", "sql_files"]),
        "{allowed}"
    );
}

/// A database that starts from the dump of one an earlier tool migrated ends up
/// like that one after the same next file.
async fn check_sql_baseline(
    cli: &FixtureCli<'_>,
    files: &Path,
    (address, major): (SocketAddrV4, u16),
    [adopted, fresh]: [&SelectionInput; 2],
    kept: Kept,
) {
    let ca = fs::read(files.join("ca.der")).unwrap();
    let password = fs::read(files.join("password")).unwrap();
    let credentials = (password.as_slice(), ca.as_slice(), major);
    let endpoint = fixture_endpoint(address, "migra_second_fixture");
    let write = |name: &str, text: &str| fs::write(cli.source.join(name), text).unwrap();
    fs::create_dir(cli.source.join("tool")).unwrap();
    write("tool/100_orders.sql", "SELECT 'in the dump';\n");
    // Default privileges of the whole database count for these schemas too.
    let labels = "ALTER TABLE orders ADD COLUMN label mood NOT NULL DEFAULT 'calm';\n\
         CREATE INDEX orders_label ON orders (label);\n\
         GRANT SELECT (label) ON orders TO report_reader;\n\
         ALTER DEFAULT PRIVILEGES REVOKE ALL ON FUNCTIONS FROM PUBLIC;\n\
         ---- create above / drop below ----\n\
         ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO PUBLIC;\n\
         ALTER TABLE orders DROP COLUMN label;\n";
    write("tool/101_labels.sql", labels);
    let record = match kept {
        Kept::OneRow => json!({"type":"advance"}),
        Kept::RowPerFile => json!({"type":"insert","columns":{
            "version":{"type":"version"},
            "file_sha256":{"type":"checksum","of":"file","algorithm":"sha256","encoding":"hex"}}}),
    };
    let source = json!({
        "kind":"migra.sql_source","format_revision":1,"source_id":"tool",
        "directory":"tool","format":"tern","record":record,
        "version_tables":[{"schema":"public","table":"app_release","column":"name"}],
        "baseline":{"file":"baseline.sql","version":"100",
            "history":{"type":"table_map","path":"tool-map.json"}}
    });
    write("tool-files.json", &source.to_string());
    let plan = |on: &SelectionInput, how: &[&str], request: &str, exit: i32| {
        let mut args = vec!["plan", "create", "--sql-source", "tool-files.json"];
        args.extend(how);
        args.extend(["--target", &on.target.as_ref().unwrap().0]);
        args.extend(["--scope", "fixture-scope", "--graph", "fixture-graph"]);
        args.extend(["--request-id", request]);
        cli.invoke_status(&args, exit)
    };
    let refuse = |on, how: &[&str], request: &str, exit, reason: &str| {
        let output = plan(on, how, request, exit);
        assert!(output.to_string().contains(reason), "{reason}: {output}");
    };
    let apply = |planned: &Value, request: &str| {
        let plan = planned["data"]["plan"]["id"].as_str().unwrap();
        let command = ["apply", "--plan", plan, "--request-id", request];
        let applied = cli.invoke(&command);
        assert_eq!(applied["data"]["run"]["status"], "succeeded", "{applied}");
        // The same request never runs the file again.
        assert_eq!(
            cli.invoke(&command)["data"]["receipt_ref"],
            applied["data"]["receipt_ref"]
        );
    };
    let next = &["--sql-next", "101_labels.sql"][..];
    let baseline = &["--sql-baseline"][..];

    // pg_dump creates the schema too, which an operator makes beforehand. The
    // dump of a grown database is long.
    let mut dump = fs::read_to_string(files.join("dump.sql")).unwrap();
    assert!(dump.contains("CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;"));
    dump.push_str(&format!("SELECT '{}';\n", "x".repeat(300)).repeat(5_000));
    write("baseline.sql", &dump);
    refuse(fresh, baseline, "unallowed", 3, "plan.sql-file-policy");
    for on in [adopted, fresh] {
        allow_history(cli, on, "public.schema_version");
    }
    refuse(fresh, baseline, "dumped", 2, "baseline/file/statements/");
    let creates = "CREATE SCHEMA public;\n";
    assert_eq!(dump.matches(creates).count(), 1);
    // A new server does not have the roles that the grants name.
    let roles = "CREATE ROLE baseline_reader NOLOGIN;\n\
         DO $$BEGIN CREATE ROLE baseline_writer; END$$;\n\
         GRANT baseline_reader TO baseline_writer;\n";
    let grants = "GRANT SELECT ON public.orders TO baseline_reader;\n\
         REVOKE SELECT ON public.orders FROM baseline_reader;\n";
    write(
        "baseline.sql",
        &format!("{roles}{}{grants}", dump.replace(creates, "")),
    );
    refuse(fresh, baseline, "roles", 2, "file-role");
    let table = [
        "--allow-apply",
        "--allow-sql-files",
        "public.schema_version",
    ];
    let alone = authorize(cli, fresh, &["--allow-apply", "--allow-roles"], 2);
    assert!(
        alone.to_string().contains("authorize.roles-need-sql-files"),
        "{alone}"
    );
    let let_roles = || {
        let allowed = authorize(cli, fresh, &[&table[..], &["--allow-roles"]].concat(), 0);
        let actions = json!(["observe", "apply", "sql_files", "roles"]);
        assert_eq!(allowed["data"]["allowed"], actions, "{allowed}");
    };
    let_roles();
    fixture_run(&endpoint, credentials, "CREATE TABLE public.early ()").await;
    refuse(fresh, baseline, "occupied", 4, "schema-not-empty");
    fixture_run(&endpoint, credentials, "DROP TABLE public.early").await;
    refuse(adopted, baseline, "adopted", 4, "already-started");
    for (key, name, reason) in [
        ("schema", "other", "version-table-outside-scope"),
        ("table", "schema_version", "version-table-history"),
    ] {
        let mut source = source.clone();
        source["version_tables"][0][key] = json!(name);
        write("tool-files.json", &source.to_string());
        refuse(fresh, baseline, reason, 2, reason);
    }
    write("tool-files.json", &source.to_string());

    let planned = plan(fresh, baseline, "baseline-plan", 0);
    assert_eq!(planned["data"]["plan"]["intent"], "sql_baseline");
    let shown = cli.invoke(&[
        "plan",
        "show",
        planned["data"]["plan"]["id"].as_str().unwrap(),
    ]);
    let view = &shown["data"]["sql_files"];
    assert_eq!(view["schema_basis"], "empty", "{shown}");
    assert_eq!(view["files"][0]["version"], "100", "{shown}");
    assert_eq!(view["version_tables"], source["version_tables"], "{shown}");
    // The permission counts when the plan runs.
    let made = "SELECT count(*)::int8 FROM pg_catalog.pg_roles WHERE rolname LIKE 'baseline_%'";
    allow_history(cli, fresh, "public.schema_version");
    let id = planned["data"]["plan"]["id"].as_str().unwrap();
    let denied = cli.invoke_status(&["apply", "--plan", id, "--request-id", "no-roles"], 3);
    assert!(
        denied.to_string().contains("apply.sql-file-roles"),
        "{denied}"
    );
    assert_eq!(denied["effect_status"], "none", "{denied}");
    assert_eq!(fixture_count(&endpoint, credentials, made).await, 0);
    let_roles();
    apply(&planned, "baseline");
    assert_eq!(fixture_count(&endpoint, credentials, made).await, 2);
    refuse(fresh, baseline, "again", 4, "already-started");
    refuse(
        fresh,
        &["--sql-next", "100_orders.sql"],
        "covered",
        2,
        "file-applied",
    );

    let read = |command: &str, body: Value| {
        let input = cli.source.join(format!("tool-{command}.json"));
        let document = json!({"api_version":1,"command":[command],"body":body});
        fs::write(&input, serde_json::to_vec(&document).unwrap()).unwrap();
        cli.invoke(&[command, "--input", input.to_str().unwrap()])["data"].clone()
    };
    let observe = |on: &SelectionInput| {
        let body = json!({"selection":on,"coverage":["relations_and_columns"]});
        json!({"type":"observation","ref":read("inspect", body)["observation_ref"]})
    };
    let compare = |same: bool| {
        for on in [adopted, fresh] {
            let history = inspect_live_status(cli, on)["external_history"].clone();
            assert_eq!(history["schema_state"], "current", "{history}");
            let source = &history["sources"][0];
            assert_eq!(source["state"], "current", "{history}");
            assert_eq!(source["source_id"], "tool", "{history}");
            // Both started at version 100.
            let start = match kept {
                Kept::OneRow => ("heads", json!([["100"]])),
                Kept::RowPerFile => ("entry_count", json!("1")),
            };
            assert_eq!(source[start.0], start.1, "{history}");
        }
        let compared = read(
            "diff",
            json!({"left":observe(adopted),"right":observe(fresh)}),
        );
        let changes = compared["changes"].as_array().unwrap();
        let in_catalog = |change: &Value| change["path"].as_str().unwrap().starts_with("/catalog");
        assert_ne!(changes.iter().any(in_catalog), same, "{compared}");
    };
    compare(true);
    for (sql, reason) in [
        (
            "UPDATE public.app_release SET name = '99'",
            "version-table-differs",
        ),
        (
            "ALTER TABLE public.app_release RENAME name TO was",
            "version-table-missing",
        ),
        ("ALTER TABLE public.app_release RENAME was TO name", ""),
        ("UPDATE public.app_release SET name = '100'", ""),
    ] {
        fixture_run(&endpoint, credentials, sql).await;
        if !reason.is_empty() {
            let output = plan(fresh, next, reason, 4).to_string();
            assert!(output.contains(reason), "{output}");
        }
    }
    let start = observe(fresh);
    for (on, name, same) in [(adopted, "adopted", false), (fresh, "fresh", true)] {
        let planned = plan(on, next, &format!("next-plan-{name}"), 0);
        apply(&planned, &format!("next-{name}"));
        compare(same);
    }
    let recorded = async |version| {
        let count = match kept {
            Kept::OneRow => "SELECT sum(version)::int8 FROM public.schema_version",
            // One row for each version from 100 on.
            Kept::RowPerFile => {
                "SELECT max(version)::int8 FROM public.schema_version \
                 HAVING min(version) = 100 AND count(*) = max(version) - 99"
            }
        };
        assert_eq!(fixture_count(&endpoint, credentials, count).await, version);
        let release = "SELECT name::int8 FROM public.app_release";
        assert_eq!(
            fixture_count(&endpoint, credentials, release).await,
            version
        );
    };
    recorded(101).await;

    // Down again with the SQL below each separator.
    let labelled = "CREATE VIEW labelled AS SELECT label FROM orders;\n\
         ---- create above / drop below ----\n\n\
         DROP VIEW labelled;\n";
    write("tool/102_labelled.sql", labelled);
    write("tool/103_note.sql", "SELECT 'cannot be undone';\n");
    let both = &["--sql-next", "102_labelled.sql"][..];
    let through = &["--sql-through", "103_note.sql"][..];
    let planned = plan(adopted, through, "later-plan-adopted", 0);
    apply(&planned, "later-adopted");
    refuse(adopted, through, "nothing-left", 2, "file-applied");
    apply(&plan(fresh, both, "later-plan-fresh", 0), "later-fresh");
    let down = |to: &'static str| ["--sql-down-to", to];
    for (on, to, reason) in [
        (adopted, "101", "file-no-down"),
        (adopted, "99", "down-beyond-origin"),
        (adopted, "103", "down-target"),
        (fresh, "103", "down-target"),
    ] {
        let request = format!("down-{reason}-{to}");
        refuse(on, &down(to), &request, 2, reason);
    }
    let mixed = [&down("100")[..], baseline].concat();
    refuse(fresh, &mixed, "down-mixed", 2, "plan.sql-start");
    write(
        "tool-files.json",
        &source.to_string().replace("\"tern\"", "\"plain\""),
    );
    refuse(fresh, &down("100"), "down-plain", 2, "down-format");
    write("tool-files.json", &source.to_string());
    write(
        "tool/102_labelled.sql",
        &labelled.replace("DROP VIEW", "DROP VIEW IF EXISTS"),
    );
    refuse(fresh, &down("100"), "down-changed", 2, "file-changed");
    fs::remove_file(cli.source.join("tool/102_labelled.sql")).unwrap();
    refuse(fresh, &down("100"), "down-missing", 2, "file-missing");
    write("tool/102_labelled.sql", labelled);

    let run_of = |request: &str| {
        cli.invoke(&["request", "show", request])["data"]["run_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    // The plan of going down, and the files it undoes.
    let undoing = |to, request: &str, files: &[(&str, &str, &str)]| {
        let planned = plan(fresh, &down(to), request, 0);
        assert_eq!(planned["data"]["plan"]["intent"], "sql_down");
        let id = planned["data"]["plan"]["id"].as_str().unwrap().to_owned();
        let shown = cli.invoke(&["plan", "show", &id]);
        let view = &shown["data"]["sql_files"];
        assert_eq!(view["direction"], "down", "{shown}");
        assert_eq!(view["schema_basis"], "last_file", "{shown}");
        let undone: Vec<_> = (view["files"].as_array().unwrap().iter())
            .map(|file| json!([file["version"], file["reverts"]]))
            .collect();
        let expected: Vec<_> = (files.iter())
            .map(|(version, applied, back)| {
                json!([version, {"run_id":run_of(applied),"version":back}])
            })
            .collect();
        assert_eq!(undone, expected, "{shown}");
        (id, view["files"][0].clone())
    };
    let (id, file) = undoing(
        "100",
        "down-plan",
        &[("102", "later-fresh", "101"), ("101", "next-fresh", "100")],
    );
    assert_eq!(file["sql"], "DROP VIEW labelled;", "{file}");
    assert_eq!(file["line"], "4", "{file}");
    let command = ["apply", "--plan", &id, "--request-id", "down"];
    let approved = [&command[..], &["--allow-data-loss"]].concat();
    let denied = cli.invoke_status(&command, 3).to_string();
    assert!(denied.contains("apply.allow-data-loss"), "{denied}");
    recorded(102).await;
    lose_answer(cli, &endpoint, credentials, &approved).await;
    refuse(fresh, next, "down-unknown", 4, "run-unresolved");
    refuse(fresh, &down("100"), "down-twice", 4, "102_labelled.sql");
    let found = cli.invoke(&["run", "reconcile", &run_of("down")]);
    assert_eq!(found["data"]["run"]["status"], "succeeded", "{found}");
    // The approval belongs to the run that has started, not to the question.
    let again = cli.invoke(&command);
    assert_eq!(again["data"]["replayed"], true, "{again}");
    recorded(100).await;
    let history = inspect_live_status(cli, fresh)["external_history"].clone();
    assert_eq!(history["schema_state"], "current", "{history}");
    assert_eq!(history["sources"][0]["state"], "current", "{history}");
    let changes = read("diff", json!({"left":start,"right":observe(fresh)}))["changes"].clone();
    assert!(!changes.to_string().contains("\"/catalog"), "{changes}");
    refuse(fresh, &down("100"), "down-done", 2, "down-target");

    // The files are pending again, and undoing them names their latest run.
    let again = [next, &["--sql-through", "102_labelled.sql"]].concat();
    apply(&plan(fresh, &again, "up-plan", 0), "up");
    let (id, _) = undoing("101", "down-one-plan", &[("102", "up", "101")]);
    let one = ["apply", "--plan", &id, "--request-id", "down-one"];
    cli.invoke(&[&one[..], &["--allow-data-loss"]].concat());
    recorded(101).await;
    undoing("100", "down-rest-plan", &[("101", "up", "100")]);
    apply(&plan(fresh, both, "last-plan", 0), "last");
    recorded(102).await;
    compare(true);
    if kept == Kept::RowPerFile {
        // What the tool compares with its files when it starts.
        let same = format!(
            "SELECT count(*)::int8 FROM public.schema_version JOIN (VALUES \
             (101, $file${labels}$file$), (102, $file${labelled}$file$)) AS file (version, body) \
             USING (version) WHERE file_sha256 = encode(sha256(convert_to(body, 'UTF8')), 'hex') \
             AND applied_at > now() - interval '10 minutes'"
        );
        assert_eq!(fixture_count(&endpoint, credentials, &same).await, 2);
    } else {
        // More columns than an adoption reads.
        let columns: Vec<_> = (0..300).map(|at| format!("c{at} integer")).collect();
        let columns = columns.join(", ");
        let wide = format!(
            "CREATE TABLE wide ({columns});\nCREATE TABLE wider ({columns});\n\
             ---- create above / drop below ----\nDROP TABLE wide, wider;\n"
        );
        write("tool/104_wide.sql", &wide);
        let range = [
            "--sql-next",
            "103_note.sql",
            "--sql-through",
            "104_wide.sql",
        ];
        apply(&plan(fresh, &range, "wide-plan", 0), "wide");
        let history = inspect_live_status(cli, fresh)["external_history"].clone();
        assert_eq!(history["schema_state"], "current", "{history}");
        let (id, _) = undoing("103", "narrow-plan", &[("104", "wide", "103")]);
        let narrow = ["apply", "--plan", &id, "--request-id", "narrow"];
        cli.invoke(&[&narrow[..], &["--allow-data-loss"]].concat());
        recorded(103).await;
    }
}

/// SQL files go on after Migra changed the scope they work in.
async fn check_scope_change(
    cli: &FixtureCli<'_>,
    (files, state): (&Path, &Path),
    (address, major): (SocketAddrV4, u16),
    schemas: &[&str],
) {
    let ca = fs::read(files.join("ca.der")).unwrap();
    let password = fs::read(files.join("password")).unwrap();
    let credentials = (password.as_slice(), ca.as_slice(), major);
    let endpoint = fixture_endpoint(address, "migra_second_fixture");
    fixture_run(&endpoint, credentials, "CREATE SCHEMA added").await;
    let (id, selected, _) = plan_scope_change(
        cli,
        (files, state),
        (address, major),
        ("second-fixture", "migra_second_fixture"),
        (schemas, &["public", "added"]),
    )
    .await;
    let changed = cli.invoke(&["apply", "--plan", &id, "--request-id", "change-scope"]);
    assert_eq!(changed["data"]["run"]["status"], "succeeded", "{changed}");
    // Nothing recorded what the new schemas hold.
    let graph = Some(OpaqueId("fixture-graph".into()));
    let selected = SelectionInput { graph, ..selected };
    let history = inspect_live_status(cli, &selected)["external_history"].clone();
    assert_eq!(history["schema_state"], "unknown", "{history}");
    allow_history(cli, &selected, "public.schema_version");
    let target = &selected.target.as_ref().unwrap().0;
    for (file, basis) in [("103_note.sql", "observed"), ("104_added.sql", "last_file")] {
        let sql = "CREATE TABLE added.kept (id integer);\n";
        fs::write(cli.source.join("tool/104_added.sql"), sql).unwrap();
        let planned = cli.invoke(&[
            "plan",
            "create",
            "--sql-source",
            "tool-files.json",
            "--sql-next",
            file,
            "--target",
            target,
            "--scope",
            "fixture-scope",
            "--graph",
            "fixture-graph",
            "--request-id",
            &format!("plan-{file}"),
        ]);
        let plan = planned["data"]["plan"]["id"].as_str().unwrap();
        let shown = cli.invoke(&["plan", "show", plan]);
        assert_eq!(shown["data"]["sql_files"]["schema_basis"], basis, "{shown}");
        let applied = cli.invoke(&["apply", "--plan", plan, "--request-id", file]);
        assert_eq!(applied["data"]["run"]["status"], "succeeded", "{applied}");
    }
}

/// Change the schemas of `fixture-scope` and plan it for the database of
/// `connection`. Gives the plan, the new selection and the scope revision.
async fn plan_scope_change(
    cli: &FixtureCli<'_>,
    directories: (&Path, &Path),
    (address, major): (SocketAddrV4, u16),
    (connection, database): (&str, &str),
    (from, to): (&[&str], &[&str]),
) -> (String, SelectionInput, Value) {
    let configuration = cli.source.join("migra.toml");
    let contents = fs::read_to_string(&configuration).unwrap();
    let (from, names) = (json!(from).to_string(), json!(to).to_string());
    fs::write(&configuration, contents.replacen(&from, &names, 1)).unwrap();
    let registered = cli.invoke(&[
        "target",
        "register",
        "Changed schema scope",
        "--adapter",
        "postgresql",
        "--connection-ref",
        connection,
        "--scope-ref",
        "fixture-scope",
    ]);
    let target = OpaqueId(
        registered["data"]["resource"]["id"]
            .as_str()
            .unwrap()
            .into(),
    );
    let revision = registered["data"]["resource"]["scope_snapshots"][0]["revision"].clone();
    assert!(revision.is_string());
    let selected = SelectionInput {
        target: Some(target),
        scope: Some(OpaqueId("fixture-scope".into())),
        ..Default::default()
    };
    initialize_authority(
        directories,
        (address, major, database),
        &selected,
        cli,
        Authority::Existing,
        to,
    )
    .await;
    let input = cli.source.join("change-scope.json");
    let document = json!({
        "api_version":1, "command":["plan","create"], "request_id":"journey-change-scope",
        "body":{"intent":{"type":"scope","scope":"fixture-scope","to_scope_revision":revision},
            "selection":{"type":"scalar","selection":selected}},
    });
    fs::write(&input, serde_json::to_vec(&document).unwrap()).unwrap();
    let planned = cli.invoke(&["plan", "create", "--input", input.to_str().unwrap()]);
    assert_eq!(planned["data"]["plan"]["intent"], "scope");
    let plan = planned["data"]["plan"]["id"].as_str().unwrap().to_owned();
    (plan, selected, revision)
}

async fn initialize_baseline(
    cli: &FixtureCli<'_>,
    (target_id, database): (&str, &str),
    selection: &SelectionInput,
) {
    let absent = cli.invoke(&[
        "inspect",
        "--target",
        target_id,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    assert_eq!(absent["effect_status"], "none");
    let plan_input = cli.source.join("baseline-input.json");
    fs::write(&plan_input, serde_json::to_vec(&json!({
        "api_version":1, "command":["plan","create"], "request_id":format!("journey-baseline-plan:{database}"),
        "body":{"intent":{"type":"baseline", "state":absent["data"]["observation_ref"],
            "management_scope":absent["data"]["selection"]["selection"]["resolved_extent"],"initialize_authority":true},
            "selection":{"type":"scalar","selection":selection}, "check":false},
    })).unwrap()).unwrap();
    let plan = cli.invoke(&["plan", "create", "--input", plan_input.to_str().unwrap()]);
    assert_eq!(plan["data"]["plan"]["intent"], "baseline");
    let request_id = format!("journey-baseline-apply:{database}");
    let command = [
        "apply",
        "--plan",
        plan["data"]["plan"]["id"].as_str().unwrap(),
        "--request-id",
        request_id.as_str(),
    ];
    let created = cli.invoke(&command);
    assert_eq!(created["data"]["run"]["status"], "succeeded");
    assert_eq!(
        cli.invoke(&command)["data"]["receipt_ref"],
        created["data"]["receipt_ref"]
    );
}
