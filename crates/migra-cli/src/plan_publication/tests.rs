use super::*;
use crate::{
    initialization_command,
    local_initialization::LocalInitializationHost,
    local_project_session::{self, Access},
};
use migra_app::management::target_read::TargetObservation as TargetRow;
use migra_contracts::{
    cli::{FormatRevisionOne, ScopeSnapshot, TargetRecord, TargetRecordKind, TargetState},
    codec::sha256,
    commands::ArtifactDocument,
    diagnostic_archive::DiagnosticArchive,
    diagnostics::DiagnosticCatalog,
    storage as s,
};
use migra_core::{ScalarSemantics, StandardScalars};
use migra_store::{admission::ContextualArtifactAdmission, catalog::CatalogChanges};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Follower {
    child: std::process::Child,
    events: std::sync::mpsc::Receiver<String>,
}

impl Follower {
    fn start(cli: &FixtureCli<'_>, run: &OpaqueId) -> Self {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;
        let mut child = Command::new(cli.executable)
            .args(["run", "events", &run.0, "--follow", "--output", "jsonl"])
            .current_dir(cli.source)
            .env("HOME", cli.home)
            .env("USERPROFILE", cli.home)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, events) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else {
                    break;
                };
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self { child, events }
    }

    fn next(&self) -> serde_json::Value {
        let line = self
            .events
            .recv_timeout(std::time::Duration::from_secs(4))
            .expect("next event is written while follow remains active");
        serde_json::from_str(&line).unwrap()
    }

    fn finish(&mut self) {
        use std::io::Read;
        use std::sync::mpsc::RecvTimeoutError;
        assert_eq!(
            self.events.recv_timeout(std::time::Duration::from_secs(4)),
            Err(RecvTimeoutError::Disconnected)
        );
        let mut errors = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut errors)
            .unwrap();
        assert!(self.child.wait().unwrap().success(), "{errors}");
        assert!(errors.is_empty(), "{errors}");
    }
}

impl Drop for Follower {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn id<T>(value: &str) -> c::Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn must<T>(result: Result<T, PortError>, publications: &Publications) -> T {
    result.unwrap_or_else(|error| panic!("{:?} {:?}", error.code, publications.wire(&error)))
}
fn codec_error(failure: CodecFailure) -> CodecError {
    CodecError {
        code: failure.code,
        diagnostics: vec![],
    }
}

#[test]
fn native_plan_publication_restores_original_and_fences_stale_target() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(scenario(None));
}

#[test]
#[ignore = "devtools run test:run-history provides the real CLI binary"]
fn fresh_process_restores_original_run_and_request() {
    let executable =
        PathBuf::from(std::env::var_os("MIGRA_HISTORY_FIXTURE_CLI").expect("built CLI fixture"));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(scenario(Some(&executable)));
}

async fn scenario(cli: Option<&Path>) {
    let unique = migra_platform::startup::monotonic_ns();
    let fixture = Fixture(
        std::env::temp_dir().join(format!("migra-plan-record-{}-{unique}", std::process::id())),
    );
    let source = fixture.0.join("checkout");
    let home = fixture.0.join("home");
    let state = home.join(".migra");
    fs::create_dir(&fixture.0).unwrap();
    fs::create_dir(&source).unwrap();
    fs::create_dir(&home).unwrap();
    let registry = BuiltinRegistry::load(codec_error).unwrap();
    let invocation = OpaqueId("plan-publication-fixture".into());
    let call = initialization_command::call(&invocation).unwrap();
    let catalog = Arc::new(DiagnosticCatalog::builtin().unwrap());
    let mut facts = catalog.input_facts(
        invocation,
        w::Program::Migra,
        vec!["plan".into(), "create".into()],
    );
    facts.origin = w::DiagnosticOrigin::Builtin {
        component: "migra-cli.plan-publication".into(),
    };
    let publications = Publications::new(
        catalog,
        Arc::new(DiagnosticArchive::new(4096, 8 * 1024 * 1024)),
        facts,
    )
    .unwrap();
    let host = LocalInitializationHost::open(
        initialization_command::native(&source),
        initialization_command::native(&state),
        call.clone(),
        None,
        |_, _: &CallContext| publications.error(ErrorCode::Denied, "fixture.policy"),
        |cause: migra_host::authorization::AuthorizationFault, _: &CallContext| {
            publications.error(cause.code, "fixture.policy")
        },
    )
    .await
    .unwrap_or_else(|_| panic!("initialize fixture owner"));
    let context = host
        .authorize()
        .await
        .unwrap_or_else(|_| panic!("authorize fixture initialization"));
    let diagnostics = must(
        publications.store(&context.actor.policy, &call),
        &publications,
    );
    let errors = publications.clone();
    host.initialize(
        crate::local_initialization::reservation::LocalProjectIntent {
            request_id: id("fixture-initialize"),
            requested_project_id: Some(id("plan-project")),
            name: None,
        },
        "local",
        diagnostics,
        &migra_host::identities::RandomIdentities {
            diagnostics: |_: migra_platform::PlatformError, _: &CallContext| {
                publications.error(ErrorCode::Unavailable, "fixture.random")
            },
        },
        ContextualArtifactAdmission {
            registry: BuiltinRegistry::load(codec_error).unwrap(),
            cache: Default::default(),
            errors: move |_: CodecFailure, _: &c::ArtifactRef, _: &CallContext| {
                errors.error(ErrorCode::IntegrityFailed, "fixture.artifact")
            },
        },
    )
    .await
    .unwrap_or_else(|_| panic!("initialize isolated project"));
    drop(host);
    let local_project_session::Session {
        owner,
        context,
        stores,
    } = must(
        local_project_session::open(
            initialization_command::native(&source),
            initialization_command::native(&state),
            call.clone(),
            &publications,
            Access::PublishArtifact,
        )
        .await,
        &publications,
    );
    let call = &context.call;
    let mut progress = Progress::default();
    let fixture_operation = id("fixture-plan-prerequisites");
    let freeze = |kind, value| {
        must(
            objects::freeze(&registry, kind, value, &publications),
            &publications,
        )
    };
    let candidate = freeze(
        "migra.data",
        serde_json::json!({"purpose":"retained fixture candidate"}),
    );
    let provider = freeze(
        "migra.data",
        serde_json::json!({"purpose":"retained fixture provider"}),
    );
    let runtime_manifest = freeze(
        "migra.data",
        serde_json::json!({"purpose":"retained fixture provider runtime"}),
    );
    let scope = freeze(
        "migra.data",
        serde_json::json!({"type":"postgresql.schemas","version":1,"names":["fixture_scope"]}),
    );
    let scope_id = OpaqueId("fixture-scope".into());
    let target_id = OpaqueId("fixture-target".into());
    let graph_id = OpaqueId("fixture-graph".into());
    let snapshot = ScopeSnapshot {
        id: scope_id.clone(),
        revision: w::Revision("scope:1".into()),
        digest: scope.artifact().digest.clone(),
    };
    let target_record = TargetRecord {
        kind: TargetRecordKind::TargetRecord,
        format_revision: FormatRevisionOne(1),
        id: target_id.clone(),
        state: TargetState::Active {
            name: "Fixture target".into(),
            adapter_id: "postgresql".into(),
            connection_ref: "fixture".into(),
            connection_snapshot: provider.artifact().clone(),
            connection_revision: w::Revision("connection:1".into()),
            scope_snapshots: vec![snapshot.clone()],
            identity_observation: None,
        },
    };
    let target = freeze(
        "migra.target_record",
        serde_json::to_value(&target_record).unwrap(),
    );
    for object in [&candidate, &provider, &runtime_manifest, &target] {
        must(
            objects::publish(
                &stores,
                &registry,
                &fixture_operation,
                object,
                call,
                &publications,
                &mut progress,
            )
            .await,
            &publications,
        );
    }
    let pin = must(
        build_command::retain(
            &stores,
            &fixture_operation,
            target.artifact(),
            call,
            &publications,
            &mut progress,
        )
        .await,
        &publications,
    );
    let target_row = must(
        build_command::effect(
            stores
                .projects
                .compare_put(ProjectRecordWrite {
                    operation_id: id("fixture-target-record"),
                    project_id: stores.project_id().clone(),
                    key: ProjectRecordKey::Target {
                        id: target_id.clone(),
                    },
                    schema: w::raw_core::schema(target.schema()).unwrap(),
                    payload: w::raw_core::artifact(target.artifact()).unwrap(),
                    references: ProtocolCodec::new(&registry)
                        .artifact_references(target.artifact(), target.bytes(), objects::limits())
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
    let selected = RegisteredSelection {
        selected: crate::plan_selection::DatabaseSelection {
            target: target_id.clone(), scope: scope_id.clone(), graph: graph_id.clone(), environment: None,
            binding: None, resource: "database".into(), goal: Some(candidate.artifact().clone()),
        },
        scope: snapshot,
        target: TargetRow {
            record: target_record, revision: target_row.revision.clone(), payload: target_row.payload,
            name_index: s::TargetNameIndexRecord {
                kind: s::TargetNameKind::TargetName, format_version: 1, name: "Fixture target".into(),
                target_id: target_id.clone(), state: s::UniqueIndexState::Bound {},
            },
            name_index_revision: w::Revision("name:1".into()),
        },
        declaration: serde_json::from_value(serde_json::json!({
            "id":scope_id,"adapter":"postgresql",
            "selector":{"type":"postgresql.schemas","version":1,"names":["fixture_scope"]},
        })).unwrap(),
        connection: serde_json::from_value(serde_json::json!({
            "id":"fixture","adapter":"postgresql",
            "endpoint":{"kind":"tcp_database","host":"localhost","port":5432,"database":"fixture","user":"fixture","tls":{"kind":"verify_full","trust_ref":"fixture"}},
            "credential":{"kind":"none"},
        })).unwrap(),
    };
    let lock = must(
        crate::lock_command::read_lock(&registry, owner.roots(), &stores, call, &publications)
            .await,
        &publications,
    );
    let profile = d::FixedRuntimeProfileRef {
        adapter_id: OpaqueId("migra.postgres".into()),
        descriptor: provider.artifact().clone(),
        profile_id: OpaqueId("fixture-provider".into()),
        runtime_manifest: runtime_manifest.artifact().clone(),
    };
    let runtime = s::RuntimeRequirement {
        release_manifest: w::ArtifactRef {
            kind: "migra.release".into(),
            format_revision: 1,
            digest: sha256(b"fixture release"),
            byte_length: w::UInt64Decimal("15".into()),
        },
        executable_digest: sha256(b"fixture executable"),
        native_target: env!("MIGRA_BUILD_TARGET").into(),
    };
    let request = id("native-fixed-plan");
    let meaning = |name: &str| {
        w::codec::canonical_json(MEANING, &serde_json::json!(name))
            .unwrap()
            .digest
    };
    let mut fields = SelectionInput {
        target: Some(target_id),
        scope: Some(scope_id),
        graph: Some(graph_id.clone()),
        ..Default::default()
    };
    let recipe = d::RecipeIr {
        kind: d::RecipeKind::MigraIr,
        ir_version: 1,
        context: d::CandidateContext::Graph {
            project_id: OpaqueId(stores.project_id().as_str().into()),
            graph_id,
        },
        change_id: OpaqueId("fixture-change".into()),
        resources: vec![],
        inputs: vec![],
        secrets: vec![],
        steps: vec![],
        obligations: vec![],
        reverse: vec![],
    };
    let observed = || {
        let stamp = c::ObservationStamp {
            observed_at: StandardScalars
                .timestamp("2026-12-04T00:00:00Z".into())
                .unwrap(),
            evidence: vec![],
        };
        let identity = c::ObservedTargetIdentity::Database {
            physical_target_id: id("fixture-physical-target"),
            target_incarnation: Some(id("fixture-incarnation")),
            authority_presence: c::AuthorityPresence::Present,
        };
        let check = || c::CheckResult::Satisfied {
            stamp: stamp.clone(),
        };
        TargetObservation {
            inspection: c::Inspection {
                target: c::InspectionTarget {
                    registered_target_id: id("fixture-target"),
                    binding: w::raw_core::artifact(target.artifact()).unwrap(),
                    binding_revision: w::raw_core::revision(&target_row.revision).unwrap(),
                    profile: w::raw_core::runtime_profile(&profile).unwrap(),
                    expected_identity: Some(identity.clone()),
                    requested_scope: Some(w::raw_core::artifact(scope.artifact()).unwrap()),
                },
                actual_identity: c::IdentityObservation::Observed {
                    value: Box::new(identity),
                    stamp: stamp.clone(),
                },
                identity: check(),
                scope: check(),
                profile_eligibility: check(),
                facts: vec![],
                coverage: c::Coverage {
                    requested: vec![],
                    checked: vec![],
                    excluded: vec![],
                    unsupported: vec![],
                },
                stamp,
            },
            authority_revision: Some(1),
            relation_columns: None,
            catalog: None,
            policy: provider.artifact().clone(),
            credential_observation: serde_json::json!({"kind":"fixture observed credentials"}),
        }
    };
    macro_rules! prepared {
        ($selection:expr, $meaning:expr) => {
            ReadyPlan {
                adoption: None,
                bootstrap: None,
                metadata_intent: None,
                scope_identity: None,
                restore_relation: None,
                files: None,
                absent_column: None,
                request_id: &request,
                meaning: meaning($meaning),
                requested: &fields,
                selected: $selection,
                candidate: candidate.artifact().clone(),
                recipe: recipe.clone(),
                operation: None,
                reverse: None,
                lock: &lock.record,
                worktree_lock: crate::lock_command::worktree_key(owner.roots()),
                runtime: &runtime,
                schema_bundle: provider.artifact(),
                profile: &profile,
                scope: &scope,
                observed: PlanObservation::Postgres(Box::new(observed())),
                pages: vec![],
                alias: None,
            }
        };
    }
    let missing = publish(
        &registry,
        &stores,
        prepared!(&selected, "fixed"),
        call,
        &publications,
        &mut progress,
    )
    .await;
    assert!(
        missing.is_err(),
        "unretained runtime must block publication"
    );
    assert!(
        must(
            stores
                .projects
                .lookup_request(stores.project_id().clone(), request.clone(), call.clone())
                .await,
            &publications
        )
        .is_none()
    );
    let runtime_catalog = owner.runtime();
    admit_fixture_runtime(runtime_catalog, &runtime, call);
    let mut stale = selected;
    let current_revision = stale.target.revision.clone();
    stale.target.revision = w::Revision("stale-binding".into());
    let conflict = publish(
        &registry,
        &stores,
        prepared!(&stale, "fixed"),
        call,
        &publications,
        &mut progress,
    )
    .await;
    assert!(
        matches!(&conflict, Err(error) if error.code == ErrorCode::Conflict),
        "stale plan publication: {:?}",
        conflict.err().map(|error| error.code)
    );
    stale.target.revision = current_revision;
    let first = must(
        publish(
            &registry,
            &stores,
            prepared!(&stale, "fixed"),
            call,
            &publications,
            &mut progress,
        )
        .await,
        &publications,
    );
    let entry = must(
        stores
            .projects
            .lookup_request(stores.project_id().clone(), request.clone(), call.clone())
            .await,
        &publications,
    )
    .unwrap();
    assert_eq!(
        must(
            recover(&registry, &stores, &entry, call, &publications).await,
            &publications
        ),
        first
    );
    if let Some(executable) = cli {
        exercise_artifact_archive(
            &registry,
            &stores,
            &FixtureCli {
                executable,
                source: &source,
                home: &home,
            },
            &fixture.0,
            call,
            &publications,
            &mut progress,
        )
        .await;
    }
    fields.env = Some("Different environment".into());
    let changed = publish(
        &registry,
        &stores,
        prepared!(&stale, "changed"),
        call,
        &publications,
        &mut progress,
    )
    .await;
    assert!(matches!(changed, Err(error) if error.code == ErrorCode::Conflict));
    let entry = must(
        stores
            .projects
            .lookup_request(stores.project_id().clone(), request, call.clone())
            .await,
        &publications,
    )
    .unwrap();
    assert_eq!(
        must(
            recover(&registry, &stores, &entry, call, &publications).await,
            &publications
        ),
        first
    );
    exercise_original_run(
        &registry,
        &stores,
        &first,
        &stale,
        cli.map(|executable| FixtureCli {
            executable,
            source: &source,
            home: &home,
        }),
        progress.reporting(call, &publications),
    )
    .await;
}

async fn exercise_artifact_archive<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    cli: &FixtureCli<'_>,
    fixture: &Path,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) {
    let child = must(
        objects::freeze(
            registry,
            "migra.data",
            serde_json::json!({ "fixture": "immutable child" }),
            publications,
        ),
        publications,
    );
    let root = must(
        objects::freeze(
            registry,
            "migra.artifact_ref",
            serde_json::json!({
                "kind":"migra.artifact_ref", "format_version":1, "name":"archive-fixture", "artifact":child.artifact(),
            }),
            publications,
        ),
        publications,
    );
    for entry in [&child, &root] {
        must(
            objects::publish(
                stores,
                registry,
                &id("fixture-archive"),
                entry,
                call,
                publications,
                progress,
            )
            .await,
            publications,
        );
    }
    fs::write(
        cli.source.join("export-input.json"),
        serde_json::to_vec(&serde_json::json!({
            "api_version":1, "command":["artifact","export"], "request_id":"fixture-export",
            "body":{"artifact":{"type":"exact", "artifact":root.artifact()},"out":"archive.migra"},
        }))
        .unwrap(),
    )
    .unwrap();
    let exported = cli.invoke(&["artifact", "export", "--input", "export-input.json"]);
    assert_eq!(
        exported["data"]["source_ref"],
        serde_json::to_value(root.artifact()).unwrap()
    );
    let archive = cli.source.join("archive.migra");
    let original = must(
        crate::archive_file::read(registry, &fs::read(&archive).unwrap(), publications),
        publications,
    );
    let (recovered, reused) = must(
        original
            .restore(
                registry,
                stores,
                &id("fixture-archive"),
                call,
                publications,
                progress,
            )
            .await,
        publications,
    );
    assert_eq!(
        recovered,
        [child.artifact().clone(), root.artifact().clone()]
    );
    assert!(reused.is_empty());
    let (recovered, reused) = must(
        original
            .restore(
                registry,
                stores,
                &id("fixture-other-archive-request"),
                call,
                publications,
                progress,
            )
            .await,
        publications,
    );
    assert!(recovered.is_empty());
    assert_eq!(reused, [child.artifact().clone(), root.artifact().clone()]);
    let cold = fixture.join("archive-receiver");
    let cold_home = fixture.join("archive-receiver-home");
    fs::create_dir(&cold).unwrap();
    fs::create_dir(&cold_home).unwrap();
    let target = FixtureCli {
        executable: cli.executable,
        source: &cold,
        home: &cold_home,
    };
    target.invoke(&["init", "--project-id", "fixture-archive-receiver"]);
    let diagnosis = target.invoke_status(&["doctor"], 5);
    assert_eq!(diagnosis["effect_status"], "none");
    assert_eq!(diagnosis["data"]["repairs_performed"], false);
    assert!(
        diagnosis["data"]["gate"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["code"] == "cli.pin" && entry["status"] == "unsatisfied")
    );
    assert_eq!(
        target.invoke(&["adapter", "list"])["data"]["items"],
        serde_json::json!([])
    );
    assert_eq!(
        target.invoke(&["adapter", "check"])["data"]["checks"],
        serde_json::json!([])
    );
    let install = target.invoke(&["adapter", "install", "--locked"]);
    assert_eq!(install["effect_status"], "none");
    assert_eq!(install["data"]["adapters"], serde_json::json!([]));
    assert_eq!(
        target.invoke(&["artifact", "list"])["data"]["items"],
        serde_json::json!([])
    );
    let mut tampered = fs::read(&archive).unwrap();
    *tampered.last_mut().unwrap() ^= 1;
    fs::write(cold.join("tampered.migra"), &tampered).unwrap();
    let output = Command::new(target.executable)
        .args([
            "artifact",
            "import",
            "--file",
            "tampered.migra",
            "--output",
            "json",
        ])
        .current_dir(target.source)
        .env("HOME", target.home)
        .env("USERPROFILE", target.home)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let rejected: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(rejected["data"].is_null());
    assert_eq!(
        target.invoke(&["artifact", "list"])["data"]["items"],
        serde_json::json!([])
    );
    let args = [
        "artifact",
        "import",
        "--file",
        archive.to_str().unwrap(),
        "--request-id",
        "fixture-import",
    ];
    let imported = target.invoke(&args);
    assert_eq!(
        imported["data"]["resource"]["ref"],
        serde_json::to_value(root.artifact()).unwrap()
    );
    assert_eq!(
        imported["data"]["resource"]["closure"],
        serde_json::json!([child.artifact()])
    );
    assert_eq!(imported["data"]["resource"]["pins"][0]["state"], "active");
    let replay = target.invoke(&args);
    assert_eq!(replay["data"]["resource"], imported["data"]["resource"]);
    assert_eq!(replay["data"]["replayed"], true);
    fs::write(cold.join("publish-input.json"), serde_json::to_vec(&serde_json::json!({
        "api_version":1, "command":["artifact","publish"], "request_id":"fixture-artifact-alias",
        "body":{"artifact":{"type":"exact", "artifact":root.artifact()},"ref_name":"restored-history"},
    })).unwrap()).unwrap();
    target.invoke(&["artifact", "publish", "--input", "publish-input.json"]);
    let shown = target.invoke(&["artifact", "show", "restored-history"]);
    assert_eq!(
        shown["data"]["ref"],
        serde_json::to_value(root.artifact()).unwrap()
    );
    assert_eq!(shown["data"]["display_name"], "restored-history");
}

pub(crate) struct FixtureCli<'a> {
    pub executable: &'a Path,
    pub source: &'a Path,
    pub home: &'a Path,
}
impl FixtureCli<'_> {
    #[track_caller]
    pub(crate) fn invoke(&self, args: &[&str]) -> serde_json::Value {
        self.invoke_status(args, 0)
    }

    #[track_caller]
    pub(crate) fn invoke_status(&self, args: &[&str], exit: i32) -> serde_json::Value {
        let output = self.output(args);
        let result: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
                panic!(
                    "arguments: {args:?}\nexit: {}\nstdout: {}\nstderr: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
            });
        assert_eq!(
            output.status.code(),
            Some(exit),
            "arguments: {args:?}\n{result}\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
        result
    }

    pub(crate) fn output(&self, args: &[&str]) -> std::process::Output {
        self.start(args).wait_with_output().unwrap()
    }

    pub(crate) fn start(&self, args: &[&str]) -> std::process::Child {
        Command::new(self.executable)
            .args(args)
            .args(["--output", "json"])
            .current_dir(self.source)
            .env("HOME", self.home)
            .env("USERPROFILE", self.home)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    }
}

async fn exercise_original_run<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    data: &PlanCreateData,
    registered: &RegisteredSelection,
    cli: Option<FixtureCli<'_>>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) {
    use crate::run_store;
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let PlanCreateData::Single { plan } = data else {
        panic!("expected scalar fixture")
    };
    let shown = must(
        plan_command::show(registry, stores, call, &plan.id, publications).await,
        publications,
    );
    let Nullable::Value(execution) = shown.execution_manifest else {
        panic!("expected fixed execution")
    };
    let ArtifactDocument::ExecutionManifest(execution) = must(
        objects::document(stores, registry, &execution, call, publications).await,
        publications,
    ) else {
        panic!("expected execution artifact")
    };
    let request_id = OpaqueId("fixture-apply".into());
    let timestamp = d::Timestamp("2026-12-04T00:00:01Z".into());
    let mut run = x::RetainedRun {
        kind: x::RetainedRunKind::Run,
        format_revision: 1,
        project_id: OpaqueId(stores.project_id().as_str().into()),
        run_id: run_store::run_id(&request_id, &plan.r#ref),
        request_id,
        meaning_digest: w::codec::canonical_json(
            MEANING,
            &serde_json::json!({
                "command":"apply", "project_id":stores.project_id().as_str(),
                "body":{"plan":{"type":"stored","plan_id":plan.id},"detach":false},
            }),
        )
        .unwrap()
        .digest,
        plan_id: plan.id.clone(),
        plan: plan.r#ref.clone(),
        runtime: execution.runtime_closure,
        attempt_id: OpaqueId("fixture-attempt".into()),
        effect_id: Some(OpaqueId("fixture-committed-effect".into())),
        accepted_at: timestamp.clone(),
        updated_at: timestamp,
        state: x::RetainedRunState::Reserved {},
        previous: None,
    };
    let reserved = must(
        run_store::reserve(registry, stores, &run, vec![], call, publications, progress).await,
        publications,
    );
    let mut detached = run.clone();
    detached.request_id = OpaqueId("fixture-detached".into());
    detached.run_id = run_store::run_id(&detached.request_id, &detached.plan);
    detached.attempt_id = OpaqueId("fixture-worker-attempt".into());
    detached.meaning_digest = w::codec::canonical_json(MEANING, &serde_json::json!({
        "command":"apply","project_id":stores.project_id().as_str(),
        "body":{"plan":{"type":"stored","plan_id":plan.id},"detach":true,"runner":"fixture-worker"},
    })).unwrap().digest;
    assert!(
        matches!(run_store::reserve(registry, stores, &detached, vec![], call, publications, progress).await,
        Err(error) if error.code == ErrorCode::Conflict)
    );
    let assignment = w::worker::Assignment {
        run: detached.run_id.clone(),
        request: detached.request_id.clone(),
        meaning: detached.meaning_digest.clone(),
        plan: detached.plan.clone(),
        runtime: detached.runtime.clone(),
        runner: OpaqueId("fixture-worker".into()),
        policy: w::codec::sha256(b"fixture-worker-policy"),
    };
    let Nullable::Value(core) = shown.core else {
        panic!("original plan core");
    };
    let worker_profile = core.policy;
    must(
        crate::worker_command::reserve_assignment(
            registry,
            stores,
            &assignment,
            &worker_profile,
            call,
            publications,
            progress,
        )
        .await,
        publications,
    );
    let mut foreign = assignment.clone();
    foreign.runner.0 = "other-runner".into();
    let rejected = crate::worker_command::reserve_assignment(
        registry,
        stores,
        &foreign,
        &worker_profile,
        call,
        publications,
        progress,
    )
    .await;
    assert!(matches!(rejected, Err(error) if error.code == ErrorCode::Conflict));
    let queued = must(
        run_store::store(
            registry,
            stores,
            &detached,
            None,
            vec![],
            progress.reporting(call, publications),
        )
        .await,
        publications,
    );
    assert!(
        must(
            crate::worker_command::read_acceptance(
                registry,
                stores,
                &assignment,
                call,
                publications,
            )
            .await,
            publications
        )
        .is_none()
    );
    let generation = w::Revision("fixture-worker-generation".into());
    must(
        crate::worker_command::acknowledge(
            registry,
            stores,
            &queued,
            &assignment,
            &generation,
            progress.reporting(call, publications),
        )
        .await,
        publications,
    );
    let original = must(
        crate::worker_command::read_acceptance(registry, stores, &assignment, call, publications)
            .await,
        publications,
    )
    .expect("durable worker acknowledgement");
    detached.state = x::RetainedRunState::Cancelled {};
    let later = must(
        run_store::store(
            registry,
            stores,
            &detached,
            Some(&queued),
            vec![],
            progress.reporting(call, publications),
        )
        .await,
        publications,
    );
    let replay = must(
        crate::worker_command::accepted_result(
            registry,
            stores,
            &later,
            &assignment,
            true,
            progress.reporting(call, publications),
        )
        .await,
        publications,
    );
    assert_eq!(replay.receipt_ref, Nullable::Value(original.0));
    assert!(matches!(
        replay.run, Nullable::Value(view) if view.id == assignment.run && view.revision == original.1.run_revision
            && view.status == w::cli::RunStatus::Accepted
    ));
    let mut cancelled = run.clone();
    cancelled.request_id = OpaqueId("fixture-pre-dispatch-cancel".into());
    cancelled.run_id = run_store::run_id(&cancelled.request_id, &cancelled.plan);
    cancelled.attempt_id = OpaqueId("fixture-cancel-attempt".into());
    let before_cancel = must(
        run_store::store(
            registry,
            stores,
            &cancelled,
            None,
            vec![],
            progress.reporting(call, publications),
        )
        .await,
        publications,
    );
    cancelled.state = x::RetainedRunState::Cancelled {};
    let after_cancel = must(
        run_store::store(
            registry,
            stores,
            &cancelled,
            Some(&before_cancel),
            vec![],
            progress.reporting(call, publications),
        )
        .await,
        publications,
    );
    cancelled.state = x::RetainedRunState::Dispatching {};
    let stale = run_store::store(
        registry,
        stores,
        &cancelled,
        Some(&before_cancel),
        vec![],
        progress.reporting(call, publications),
    )
    .await;
    assert!(matches!(stale, Err(error) if error.code == ErrorCode::Conflict));
    let view = must(
        run_store::project(registry, stores, &after_cancel, true, call, publications).await,
        publications,
    );
    assert!(
        matches!(view.run, Nullable::Value(run) if run.status == w::cli::RunStatus::Cancelled && run.effect_status == w::EffectStatus::None)
    );
    assert!(!view.resume_allowed);
    if let Some(cli) = &cli {
        let waiting = cli.invoke_status(
            &[
                "run",
                "wait",
                &run.run_id.0,
                "--until",
                "completed",
                "--wait-timeout",
                "1ms",
            ],
            7,
        );
        assert_eq!(waiting["data"]["run"]["status"], "accepted");
    }
    run.state = x::RetainedRunState::Dispatching {};
    let original = must(
        run_store::store(
            registry,
            stores,
            &run,
            Some(&reserved),
            vec![],
            progress.reporting(call, publications),
        )
        .await,
        publications,
    );
    let before = must(
        run_store::project(registry, stores, &original, false, call, publications).await,
        publications,
    );
    assert_eq!(before.receipt_ref, Nullable::Null);
    assert!(
        matches!(before.run, Nullable::Value(run) if run.effect_status == w::EffectStatus::Unknown)
    );
    let mut follower = cli.as_ref().map(|cli| {
        let mut follower = Follower::start(cli, &run.run_id);
        let reserved = follower.next();
        let running = follower.next();
        assert_eq!(reserved["payload"]["status"], "accepted");
        assert_eq!(running["payload"]["status"], "running");
        assert!(follower.child.try_wait().unwrap().is_none());
        assert_ne!(reserved["cursor"], running["cursor"]);
        follower
    });
    if let Some(cli) = &cli {
        let shown = cli.invoke(&["run", "show", &run.run_id.0]);
        assert_eq!(shown["data"]["run"]["status"], "unknown");
        assert_eq!(shown["data"]["run"]["effect_status"], "unknown");
        assert!(shown["data"]["receipt_ref"].is_null());
        let request = cli.invoke(&["request", "show", &run.request_id.0]);
        assert_eq!(request["data"]["disposition"], "unknown");
        assert_eq!(request["data"]["run_id"], run.run_id.0);
        let uncertain = cli.invoke_status(
            &[
                "run",
                "wait",
                &run.run_id.0,
                "--until",
                "completed",
                "--wait-timeout",
                "1ms",
            ],
            6,
        );
        assert_eq!(uncertain["data"]["run"]["status"], "unknown");
    }
    let receipt = must(
        objects::freeze(
            registry,
            "migra.plan_run_receipt",
            serde_json::json!({
                "kind":"migra.plan_run_receipt","format_revision":1,
                "request_id":run.request_id,"meaning_digest":run.meaning_digest,
                "plan":run.plan,"runtime":run.runtime,"run_id":run.run_id,"attempt_id":run.attempt_id,
                "effect_id":run.effect_id,"authority_revision":"2",
            }),
            publications,
        ),
        publications,
    );
    must(
        objects::publish(
            stores,
            registry,
            &id("fixture-run-receipt"),
            &receipt,
            call,
            publications,
            progress,
        )
        .await,
        publications,
    );
    run.state = x::RetainedRunState::Committed {
        receipt: receipt.artifact().clone(),
    };
    let mut changed = run.clone();
    changed.attempt_id = OpaqueId("different-attempt".into());
    let invalid = run_store::store(
        registry,
        stores,
        &changed,
        Some(&original),
        vec![],
        progress.reporting(call, publications),
    )
    .await;
    assert!(matches!(invalid, Err(error) if error.code == ErrorCode::Conflict));
    let mut pending_cancel = run.clone();
    pending_cancel.state = x::RetainedRunState::CancelRequested {};
    let pending_cancel = must(
        run_store::store(
            registry,
            stores,
            &pending_cancel,
            Some(&original),
            vec![],
            progress.reporting(call, publications),
        )
        .await,
        publications,
    );
    if let Some(follower) = &follower {
        assert_eq!(follower.next()["payload"]["status"], "cancel_requested");
    }
    let stale = run_store::store(
        registry,
        stores,
        &run,
        Some(&original),
        vec![],
        progress.reporting(call, publications),
    )
    .await;
    assert!(matches!(stale, Err(error) if error.code == ErrorCode::Conflict));
    let confirmed = must(
        run_store::store(
            registry,
            stores,
            &run,
            Some(&pending_cancel),
            vec![],
            progress.reporting(call, publications),
        )
        .await,
        publications,
    );
    assert!(run_store::same_attempt(&confirmed.run, &run));
    assert_eq!(confirmed.run.state, run.state);
    assert_eq!(confirmed.run.previous, Some(pending_cancel.row.payload));
    if let Some(follower) = &mut follower {
        assert_eq!(follower.next()["payload"]["status"], "succeeded");
        follower.finish();
    }
    let retained = must(
        run_store::read(registry, stores, &run.run_id, call, publications).await,
        publications,
    )
    .unwrap();
    let replay = must(
        run_store::project(registry, stores, &retained, true, call, publications).await,
        publications,
    );
    assert_eq!(
        replay.receipt_ref,
        Nullable::Value(receipt.artifact().clone())
    );
    assert!(replay.replayed);
    assert!(
        matches!(replay.run, Nullable::Value(run) if run.status == w::cli::RunStatus::Succeeded && run.effect_status == w::EffectStatus::Complete)
    );
    if let Some(cli) = cli {
        let recovery = must(
            crate::recovery_plan::create(
                registry,
                stores,
                &id("fixture-recovery"),
                &w::codec::sha256(b"fixture plan recovery"),
                crate::recovery_plan::RecoverySelection {
                    selection: &SelectionInput {
                        target: Some(registered.selected.target.clone()),
                        scope: Some(registered.selected.scope.clone()),
                        graph: Some(registered.selected.graph.clone()),
                        ..Default::default()
                    },
                    current: registered,
                    from_run: &run.run_id,
                    correction: None,
                },
                progress.reporting(call, publications),
            )
            .await,
            publications,
        );
        let PlanCreateData::Single { plan: recovery } = recovery else {
            panic!("scalar recovery");
        };
        assert!(!recovery.has_changes);
        let request = [
            "apply",
            "--plan",
            &recovery.id.0,
            "--request-id",
            "fixture-recover-result",
        ];
        let recovered = cli.invoke(&request);
        assert_eq!(recovered["data"]["run"]["id"], run.run_id.0);
        assert_eq!(recovered["effect_status"], "none");
        assert_eq!(
            recovered["data"]["receipt_ref"],
            serde_json::to_value(receipt.artifact()).unwrap()
        );
        assert_eq!(cli.invoke(&request)["data"]["replayed"], true);
        let recovery_request = cli.invoke(&["request", "show", "fixture-recover-result"]);
        assert_eq!(recovery_request["data"]["run_id"], run.run_id.0);
        assert_eq!(recovery_request["data"]["disposition"], "committed");
        let selected = SelectionInput {
            target: Some(registered.selected.target.clone()),
            scope: Some(registered.selected.scope.clone()),
            graph: Some(registered.selected.graph.clone()),
            ..Default::default()
        };
        assert!(
            matches!(crate::recovery_plan::create(registry, stores, &id("fixture-wrong-repair"),
            &w::codec::sha256(b"wrong correction evidence"),
                crate::recovery_plan::RecoverySelection {
                    selection: &selected,
                    current: registered,
                    from_run: &run.run_id,
                    correction: Some(&plan.r#ref),
                },
                progress.reporting(call, publications),).await,
            Err(error) if error.code == ErrorCode::InvalidInput)
        );
        let repaired = must(
            crate::recovery_plan::create(
                registry,
                stores,
                &id("fixture-repair"),
                &w::codec::sha256(b"exact correction evidence"),
                crate::recovery_plan::RecoverySelection {
                    selection: &selected,
                    current: registered,
                    from_run: &run.run_id,
                    correction: Some(receipt.artifact()),
                },
                progress.reporting(call, publications),
            )
            .await,
            publications,
        );
        let PlanCreateData::Single { plan: fixed_repair } = repaired else {
            panic!("scalar repair");
        };
        assert_eq!(fixed_repair.intent, "repair");
        assert!(!fixed_repair.has_changes);
        let command = [
            "apply",
            "--plan",
            &fixed_repair.id.0,
            "--request-id",
            "fixture-repaired-receipt",
        ];
        let offered = cli.invoke(&command);
        assert_eq!(offered["data"]["run"]["id"], run.run_id.0);
        assert_eq!(
            offered["data"]["receipt_ref"],
            recovered["data"]["receipt_ref"]
        );
        assert_eq!(cli.invoke(&command)["data"]["replayed"], true);
        cli.invoke_status(
            &[
                "apply",
                "--plan",
                &plan.id.0,
                "--request-id",
                "fixture-recover-result",
            ],
            4,
        );
        let primary_config = fs::read_to_string(cli.source.join("migra.toml")).unwrap();
        fs::write(cli.source.join("release-config.toml"), &primary_config).unwrap();
        cli.invoke_status(
            &["--config", "missing.toml", "run", "show", &run.run_id.0],
            2,
        );
        fs::write(cli.source.join("migra.toml"), b"# later source edit\n").unwrap();
        let shown = cli.invoke(&["run", "show", &run.run_id.0]);
        assert_eq!(shown["data"]["run"]["status"], "succeeded");
        let plans = cli.invoke(&["plan", "list"]);
        assert!(
            plans["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["id"] == plan.id.0)
        );
        let runs = cli.invoke(&["run", "list", "--target", "fixture-target"]);
        assert!(
            runs["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["id"] == run.run_id.0)
        );
        let status = cli.invoke(&["status", "--target", "fixture-target"]);
        let history = &status["data"]["items"][0];
        assert_eq!(history["history_key"]["graph_id"], "fixture-graph");
        assert_eq!(history["authority_state"], "unknown");
        assert_eq!(history["coverage"][0]["status"], "unknown");
        let exact = serde_json::to_value(receipt.artifact()).unwrap();
        assert_eq!(shown["data"]["receipt_ref"], exact);
        let aliases = [
            "apply",
            "--plan",
            &plan.id.0,
            "--request-id",
            "fixture-run-alias",
        ];
        let rebound = cli.invoke(&aliases);
        assert_eq!(rebound["data"]["run"]["id"], run.run_id.0);
        assert_eq!(rebound["data"]["receipt_ref"], exact);
        assert_eq!(cli.invoke(&aliases)["data"]["replayed"], true);
        let alias = cli.invoke(&["request", "show", "fixture-run-alias"]);
        let selected = cli.invoke(&[
            "--config",
            "release-config.toml",
            "request",
            "show",
            "fixture-run-alias",
        ]);
        assert_eq!(selected["data"]["receipt_ref"], exact);
        assert_eq!(alias["data"]["run_id"], run.run_id.0);
        assert_eq!(alias["data"]["receipt_ref"], exact);
        let first_default = cli.invoke(&["apply", "--plan", &plan.id.0]);
        let second_default = cli.invoke(&["apply", "--plan", &plan.id.0]);
        assert_eq!(first_default["request_id"], second_default["request_id"]);
        assert_eq!(first_default["data"]["receipt_ref"], exact);
        let report = cli.invoke(&[
            "report",
            "create",
            "--run",
            &run.run_id.0,
            "--render",
            "json",
            "--out",
            "retained-run.json",
            "--request-id",
            "fixture-report",
        ]);
        assert_eq!(report["data"]["new_checks_performed"], false);
        let bytes = fs::read(cli.source.join("retained-run.json")).unwrap();
        let saved: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(saved["snapshot"]["receipt_ref"], exact);
        let wrong = cli.invoke_status(
            &[
                "report",
                "create",
                "--run",
                &run.run_id.0,
                "--render",
                "html",
                "--out",
                "retained-run.json",
                "--request-id",
                "fixture-second-report",
            ],
            4,
        );
        assert_eq!(wrong["outcome"], "rejected");
        assert_eq!(
            fs::read(cli.source.join("retained-run.json")).unwrap(),
            bytes
        );
        let events = cli.invoke(&["run", "events", &run.run_id.0]);
        assert_eq!(events["data"]["complete_for_requested_range"], true);
        let events = events["data"]["events"].as_array().unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0]["payload"]["status"], "accepted");
        assert_eq!(events[1]["payload"]["status"], "running");
        assert_eq!(events[2]["payload"]["status"], "cancel_requested");
        assert_eq!(events[3]["payload"]["status"], "succeeded");
        let cursor = events[2]["cursor"].as_str().unwrap();
        let tail = cli.invoke(&["run", "events", &run.run_id.0, "--after", cursor]);
        assert_eq!(tail["data"]["events"], serde_json::json!([events[3]]));
        let bad_cursor = cli.invoke_status(
            &["run", "events", &run.run_id.0, "--after", "event:foreign"],
            4,
        );
        assert!(bad_cursor["data"].is_null());
        let rejected_follow = Command::new(cli.executable)
            .args([
                "run",
                "events",
                &run.run_id.0,
                "--follow",
                "--after",
                "event:foreign",
                "--output",
                "jsonl",
            ])
            .current_dir(cli.source)
            .env("HOME", cli.home)
            .env("USERPROFILE", cli.home)
            .output()
            .unwrap();
        assert_eq!(rejected_follow.status.code(), Some(4));
        assert!(rejected_follow.stdout.is_empty());
        assert!(!rejected_follow.stderr.is_empty());
        let jsonl = Command::new(cli.executable)
            .args([
                "run",
                "events",
                &run.run_id.0,
                "--output",
                "jsonl",
                "--after",
                cursor,
            ])
            .current_dir(cli.source)
            .env("HOME", cli.home)
            .env("USERPROFILE", cli.home)
            .output()
            .unwrap();
        assert_eq!(jsonl.status.code(), Some(0));
        assert!(jsonl.stderr.is_empty());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&jsonl.stdout).unwrap(),
            events[3]
        );
        let request = cli.invoke(&["request", "show", &run.request_id.0]);
        assert_eq!(request["data"]["disposition"], "committed");
        assert_eq!(request["data"]["run_id"], run.run_id.0);
        assert_eq!(request["data"]["receipt_ref"], exact);
        let replay = cli.invoke(&[
            "apply",
            "--plan",
            &plan.id.0,
            "--request-id",
            &run.request_id.0,
        ]);
        assert_eq!(replay["data"]["receipt_ref"], exact);
        assert_eq!(replay["data"]["replayed"], true);
        cli.invoke(&["plan", "export", &plan.id.0, "--out", "original-plan.migra"]);
        let by_file = cli.invoke(&[
            "apply",
            "--plan-file",
            "original-plan.migra",
            "--request-id",
            &run.request_id.0,
        ]);
        assert_eq!(by_file["data"]["receipt_ref"], exact);
        assert_eq!(by_file["data"]["replayed"], true);
        let targets = cli.source.join("fixture-targets.toml");
        let original = r#"kind = "migra.targets"
dsl_version = 1
[[targets]]
id = "second-by-name"
target = "missing-two"
scope = "scope-two"
graph = "graph-two"
[[targets]]
id = "first-by-name"
target = "missing-one"
scope = "scope-one"
graph = "graph-one"
"#;
        fs::write(&targets, original).unwrap();
        let arguments = [
            "plan",
            "create",
            "--intent",
            "forward",
            "--targets-file",
            "fixture-targets.toml",
            "--request-id",
            "fixture-ordered-set",
        ];
        let group = cli.invoke_status(&arguments, 8);
        let children = group["data"]["children"]
            .as_array()
            .unwrap_or_else(|| panic!("missing plan children: {group}"));
        assert_eq!(children[0]["input_id"], "second-by-name");
        assert_eq!(children[1]["input_id"], "first-by-name");
        assert_eq!(children[0]["exit_code"], 8);
        assert_eq!(children[1]["exit_code"], 8);
        assert_eq!(group["data"]["directly_applicable"], false);
        let set_id = group["data"]["set_ref"]["digest"].as_str().unwrap();
        let retained = cli.invoke(&["plan", "show", set_id]);
        assert_eq!(retained["data"]["set"], group["data"]["children"]);
        assert_eq!(cli.invoke_status(&arguments, 8)["data"], group["data"]);
        fs::write(&targets, original.replace("graph-one", "other-graph")).unwrap();
        assert!(cli.invoke_status(&arguments, 4)["data"].is_null());

        let fragment = include_str!("../../../migra-authoring/fixtures/fragment.toml");
        fs::create_dir_all(cli.source.join("definitions")).unwrap();
        fs::create_dir_all(cli.source.join("predicates")).unwrap();
        fs::write(
            cli.source.join("definitions/orders.json"),
            b"{\"tables\":[]}",
        )
        .unwrap();
        fs::write(cli.source.join("predicates/orders.json"), b"{}").unwrap();
        fs::write(cli.source.join("orders.toml"), fragment).unwrap();
        let composed = cli.invoke(&["source", "compose", "--source-file", "orders.toml"]);
        let source_ref = composed["data"]["normalized_manifest"]["digest"]
            .as_str()
            .unwrap();
        assert_eq!(composed["data"]["fragments"].as_array().unwrap().len(), 1);
        assert_eq!(composed["effect_status"], "none");
        assert_eq!(
            cli.invoke(&["source", "show", "--source-ref", source_ref])["data"],
            composed["data"],
        );

        fs::write(
            cli.source.join("second.toml"),
            fragment.replace("orders-definition", "second-definition"),
        )
        .unwrap();
        fs::write(
            cli.source.join("compose.toml"),
            r#"kind = "migra.project"
project_id = "plan-project"
store_ref = "local"
scopes = []
graphs = []
environments = []
sources = [{id = "orders", file = "orders.toml"}, {id = "second", file = "second.toml"}]
"#,
        )
        .unwrap();
        let conflict = cli.invoke_status(&["source", "check", "--source-file", "compose.toml"], 5);
        let check = &conflict["data"]["gate"]["checks"][0];
        assert_eq!(check["code"], "fragment.overlapping_ownership");
        assert_eq!(
            check["subject_ref"],
            "orders-definition / second-definition"
        );
        assert_eq!(check["evidence_refs"].as_array().unwrap().len(), 2);

        let linked_source = cli.source.with_file_name("parallel-checkout");
        fs::create_dir(&linked_source).unwrap();
        fs::write(linked_source.join("migra.toml"), &primary_config).unwrap();
        fs::write(linked_source.join("parallel.toml"), &primary_config).unwrap();
        let linked_cli = FixtureCli {
            source: &linked_source,
            home: cli.home,
            executable: cli.executable,
        };
        let linked_path = linked_source.to_str().unwrap();
        let link_arguments = [
            "worktree",
            "link",
            linked_path,
            "--request-id",
            "fixture-worktree-link",
        ];
        let linked = cli.invoke(&link_arguments);
        let member = &linked["data"]["resource"];
        let id = member["worktree_id"].as_str().unwrap();
        let revision = member["revision"].as_str().unwrap();
        let primary = cli.invoke(&["worktree", "list"]);
        assert_eq!(
            primary["data"],
            linked_cli.invoke(&["worktree", "list"])["data"]
        );
        assert_ne!(primary["data"]["worktrees"][0]["worktree_id"], id);

        cli.invoke(&["env", "create", "migration-review-a"]);
        cli.invoke(&["env", "create", "migration-review-b"]);
        cli.invoke(&["context", "set", "--env", "migration-review-a"]);
        let context = linked_cli.invoke(&["context", "set", "--env", "migration-review-b"]);
        let context_revision = context["data"]["revision"].as_str().unwrap();
        let original_primary = cli.invoke(&["context", "show"]);
        let original_linked = linked_cli.invoke(&["context", "show"]);
        assert_ne!(original_primary["data"], original_linked["data"]);
        let linked_config = linked_source.join("parallel.toml");
        let selected = cli.invoke(&[
            "--config",
            linked_config.to_str().unwrap(),
            "context",
            "show",
        ]);
        assert_eq!(selected["data"], original_linked["data"]);
        let clear = [
            "context",
            "clear",
            "--if-revision",
            context_revision,
            "--request-id",
            "fixture-worktree-clear",
        ];
        linked_cli.invoke(&clear);
        assert_eq!(linked_cli.invoke(&clear)["data"]["replayed"], true);
        assert_eq!(
            cli.invoke(&["context", "show"])["data"],
            original_primary["data"]
        );

        cli.invoke_status(&["worktree", "unlink", id, "--if-revision", "stale"], 4);
        let unlink = [
            "worktree",
            "unlink",
            id,
            "--if-revision",
            revision,
            "--request-id",
            "fixture-worktree-unlink",
        ];
        assert_eq!(cli.invoke(&unlink)["data"]["resource"]["linked"], false);
        linked_cli.invoke_status(&["context", "show"], 3);
        let original = cli.invoke(&link_arguments);
        assert_eq!(original["data"]["resource"], linked["data"]["resource"]);
        assert_eq!(original["data"]["replayed"], true);

        let foreign = cli.source.with_file_name("foreign-checkout");
        fs::create_dir(&foreign).unwrap();
        fs::write(
            foreign.join("migra.toml"),
            primary_config.replace("plan-project", "other-project"),
        )
        .unwrap();
        cli.invoke_status(&["worktree", "link", foreign.to_str().unwrap()], 4);
    }
}

pub(crate) fn admit_fixture_runtime(
    catalog: &migra_store::native_catalog::OpenedNativeCatalog,
    runtime: &s::RuntimeRequirement,
    call: &CallContext,
) {
    let catalog = catalog.session();
    let release = s::ResourceSubject::Artifact {
        artifact: runtime.release_manifest.clone(),
    };
    for (index, (subject, dependencies)) in [
        (release.clone(), vec![]),
        (
            s::ResourceSubject::RuntimeBytes {
                requirement: runtime.clone(),
            },
            vec![release],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let operation = OpaqueId(format!("fixture-runtime-{index}"));
        let begun = catalog.execute(
            id(&operation.0),
            CatalogChanges {
                resources: vec![s::ResourceCommand::BeginPublication {
                    subject: subject.clone(),
                    original_operation_id: operation.clone(),
                    expected: s::ExpectedRevision::Absent {},
                    closure_members: dependencies,
                    publication_pin: Box::new(s::PinAcquireRequestBody {
                        operation_id: operation.clone(),
                        pin_id: OpaqueId(format!("fixture-runtime-pin-{index}")),
                        subject: subject.clone(),
                        owner: s::PinOwner::Publication {
                            operation_id: operation.clone(),
                        },
                        expected: s::ExpectedRevision::Absent {},
                        evidence_refs: vec![runtime.release_manifest.clone()],
                    }),
                }],
                ..Default::default()
            },
            call,
        );
        let s::CatalogCommitOutcome::Committed { value, .. } = begun else {
            panic!("register the runtime fixture");
        };
        let expected = value
            .changed
            .iter()
            .find(|row| matches!(row.body, s::CatalogBody::Resource { .. }))
            .unwrap()
            .revision
            .clone();
        let confirmed = catalog.execute(
            id(&format!("fixture-runtime-confirm-{index}")),
            CatalogChanges {
                resources: vec![s::ResourceCommand::ConfirmPublication {
                    subject,
                    original_operation_id: operation,
                    expected,
                    materialization_evidence: vec![runtime.release_manifest.clone()],
                }],
                ..Default::default()
            },
            call,
        );
        assert!(matches!(
            confirmed,
            s::CatalogCommitOutcome::Committed { .. }
        ));
    }
}
