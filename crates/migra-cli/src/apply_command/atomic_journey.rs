//! Independent CLI processes against private SQLite or a disposable D1 database.
use super::*;
use crate::{
    local_project_session::{self, Access},
    plan_publication::tests::{FixtureCli, admit_fixture_runtime},
};
use migra_app::storage::ProjectRecordRead;
use migra_contracts::{cli::SelectionInput, commands::LockDocument};
use migra_sqlite_schema::{Statement, Transport, journal};
use serde_json::{Value, json};
use std::process::{Child, Command, Stdio};

#[test]
#[ignore = "test:sqlite-target-cli provides the actual executable and isolated database"]
fn pinned_atomic_targets() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(journey());
}

async fn journey() {
    let root = PathBuf::from(std::env::var_os("MIGRA_ATOMIC_FIXTURE").unwrap());
    let binary = PathBuf::from(std::env::var_os("MIGRA_JOURNEY_CLI").unwrap());
    let mode = std::env::var("MIGRA_ATOMIC_BACKEND").unwrap();
    let d1 = mode == "d1";
    let source = root.join("source");
    let home = root.join("home");
    let state = home.join(".migra");
    let databases = root.join("databases");
    for path in [&source, &home, &databases] {
        private_dir(path);
    }
    let cli = FixtureCli {
        executable: &binary,
        source: &source,
        home: &home,
    };
    cli.invoke(&["init", "--project-id", "atomic-project"]);
    let (adapter, profile_id, endpoint, credential) = if d1 {
        (
            "migra.d1",
            "d1-rest-v1",
            r#"{ kind = "registered", profile_ref = "d1-rest-v1", payload = { file = "d1.json", bindings = {} } }"#,
            r#"{ kind = "provider", provider = "local", reference = "fixture-token" }"#,
        )
    } else {
        (
            "migra.sqlite",
            "sqlite-local-v1",
            r#"{ kind = "local_database", path = "target.sqlite", profile_ref = "sqlite-local-v1" }"#,
            r#"{ kind = "none" }"#,
        )
    };
    fs::write(source.join("migra.toml"), format!(r#"kind = "migra.project"
project_id = "atomic-project"
store_ref = "local"
sources = [{{ id = "authored", file = "change.toml" }}]
graphs = [{{ id = "fixture-graph", source_refs = ["authored"] }}]
environments = []
[[scopes]]
id = "fixture-scope"
adapter = "{adapter}"
selector = {{ type = "sqlite.database", version = 1, payload = {{ file = "whole-db.json", bindings = {{}} }} }}
[[connections]]
id = "fixture"
adapter = "{adapter}"
endpoint = {endpoint}
credential = {credential}
"#)).unwrap();
    let register = |name| {
        cli.invoke(&[
            "target",
            "register",
            name,
            "--adapter",
            adapter,
            "--connection-ref",
            "fixture",
            "--scope-ref",
            "fixture-scope",
        ])["data"]["resource"]["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let target = register("Atomic fixture database");
    let sibling = register("Second registration of the same database");
    let selection = SelectionInput {
        target: Some(OpaqueId(target.clone())),
        scope: Some(OpaqueId("fixture-scope".into())),
        graph: Some(OpaqueId("fixture-graph".into())),
        ..Default::default()
    };
    let invocation = OpaqueId("atomic-fixture-setup".into());
    let mut call = initialization_command::call(&invocation).unwrap();
    call.deadline = Some(Instant::now() + Duration::from_secs(420));
    let catalog = Arc::new(DiagnosticCatalog::builtin().unwrap());
    let mut facts = catalog.input_facts(
        invocation,
        w::Program::Migra,
        vec!["plan".into(), "create".into()],
    );
    facts.origin = w::DiagnosticOrigin::Builtin {
        component: "migra-cli.atomic-fixture".into(),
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
    let operation = id("atomic-fixture-profile");
    let freeze = |kind, value| {
        must(
            objects::freeze(&registry, kind, value, &publications),
            &publications,
        )
    };
    let schema = freeze(
        "migra.data",
        json!({"purpose":"atomic fixture protocol schemas"}),
    );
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
    let reader_profiles = ["sqlite-local-v1", "d1-rest-v1"].map(|id| {
        let runtime = freeze(
            "migra.data",
            json!({"kind":"migra.builtin_profile","profile":id,"version":1}),
        );
        json!({"id":id,"revision":1,"digest":runtime.artifact().digest})
    });
    let requirement = offline_cache::for_executable(
        &state,
        &binary,
        json!({
            "cli_api_versions":[1],"installer_api_versions":[1],"schema_bundle":schema.artifact(),
            "reader_profiles":reader_profiles,"writer_profiles":[],"control_profiles":[],
        }),
    );
    admit_fixture_runtime(owner.runtime(), &requirement, call);
    let old = must(
        lock_command::read_lock(&registry, owner.roots(), &stores, call, &publications).await,
        &publications,
    );
    cli.invoke(&[
        "lock",
        "update",
        "--cli",
        "1.2.3",
        "--if-revision",
        &old.record.revision.0,
    ]);
    let lock: LockDocument =
        serde_json::from_slice(&fs::read(source.join("migra.lock.json")).unwrap()).unwrap();
    let profile = lock
        .profiles
        .iter()
        .find(|profile| profile.profile_id.0 == profile_id && profile.adapter_id.0 == adapter)
        .unwrap();
    let policies = state.join("connection-policies");
    private_dir(&policies);
    let policy_dir = |target: &str| {
        let hash = w::codec::canonical_json(
            "migra/connection-policy-path/1/jcs-rfc8785-v1",
            &json!({"project":"atomic-project","target":target,"scope":"fixture-scope"}),
        )
        .unwrap()
        .digest;
        let dir = policies.join(&hash.0[7..]);
        private_dir(&dir);
        dir
    };
    let dir = policy_dir(&target);
    let sibling_dir = policy_dir(&sibling);
    let (policy_endpoint, database): (_, Box<dyn Transport>) = if d1 {
        let file = PathBuf::from(std::env::var_os("MIGRA_ATOMIC_D1_CONFIG").unwrap());
        let endpoint: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
        let database: migra_adapter_d1::Database =
            serde_json::from_value(endpoint.clone()).unwrap();
        let token = zeroize::Zeroizing::new(
            fs::read_to_string(std::env::var_os("MIGRA_ATOMIC_D1_TOKEN_FILE").unwrap()).unwrap(),
        );
        let bytes = serde_json::to_vec(&endpoint).unwrap();
        for dir in [&dir, &sibling_dir] {
            private_file(&dir.join("d1.json"), &bytes);
            private_file(&dir.join("d1.token"), token.as_bytes());
        }
        let driver = migra_adapter_d1::D1::new(&database, &token).unwrap();
        (
            json!({"kind":"d1","database":endpoint,"provider":"local","reference":"fixture-token"}),
            Box::new(driver),
        )
    } else {
        let file = databases.join("target.sqlite");
        let template = root.join("template.sqlite");
        if template.exists() {
            private_file(&file, &fs::read(template).unwrap());
        } else {
            private_file(&file, &[]);
        }
        let ctx = crate::local_initialization::native(call);
        let root = Directory::open(RootOpen {
            path: initialization_command::native(&databases),
            mode: RootMode::ExistingReadWrite,
            ctx: crate::local_initialization::native(call),
        })
        .unwrap_or_else(|_| panic!("fixture dir"));
        let owner = Arc::new(
            ManagedDirectory::admit(root, &ctx).unwrap_or_else(|_| panic!("fixture admit")),
        );
        let file = owner
            .sqlite_target("target.sqlite", &ctx)
            .unwrap_or_else(|_| panic!("fixture sqlite identity"));
        (
            json!({"kind":"sqlite","root":databases,"file":file.identity()}),
            Box::new(migra_adapter_sqlite::Sqlite(file)),
        )
    };
    for (target, dir) in [(&target, &dir), (&sibling, &sibling_dir)] {
        let row = must(
            stores
                .projects
                .read(ProjectRecordRead {
                    project_id: stores.project_id().clone(),
                    key: ProjectRecordKey::Target {
                        id: OpaqueId(target.clone()),
                    },
                    ctx: call.clone(),
                })
                .await,
            &publications,
        )
        .unwrap();
        private_file(&dir.join("atomic-policy.json"), &serde_json::to_vec(&json!({
            "format_revision":1,"profile":profile,"target_binding":row.payload,"target_revision":row.revision,
            "graph_id":"fixture-graph","incarnation":"fixture-generation","valid_until":"2099-01-01T00:00:00Z",
            "initialize":true,"write":true,"endpoint":policy_endpoint,
        })).unwrap());
    }
    drop(stores);
    drop(owner);
    exercise(
        &cli,
        &target,
        &selection,
        database.as_ref(),
        &mode,
        &dir.join("atomic-policy.json"),
        &sibling,
    );
    drop(database);
    let inspect = [
        "inspect",
        "--target",
        &target,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ];
    if d1 {
        let mismatched = json!({
            "account_id":"00000000000000000000000000000000",
            "database_id":"00000000-0000-0000-0000-000000000000",
        });
        fs::write(
            dir.join("d1.json"),
            serde_json::to_vec(&mismatched).unwrap(),
        )
        .unwrap();
    } else {
        let file = databases.join("target.sqlite");
        fs::rename(&file, databases.join("original.sqlite")).unwrap();
        private_file(&file, &[]);
        assert_eq!(fs::metadata(&file).unwrap().len(), 0);
    }
    let mismatched = cli.output(&inspect);
    assert!(!mismatched.status.success());
    assert_eq!(result(mismatched)["effect_status"], "none");
}

const CHANGE: &str = r#"kind = "migra.change"
dsl_version = 1
change_id = "atomic_fixture"
resources = [{ name = "database", kind = "sql_database" }]
inputs = []
obligations = []
[[steps]]
id = "first"
kind = "invoke"
needs = []
[steps.operation]
type = "sqlite.schema.transactional"
version = 1
resource = "database"
effects = []
transaction = "required"
completion = "effect_receipt"
recovery = { strategy = "transaction_receipt", receipt_schema = "migra.plan_run_receipt" }
payload = { file = "payload.json", bindings = {} }
"#;

fn plan_input(cli: &FixtureCli<'_>, selection: &SelectionInput, intent: Value, id: &str) -> String {
    write_plan_input(cli, selection, intent, id);
    let planned = cli.invoke(&["plan", "create", "--input", "plan.json"]);
    let id = planned["data"]["plan"]["id"].as_str().unwrap();
    assert_eq!(
        cli.invoke(&["plan", "show", id])["data"]["summary"]["id"],
        id
    );
    id.into()
}

fn write_plan_input(cli: &FixtureCli<'_>, selection: &SelectionInput, intent: Value, id: &str) {
    fs::write(
        cli.source.join("plan.json"),
        serde_json::to_vec(&json!({
            "api_version":1,"command":["plan","create"],"request_id":id,
            "body":{"intent":intent,"selection":{"type":"scalar","selection":selection}},
        }))
        .unwrap(),
    )
    .unwrap();
}

fn apply(cli: &FixtureCli<'_>, plan: &str, id: &str, fault: Option<&str>) -> Command {
    let mut child = Command::new(cli.executable);
    child
        .args([
            "apply",
            "--plan",
            plan,
            "--request-id",
            id,
            "--output",
            "json",
        ])
        .current_dir(cli.source)
        .env("HOME", cli.home)
        .env("USERPROFILE", cli.home)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("MIGRA_ATOMIC_FIXTURE_FAULT");
    if let Some(fault) = fault {
        child.env("MIGRA_ATOMIC_FIXTURE_FAULT", fault);
    }
    child
}

fn result(output: std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "CLI exit={} stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
    })
}

fn database_state(database: &dyn Transport, d1: bool) -> (i64, i64, Vec<String>) {
    let mut rows = database.query(vec![journal::head(), Statement::sql(
        "SELECT CAST(count(*) AS TEXT) AS commits FROM _migra_run WHERE json_extract(result, '$.status') = 'committed'",
    ), journal::objects()].as_slice(), false, Duration::from_secs(25)).unwrap();
    let objects = journal::decode::<migra_sqlite_schema::Object>(rows.pop().unwrap()).unwrap();
    let count = rows.pop().unwrap()[0]["commits"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let schema = rows.pop().unwrap()[0]["schema_version"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    (
        schema,
        count,
        journal::user_objects(&objects, d1)
            .map(|object| object.name.clone())
            .collect(),
    )
}

fn exercise(
    cli: &FixtureCli<'_>,
    target: &str,
    selection: &SelectionInput,
    database: &dyn Transport,
    mode: &str,
    policy_path: &std::path::Path,
    sibling: &str,
) {
    let state = || database_state(database, mode == "d1");
    let adapters = cli.invoke(&["adapter", "list"]);
    let adapters = adapters["data"]["items"].as_array().unwrap();
    assert_eq!(adapters.len(), 2);
    assert!(adapters.iter().all(|adapter| adapter["installed"] == true));
    let inspect_args = [
        "inspect",
        "--target",
        target,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ];
    let inspect_baseline = || {
        let observed = cli.invoke(&inspect_args);
        json!({
            "type":"baseline","state":observed["data"]["observation_ref"],
            "management_scope":observed["data"]["selection"]["selection"]["resolved_extent"],"initialize_authority":true,
        })
    };
    if mode != "d1" {
        database
            .query(
                &[Statement::sql("CREATE TABLE _cf_KV (id INTEGER)")],
                true,
                Duration::from_secs(12),
            )
            .unwrap();
        write_plan_input(cli, selection, inspect_baseline(), "nonempty-baseline");
        let nonempty = cli.output(&["plan", "create", "--input", "plan.json"]);
        let success = nonempty.status.success();
        let outcome = result(nonempty);
        assert!(!success && outcome["effect_status"] == "none", "{outcome}");
        database
            .query(
                &[Statement::sql("DROP TABLE _cf_KV")],
                true,
                Duration::from_secs(12),
            )
            .unwrap();
    }
    let baseline = plan_input(cli, selection, inspect_baseline(), "baseline-plan");
    let baseline = if mode == "d1" {
        let gate = cli.source.join("baseline-reply-gate");
        private_dir(&gate);
        let process = await_gate(
            apply(cli, &baseline, "baseline-apply", Some("drop-reply")),
            &gate,
        );
        private_file(&gate.join("continue"), b"");
        let uncertain = result(process.wait_with_output().unwrap());
        assert_eq!(uncertain["data"]["run"]["status"], "unknown", "{uncertain}");
        let id = uncertain["data"]["run"]["id"].as_str().unwrap();
        cli.invoke(&["run", "reconcile", id])
    } else {
        cli.invoke(&[
            "apply",
            "--plan",
            &baseline,
            "--request-id",
            "baseline-apply",
        ])
    };
    assert_eq!(baseline["data"]["run"]["status"], "succeeded", "{baseline}");
    assert!(baseline["data"]["receipt_ref"].is_object());
    assert_eq!(state(), (0, 0, vec![]));
    fs::write(cli.source.join("change.toml"), CHANGE).unwrap();
    let store_payload = |payload: &Value| {
        fs::write(
            cli.source.join("payload.json"),
            serde_json::to_vec(payload).unwrap(),
        )
        .unwrap()
    };
    let create = |table: &str| {
        json!({"kind":"create_table","table":table,"columns":[{"name":"id","type":"integer"}],
        "primary_key":"id"})
    };
    store_payload(&create("rolled_back"));
    let draft = cli.invoke(&[
        "change",
        "new",
        "--name",
        "Atomic fixture",
        "--source-file",
        "change.toml",
    ]);
    let draft = draft["data"]["resource"]["id"].as_str().unwrap().to_owned();
    let plan = |payload: Value, id: &str| {
        store_payload(&payload);
        let state = cli.invoke(&["change", "show", &draft]);
        let built = cli.invoke(&[
            "change",
            "build",
            &draft,
            "--if-revision",
            state["data"]["revision"].as_str().unwrap(),
        ]);
        plan_input(
            cli,
            selection,
            json!({"type":"forward","to":{"type":"exact","artifact":built["data"]["candidate"]}}),
            id,
        )
    };
    let before_restore = plan(create("after_restore"), "before-restore");
    let rollback_plan = plan(create("rolled_back"), "rollback-plan");
    let gate = cli.source.join("admit-gate");
    private_dir(&gate);
    let mut original = apply(cli, &rollback_plan, "rollback-apply", Some("rollback"));
    original.env("MIGRA_ATOMIC_FIXTURE_WAIT_ADMISSION", "1");
    let original = await_gate(original, &gate);
    let alias = apply(cli, &rollback_plan, "early-alias", None)
        .output()
        .unwrap();
    private_file(&gate.join("continue"), b"");
    assert_eq!(result(alias)["data"]["run"]["status"], "accepted");
    let origin = run_store::run_id(&OpaqueId("rollback-apply".into()));
    let alias_request = cli.invoke(&["request", "show", "early-alias"]);
    assert_eq!(alias_request["data"]["run_id"], origin.0, "{alias_request}");
    let admitted = database
        .query(
            &[journal::lookup(journal::Lookup::Request("early-alias"))],
            false,
            Duration::from_secs(12),
        )
        .unwrap();
    assert_eq!(admitted[0][0]["id"], origin.0);
    let failed = original.wait_with_output().unwrap();
    assert!(!failed.status.success(), "the fault must reject apply");
    assert_ne!(result(failed)["effect_status"], "unknown");
    assert_eq!(
        state(),
        (0, 0, vec![]),
        "late failure must roll back the table, success receipt and schema version"
    );

    let left = plan(create("concurrent_left"), "left-plan");
    let right = plan(create("concurrent_right"), "right-plan");
    let gate = cli.source.join("race-gate");
    private_dir(&gate);
    let a = await_gate(apply(cli, &left, "race-a", Some("hold-before")), &gate);
    // Keep both applies active past reservation so the losing plan reaches the
    // database fence instead of just losing a local or admission CAS.
    let winner = result(apply(cli, &right, "race-b", None).output().unwrap());
    private_file(&gate.join("continue"), b"");
    let loser = result(a.wait_with_output().unwrap());
    assert_eq!(winner["data"]["run"]["status"], "succeeded", "{winner}");
    assert_eq!(loser["effect_status"], "none", "{loser}");
    let mut rejected = database
        .query(
            &[journal::lookup(journal::Lookup::Request("race-a"))],
            false,
            Duration::from_secs(12),
        )
        .unwrap();
    let [losing_row]: [journal::Run; 1] = journal::decode(rejected.pop().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert!(matches!(
        serde_json::from_str(&losing_row.result.unwrap()).unwrap(),
        journal::Terminal::Rejected { .. }
    ));
    let (schema, count, objects) = state();
    assert_eq!((schema, count, objects.len()), (1, 1, 1));
    assert_eq!(objects[0], "concurrent_right");
    let table = &objects[0];

    let lost = plan(
        json!({"kind":"add_nullable_column","table":table,"column":{"name":"recovered","type":"text"}}),
        "lost-plan",
    );
    let gate = cli.source.join("reply-gate");
    private_dir(&gate);
    let child = await_gate(apply(cli, &lost, "lost-apply", Some("drop-reply")), &gate);
    let original_id = run_store::run_id(&OpaqueId("lost-apply".into()));
    let pending = cli.invoke(&["run", "reconcile", &original_id.0]);
    assert_eq!(pending["data"]["run"]["status"], "unknown", "{pending}");
    assert_eq!(
        state().0,
        1,
        "an absent result cannot be sealed while the original may still commit"
    );
    private_file(&gate.join("continue"), b"");
    let uncertain = result(child.wait_with_output().unwrap());
    assert_eq!(uncertain["data"]["run"]["status"], "unknown", "{uncertain}");
    let id = uncertain["data"]["run"]["id"].as_str().unwrap();
    assert_eq!(
        state().0,
        2,
        "original effect committed before losing its response"
    );
    let saved_policy = fs::read(policy_path).unwrap();
    let mut observe_only: Value = serde_json::from_slice(&saved_policy).unwrap();
    observe_only["write"] = false.into();
    fs::write(policy_path, serde_json::to_vec(&observe_only).unwrap()).unwrap();
    if mode == "d1" {
        replace_token_file(&policy_path.with_file_name("d1.token"), "before-reconcile");
    }
    let repaired = cli.invoke(&["run", "reconcile", id]);
    fs::write(policy_path, &saved_policy).unwrap();
    assert_eq!(repaired["data"]["run"]["status"], "succeeded", "{repaired}");
    let receipt = &repaired["data"]["receipt_ref"];
    assert!(receipt.is_object());
    assert_eq!(
        &cli.invoke(&["apply", "--plan", &lost, "--request-id", "lost-apply"])["data"]["receipt_ref"],
        receipt
    );
    assert_eq!(
        &cli.invoke(&["apply", "--plan", &lost, "--request-id", "same-plan-alias"])["data"]["receipt_ref"],
        receipt
    );
    assert_eq!(
        state().1,
        2,
        "recovery and replay never execute the DDL twice"
    );
    let reused = apply(cli, &right, "lost-apply", None).output().unwrap();
    assert!(!reused.status.success());
    assert_eq!(result(reused)["effect_status"], "none");
    let index = plan(
        json!({"kind":"create_index","table":table,"index":"fixture_index","columns":["recovered"]}),
        "index-plan",
    );
    let gate = cli.source.join("exit-gate");
    private_dir(&gate);
    let mut child = await_gate(
        apply(cli, &index, "exit-before-reply", Some("hold-after")),
        &gate,
    );
    assert_eq!(state().0, 3);
    child.kill().unwrap();
    let killed = child.wait_with_output().unwrap();
    assert!(!killed.status.success() && killed.stdout.is_empty());
    let index_run = run_store::run_id(&OpaqueId("exit-before-reply".into()));
    let indexed = cli.invoke(&["run", "reconcile", &index_run.0]);
    assert_eq!(indexed["data"]["run"]["status"], "succeeded", "{indexed}");
    assert!(indexed["data"]["receipt_ref"].is_object());
    let live = |target| {
        cli.invoke(&[
            "status",
            "--live",
            "--target",
            target,
            "--scope",
            "fixture-scope",
            "--graph",
            "fixture-graph",
        ])
    };
    let status = live(target);
    assert_eq!(
        status["data"]["items"][0]["authority_state"], "initialized",
        "{status}"
    );
    assert!(
        !status["data"]["items"][0]["frontier"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let other = live(sibling);
    assert_eq!(
        other["data"]["items"][0]["frontier"],
        status["data"]["items"][0]["frontier"]
    );
    assert_eq!(state().0, 3);
    if mode == "d1" {
        let plan = plan(create("credential_rotation"), "credential-rotation-plan");
        let expected = state();
        let gate = cli.source.join("credential-gate");
        private_dir(&gate);
        let apply = await_gate(
            apply(cli, &plan, "credential-rotation", Some("wait-credential")),
            &gate,
        );
        replace_token_file(&policy_path.with_file_name("d1.token"), "before-dispatch");
        private_file(&gate.join("continue"), b"");
        let result = result(apply.wait_with_output().unwrap());
        assert_eq!(result["data"]["run"]["status"], "unknown", "{result}");
        assert_eq!(
            state(),
            expected,
            "a replaced credential file must block the batch"
        );
        println!(
            "d1: token file replacement blocked the existing credential lease before the DDL batch"
        );
    }
    let gate = cli.source.join("restore-gate");
    private_dir(&gate);
    let mut stale = apply(cli, &before_restore, "after-restore", None);
    stale.env("MIGRA_ATOMIC_FIXTURE_WAIT_ADMISSION", "1");
    let stale = await_gate(stale, &gate);
    // Emulate a restore on the same physical database after the local check
    // and before the admission batch reads the new authority revision.
    database
        .query(
            &[
                Statement::sql("DROP TABLE concurrent_right"),
                Statement::sql("DELETE FROM _migra_request"),
                Statement::sql("DELETE FROM _migra_run"),
                Statement::sql("UPDATE _migra_head SET authority = 1, schema_version = 0"),
            ],
            true,
            Duration::from_secs(12),
        )
        .unwrap();
    private_file(&gate.join("continue"), b"");
    let stale = stale.wait_with_output().unwrap();
    let success = stale.status.success();
    let outcome = result(stale);
    assert!(!success && outcome["effect_status"] == "none", "{outcome}");
    assert_eq!(state(), (0, 0, vec![]));
    database
        .query(
            &[
                Statement::sql("DROP TABLE _migra_request"),
                Statement::sql("DROP TABLE _migra_run"),
                Statement::sql("DROP TABLE _migra_guard"),
                Statement::sql("DROP TABLE _migra_head"),
            ],
            true,
            Duration::from_secs(12),
        )
        .unwrap();
    write_plan_input(
        cli,
        selection,
        inspect_baseline(),
        "missing-history-baseline",
    );
    let missing = cli.output(&["plan", "create", "--input", "plan.json"]);
    let success = missing.status.success();
    let outcome = result(missing);
    assert!(!success && outcome["effect_status"] == "none", "{outcome}");
    println!(
        "{mode}: baseline, rollback, competing plans, lost reply with renewed policy, process exit recovery, exact receipt replay, live status and history rewind checks passed"
    );
}

fn replace_token_file(token: &std::path::Path, prior_version: &str) {
    let previous = token.with_extension(prior_version);
    fs::rename(token, &previous).unwrap();
    // Use the same valid bearer so these checks isolate file continuity.
    let bytes = zeroize::Zeroizing::new(fs::read(&previous).unwrap());
    private_file(token, &bytes);
}

fn await_gate(mut command: Command, gate: &std::path::Path) -> Child {
    let mut child = command
        .env("MIGRA_ATOMIC_FIXTURE_GATE", gate)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(22);
    while !gate.join("ready").is_file() {
        if child.try_wait().unwrap().is_some() {
            panic!(
                "apply ended before its gate: {}",
                result(child.wait_with_output().unwrap())
            );
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("apply did not reach its gate");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child
}
