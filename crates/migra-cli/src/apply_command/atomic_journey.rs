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

#[path = "atomic_journey/deployer.rs"]
mod deployer;

/// Budget for one raw fixture batch. A write's commit and file recheck must
/// finish inside it, which takes seconds with `fullfsync` on slow runners.
const RAW: Duration = Duration::from_secs(60);

#[test]
#[ignore = "test:sqlite-target-cli provides the actual executable and isolated database"]
fn pinned_atomic_targets() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let mode = std::env::var("MIGRA_ATOMIC_BACKEND").unwrap();
            journey("atomic-project", &mode).await;
            // The projects of one home share its stored artifacts, and each
            // may use every request ID the other used.
            if mode == "delete" {
                journey("another-project", &mode).await;
            }
        });
}

async fn journey(project: &str, mode: &str) {
    let root = PathBuf::from(std::env::var_os("MIGRA_ATOMIC_FIXTURE").unwrap());
    let binary = PathBuf::from(std::env::var_os("MIGRA_JOURNEY_CLI").unwrap());
    let d1 = mode == "d1";
    let home = root.join("home");
    let first = !home.exists();
    if first {
        private_dir(&home);
    }
    let state = home.join(".migra");
    let source = root.join(format!("{project}-source"));
    let databases = root.join(format!("{project}-databases"));
    for path in [&source, &databases] {
        private_dir(path);
    }
    let cli = FixtureCli {
        executable: &binary,
        source: &source,
        home: &home,
    };
    cli.invoke(&["init", "--project-id", project]);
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
    // An existing schema is adopted through the profile that declares it: a
    // second SQLite file, or the same dedicated D1 database before the rest.
    let adopted_connection = if d1 {
        r#"
[[connections]]
id = "adopted"
adapter = "migra.d1"
endpoint = { kind = "registered", profile_ref = "d1-rest-v2", payload = { file = "d1.json", bindings = {} } }
credential = { kind = "provider", provider = "local", reference = "fixture-token" }
"#
    } else {
        r#"
[[connections]]
id = "adopted"
adapter = "migra.sqlite"
endpoint = { kind = "local_database", path = "adopted.sqlite", profile_ref = "sqlite-local-v2" }
credential = { kind = "none" }
"#
    };
    fs::write(source.join("migra.toml"), format!(r#"kind = "migra.project"
project_id = "{project}"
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
{adopted_connection}"#)).unwrap();
    let register_with = |name, connection| {
        cli.invoke(&[
            "target",
            "register",
            name,
            "--adapter",
            adapter,
            "--connection-ref",
            connection,
            "--scope-ref",
            "fixture-scope",
        ])["data"]["resource"]["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let register = |name| register_with(name, "fixture");
    let target = register("Atomic fixture database");
    let sibling = register("Second registration of the same database");
    let adopted_target = register_with("Existing database", "adopted");
    // A deployment that keeps running Wrangler files, on D1 only.
    let deployed_target = register_with("Wrangler deployment", "adopted");
    let started_target = register_with("New Wrangler database", "adopted");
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
    let reader_profiles = [
        "sqlite-local-v1",
        "d1-rest-v1",
        "sqlite-local-v2",
        "d1-rest-v2",
    ]
    .map(|id| {
        let runtime = freeze(
            "migra.data",
            json!({"kind":"migra.builtin_profile","profile":id,"version":1}),
        );
        json!({"id":id,"revision":1,"digest":runtime.artifact().digest})
    });
    if first {
        let requirement = offline_cache::for_executable(
            &state,
            &binary,
            json!({
                "cli_api_versions":[1],"installer_api_versions":[1],
                "schema_bundle":schema.artifact(),"reader_profiles":reader_profiles,
                "writer_profiles":[],"control_profiles":[],
            }),
        );
        admit_fixture_runtime(owner.runtime(), &requirement, call);
    }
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
    let policy_dir = |target: &str| {
        let hash = w::codec::canonical_json(
            "migra/connection-policy-path/1/jcs-rfc8785-v1",
            &json!({"project":project,"target":target,"scope":"fixture-scope"}),
        )
        .unwrap()
        .digest;
        state.join("connection-policies").join(&hash.0[7..])
    };
    let dir = policy_dir(&target);
    let sibling_dir = policy_dir(&sibling);
    let adopted: Box<dyn Transport>;
    // What `target authorize` takes for this kind of database, and the files
    // beside a policy that somebody writes.
    let access: Vec<String>;
    let assets: Vec<(&str, Vec<u8>)>;
    let (policy_endpoint, database): (_, Box<dyn Transport>) = if d1 {
        let file = PathBuf::from(std::env::var_os("MIGRA_ATOMIC_D1_CONFIG").unwrap());
        let endpoint: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
        let database: migra_adapter_d1::Database =
            serde_json::from_value(endpoint.clone()).unwrap();
        let token = zeroize::Zeroizing::new(
            fs::read_to_string(std::env::var_os("MIGRA_ATOMIC_D1_TOKEN_FILE").unwrap()).unwrap(),
        );
        assets = vec![
            ("d1.json", serde_json::to_vec(&endpoint).unwrap()),
            ("d1.token", token.as_bytes().to_vec()),
        ];
        let secret = std::env::var("MIGRA_ATOMIC_D1_TOKEN_FILE").unwrap();
        access = ["--secret-file", &secret, "--account-id"]
            .into_iter()
            .chain([
                &*database.account_id,
                "--database-id",
                &database.database_id,
            ])
            .map(String::from)
            .collect();
        let endpoint =
            json!({"kind":"d1","database":endpoint,"provider":"local","reference":"fixture-token"});
        adopted = Box::new(migra_adapter_d1::D1::new(&database, &token).unwrap());
        let driver = migra_adapter_d1::D1::new(&database, &token).unwrap();
        (endpoint, Box::new(driver))
    } else {
        let file = databases.join("target.sqlite");
        let template = root.join("template.sqlite");
        if template.exists() {
            private_file(&file, &fs::read(&template).unwrap());
        } else {
            private_file(&file, &[]);
        }
        let ctx = crate::local_initialization::native(call);
        let opened = Directory::open(RootOpen {
            path: initialization_command::native(&databases),
            mode: RootMode::ExistingReadWrite,
            ctx: crate::local_initialization::native(call),
        })
        .unwrap_or_else(|_| panic!("fixture dir"));
        let owner = Arc::new(
            ManagedDirectory::admit(opened, &ctx).unwrap_or_else(|_| panic!("fixture admit")),
        );
        let file = owner
            .sqlite_target("target.sqlite", &ctx)
            .unwrap_or_else(|_| panic!("fixture sqlite identity"));
        let existing = databases.join("adopted.sqlite");
        if template.exists() {
            private_file(&existing, &fs::read(&template).unwrap());
        } else {
            private_file(&existing, &[]);
        }
        let existing = owner
            .sqlite_target("adopted.sqlite", &ctx)
            .unwrap_or_else(|_| panic!("fixture sqlite identity"));
        adopted = Box::new(migra_adapter_sqlite::Sqlite(existing));
        access = ["--root", databases.to_str().unwrap()]
            .map(String::from)
            .to_vec();
        assets = vec![];
        (
            json!({"kind":"sqlite","root":databases,"file":file.identity()}),
            Box::new(migra_adapter_sqlite::Sqlite(file)),
        )
    };
    let authorize = |target: &str, options: &[&str], exit: i32| {
        let mut args = vec!["target", "authorize", "--target", target];
        args.extend(["--scope", "fixture-scope", "--graph", "fixture-graph"]);
        args.extend(options);
        cli.invoke_status(&args, exit)
    };
    let refuse = |target: &str, options: &[&str], exit: i32, reason: &str| {
        let refused = authorize(target, options, exit);
        assert_eq!(refused["effect_status"], "none", "{refused}");
        assert!(refused.to_string().contains(reason), "{reason}: {refused}");
    };
    let access: Vec<_> = access.iter().map(String::as_str).collect();
    let writes = ["--allow-initialize", "--allow-apply"];
    let given = |options: &[&'static str]| [&access[..], options].concat();
    refuse(
        &target,
        &given(&writes[..1]),
        2,
        "authorize.initialize-needs-apply",
    );
    refuse(&target, &given(&writes[1..]), 4, "authorize.no-history");
    let unused = given(&["--ca-file", "ca.pem"]);
    refuse(&target, &unused, 2, "authorize.unused-ca-file");
    if d1 {
        refuse(&target, &access[2..], 2, "authorize.secret-required");
        refuse(&target, &access[..2], 2, "authorize.database-required");
        fs::write(source.join("wrong"), "not-the-token\n").unwrap();
        let wrong = [&["--secret-file", "wrong"], &access[2..]].concat();
        refuse(&target, &wrong, 8, "connection.sign-in");
    } else {
        refuse(&target, &writes, 2, "authorize.root-required");
        refuse(&target, &["--root", "."], 8, "connection.database");
    }
    let observing = authorize(&target, &access, 0);
    assert_eq!(observing["data"]["allowed"], json!(["observe"]));
    // The adopted D1 database is emptied again before the other checks, which
    // the project would otherwise see as lost history of one generation. Every
    // registration gets its own.
    let allow = |target: &str| {
        let allowed = authorize(target, &given(&writes), 0);
        let data = &allowed["data"];
        assert_eq!(
            data["allowed"],
            json!(["observe", "initialize", "apply"]),
            "{allowed}"
        );
        assert_eq!(data["authority_state"], "uninitialized", "{allowed}");
        data["target_incarnation"].as_str().unwrap().to_owned()
    };
    let incarnation = allow(&target);
    for target in [&adopted_target, &deployed_target, &started_target] {
        assert_ne!(allow(target), incarnation);
    }
    // The second registration has files that somebody wrote.
    let row = must(
        stores
            .projects
            .read(ProjectRecordRead {
                project_id: stores.project_id().clone(),
                key: ProjectRecordKey::Target {
                    id: OpaqueId(sibling.clone()),
                },
                ctx: call.clone(),
            })
            .await,
        &publications,
    )
    .unwrap();
    private_dir(&sibling_dir);
    for (name, bytes) in &assets {
        private_file(&sibling_dir.join(name), bytes);
    }
    private_file(&sibling_dir.join("atomic-policy.json"), &serde_json::to_vec(&json!({
        "format_revision":1,"profile":profile,"target_binding":row.payload,"target_revision":row.revision,
        "graph_id":"fixture-graph","incarnation":incarnation,"valid_until":"2099-01-01T00:00:00Z",
        "initialize":true,"write":true,"endpoint":policy_endpoint,
    })).unwrap());
    if !first {
        // The other project of this home manages the file with this name there.
        let other = root.join("atomic-project-databases");
        let options = ["--root", other.to_str().unwrap()];
        refuse(&adopted_target, &options, 4, "authorize.other-project");
    }
    drop(stores);
    drop(owner);
    // An existing Wrangler deployment replayed on its own, with its own data.
    if d1 && std::env::var_os("MIGRA_ATOMIC_D1_DEPLOYER").is_some() {
        deployer::replay(&cli, &deployed_target, adopted.as_ref());
        return;
    }
    // The one dedicated D1 database is adopted first, then emptied again.
    if d1 {
        adopt_existing(&cli, &adopted_target, adopted.as_ref(), true);
        empty_d1(adopted.as_ref());
        wrangler_files(&cli, &deployed_target, adopted.as_ref());
        empty_d1(adopted.as_ref());
        wrangler_start(&cli, &started_target, adopted.as_ref());
        wrangler_range(&cli, &started_target, adopted.as_ref());
        empty_d1(adopted.as_ref());
    }
    exercise(
        &cli,
        &target,
        &selection,
        database.as_ref(),
        mode,
        &dir.join("atomic-policy.json"),
        &sibling,
    );
    if !d1 {
        adopt_existing(&cli, &adopted_target, adopted.as_ref(), false);
    }
    drop(adopted);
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
        let missing = result(cli.output(&inspect));
        assert_eq!(
            missing["diagnostics"][0]["message"],
            "The requested observation connection.database is unavailable.",
            "{missing}"
        );
        private_file(&file, &[]);
        assert_eq!(fs::metadata(&file).unwrap().len(), 0);
    }
    let mismatched = cli.output(&inspect);
    assert!(!mismatched.status.success());
    let mismatched = result(mismatched);
    assert_eq!(mismatched["effect_status"], "none");
    if !d1 {
        assert_eq!(conflict_reason(&mismatched), "target.identity-mismatch");
    }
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

fn run_of(cli: &FixtureCli, request: &str) -> OpaqueId {
    let shown = cli.invoke(&["request", "show", request]);
    OpaqueId(shown["data"]["run_id"].as_str().expect("a run").into())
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
    // sqlite-local-v1, d1-rest-v1 and the adopting v2 of each.
    assert_eq!(adapters.len(), 4);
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
                RAW,
            )
            .unwrap();
        write_plan_input(cli, selection, inspect_baseline(), "nonempty-baseline");
        let nonempty = cli.output(&["plan", "create", "--input", "plan.json"]);
        let success = nonempty.status.success();
        let outcome = result(nonempty);
        assert!(!success && outcome["effect_status"] == "none", "{outcome}");
        assert_eq!(conflict_reason(&outcome), "target.not-empty");
        database
            .query(&[Statement::sql("DROP TABLE _cf_KV")], true, RAW)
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
    let origin = run_of(cli, "rollback-apply");
    let alias_request = cli.invoke(&["request", "show", "early-alias"]);
    assert_eq!(alias_request["data"]["run_id"], origin.0, "{alias_request}");
    let admitted = database
        .query(
            &[journal::lookup(journal::Lookup::Request("early-alias"))],
            false,
            RAW,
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
            RAW,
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
    let original_id = run_of(cli, "lost-apply");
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
    let reused = result(reused);
    assert_eq!(reused["effect_status"], "none");
    assert_eq!(conflict_reason(&reused), "apply.request-meaning");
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
    let index_run = run_of(cli, "exit-before-reply");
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
            RAW,
        )
        .unwrap();
    private_file(&gate.join("continue"), b"");
    let stale = stale.wait_with_output().unwrap();
    let success = stale.status.success();
    let outcome = result(stale);
    assert!(!success && outcome["effect_status"] == "none", "{outcome}");
    assert_eq!(conflict_reason(&outcome), "atomic.history-regressed");
    assert_eq!(state(), (0, 0, vec![]));
    database
        .query(
            &[
                Statement::sql("DROP TABLE _migra_request"),
                Statement::sql("DROP TABLE _migra_run"),
                Statement::sql("DROP TABLE _migra_guard"),
                Statement::sql("DROP TABLE _migra_evidence"),
                Statement::sql("DROP TABLE _migra_head"),
            ],
            true,
            RAW,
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

/// Adopt an existing file: refuse an empty one and every schema change
/// between planning and the bootstrap transaction, recover a lost reply, and
/// write nothing but Migra metadata.
/// Drop everything the adoption checks created, leaving D1's own table.
fn empty_d1(database: &dyn Transport) {
    let timeout = RAW;
    let names = database
        .query(
            &[Statement::sql(
                "SELECT type, name FROM main.sqlite_schema WHERE type IN ('table', 'view') AND name NOT GLOB 'sqlite_*' AND name <> '_cf_KV' ORDER BY type = 'table', name = 'customers'",
            )],
            false,
            timeout,
        )
        .unwrap()
        .remove(0);
    // `_migra_request` refers to `_migra_run`; foreign keys are checked once
    // every table is gone, in whatever order they are dropped.
    let batch: Vec<_> = std::iter::once(Statement::sql("PRAGMA defer_foreign_keys = ON"))
        .chain(names.iter().map(|row| {
            Statement::sql(format!(
                "DROP {} \"{}\"",
                row["type"].as_str().unwrap().to_uppercase(),
                row["name"].as_str().unwrap()
            ))
        }))
        .collect();
    if batch.len() > 1 {
        database.query(&batch, true, timeout).unwrap();
    }
}

/// Wrangler 4.147.0 keeps `d1_migrations` and applies the files its
/// configuration selects in its own order. The applied files must replay to
/// the live business schema, or match the snapshot a deploy manifest names.
fn adopt_wrangler(
    cli: &FixtureCli<'_>,
    target: &str,
    selection: &SelectionInput,
    business: &[&str],
    write: &dyn Fn(&[&str]),
    authority: &dyn Fn() -> i64,
) {
    use sha2::{Digest as _, Sha256};
    let endpoint: Value = serde_json::from_slice(
        &fs::read(std::env::var_os("MIGRA_ATOMIC_D1_CONFIG").unwrap()).unwrap(),
    )
    .unwrap();
    let (account, database) = (
        endpoint["account_id"].as_str().unwrap(),
        endpoint["database_id"].as_str().unwrap(),
    );
    let init = format!("{};\n", business.join(";\n"));
    fs::create_dir_all(cli.source.join("app/migrations/nested")).unwrap();
    fs::write(cli.source.join("app/migrations/0001_init.sql"), &init).unwrap();
    fs::write(
        cli.source.join("app/migrations/0002_next.sql"),
        "CREATE TABLE wrangler_next (id INTEGER);\n",
    )
    .unwrap();
    // Not matched by the default `*.sql`, or below the top level.
    fs::write(cli.source.join("app/migrations/notes.txt"), "x").unwrap();
    fs::write(
        cli.source.join("app/migrations/nested/0003_deep.sql"),
        "SELECT 1;\n",
    )
    .unwrap();
    let config = |database: &str, extra: &str| {
        format!(
            "{{\n  // Wrangler accepts comments and trailing commas.\n  \"name\": \"app\",\n  \"account_id\": \"{account}\",{extra}\n  \"d1_databases\": [\n    {{\"binding\": \"DB\", \"database_name\": \"app\", \"database_id\": \"{database}\"}},\n  ],\n}}\n"
        )
    };
    fs::write(cli.source.join("app/wrangler.jsonc"), config(database, "")).unwrap();
    write(&[
        "CREATE TABLE IF NOT EXISTS \"d1_migrations\"(\n\t\tid         INTEGER PRIMARY KEY AUTOINCREMENT,\n\t\tname       TEXT UNIQUE,\n\t\tapplied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL\n)",
        "INSERT INTO d1_migrations (name) VALUES ('0001_init.sql')",
    ]);
    let plan = |id: &str, manifest: Option<&str>| {
        let mut wrangler = json!({"config_path":"app/wrangler.jsonc","binding":"DB"});
        if let Some(manifest) = manifest {
            wrangler["applied_manifest_path"] = json!(manifest);
        }
        write_plan_input(
            cli,
            selection,
            json!({"type":"adopt_existing","wrangler":wrangler,
                "history_table_maps":["ledger-map.json"]}),
            id,
        );
        cli.output(&["plan", "create", "--input", "plan.json"])
    };
    let refused = |output: std::process::Output, exit: i32, code: &str, at: &str| {
        assert_eq!(output.status.code(), Some(exit), "{}", result(output));
        let output = result(output);
        assert_eq!(output["diagnostics"][0]["code"], code, "{output}");
        assert!(output.to_string().contains(at), "{at}: {output}");
        assert_eq!(authority(), 0);
    };
    let shown = |output: std::process::Output| {
        assert!(output.status.success(), "{}", result(output));
        let id = result(output)["data"]["plan"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        cli.invoke(&["plan", "show", &id])["data"].clone()
    };
    // Without a manifest the ledger and current files are only observed.
    let observed = shown(plan("adopt-wrangler", None));
    let wrangler = &observed["adoption"]["wrangler"];
    assert_eq!(wrangler["approval"], "observed_only", "{observed}");
    assert_eq!(wrangler["schema_basis"], "replayed");
    assert_eq!(wrangler["applied_count"], "1");
    assert_eq!(wrangler["pending_count"], "1");
    assert_eq!(wrangler["binding_ref"]["kind"], "migra.data");
    let source = &observed["external_history"]["sources"][0];
    assert_eq!(source["source_id"], "wrangler", "{observed}");
    assert_eq!(source["source_type"], "wrangler.d1");
    assert_eq!(source["provenance"], "live_ledger");
    assert_eq!(source["entry_count"], "2");
    assert_eq!(source["table"], json!({"table":"d1_migrations"}));
    // A repeated JSONC property, another database or account, and a
    // pattern without its directory are refused before any read.
    let jsonc = cli.source.join("app/wrangler.jsonc");
    for (text, at) in [
        (
            config(database, "\n  \"name\": \"twice\","),
            "/body/intent/wrangler/config_path",
        ),
        (
            config("00000000-0000-4000-8000-000000000000", ""),
            "/body/intent/wrangler/binding",
        ),
        (
            config(database, "").replace(account, &"0".repeat(32)),
            "/body/intent/wrangler/binding",
        ),
        (
            config(database, "").replace(
                "\"database_id\"",
                "\"migrations_pattern\": \"migrations/*.sql\", \"database_id\"",
            ),
            "/body/intent/wrangler/config_path",
        ),
    ] {
        fs::write(&jsonc, text).unwrap();
        refused(
            plan("adopt-wrangler-config", None),
            2,
            "migra.adoption.history_input_invalid",
            at,
        );
    }
    fs::write(&jsonc, config(database, "")).unwrap();
    // A long history is captured whole, up to the limit of one plan.
    let migrations = cli.source.join("app/migrations");
    let numbered = |numbers: std::ops::RangeInclusive<usize>| -> Vec<_> {
        numbers
            .map(|number| migrations.join(format!("{number:04}_many.sql")))
            .collect()
    };
    let add = |files: &[PathBuf]| {
        for file in files {
            fs::write(file, "SELECT 1;\n").unwrap();
        }
    };
    let long = numbered(3..=300);
    add(&long);
    let many = shown(plan("adopt-wrangler-many", None));
    assert_eq!(many["adoption"]["wrangler"]["pending_count"], "299");
    let over = numbered(301..=501);
    add(&over);
    refused(
        plan("adopt-wrangler-too-many", None),
        2,
        "migra.adoption.history_input_invalid",
        "files-limit",
    );
    for file in long.iter().chain(&over) {
        fs::remove_file(file).unwrap();
    }
    // A deploy manifest approves the whole applied run by its hashes.
    let sha = |text: &str| -> String {
        Sha256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let manifest = |sha256: &str, schema: Option<&Value>| {
        let mut value = json!({"format_revision":1,"account_id":account,"database_id":database,
            "source_revision":"0123456789abcdef0123456789abcdef01234567",
            "applied_migrations":[{"name":"0001_init.sql","sha256":sha256}]});
        if let Some(schema) = schema {
            value["schema_ref"] = schema.clone();
        }
        fs::write(
            cli.source.join("deploy.json"),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
    };
    manifest(&sha(&init), None);
    let matched = shown(plan("adopt-wrangler-matched", Some("deploy.json")));
    assert_eq!(matched["adoption"]["wrangler"]["approval"], "matched");
    assert_eq!(
        matched["external_history"]["sources"][0]["checksum_matched"],
        true
    );
    manifest(&sha("other"), None);
    refused(
        plan("adopt-wrangler-changed", Some("deploy.json")),
        2,
        "migra.adoption.history_input_invalid",
        "/body/intent/wrangler/migrations/0",
    );
    // The schema the applied run left must be the live business schema.
    write(&["CREATE INDEX orders_total ON orders(total)"]);
    let drifted = plan("adopt-wrangler-drift", None);
    assert_eq!(drifted.status.code(), Some(4), "{}", result(drifted));
    // `inspect` keeps a snapshot of it for a manifest to name instead.
    let inspected = cli.invoke(&[
        "inspect",
        "--target",
        target,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
        "--wrangler-config",
        "app/wrangler.jsonc",
        "--wrangler-binding",
        "DB",
    ]);
    let snapshot = inspected["data"]["adoption_schema_ref"].clone();
    assert_eq!(snapshot["kind"], "migra.data", "{inspected}");
    manifest(&sha(&init), Some(&snapshot));
    let kept = shown(plan("adopt-wrangler-snapshot", Some("deploy.json")));
    assert_eq!(kept["adoption"]["wrangler"]["schema_basis"], "snapshot");
    assert_eq!(kept["adoption"]["wrangler"]["schema_ref"], snapshot);
    write(&["DROP INDEX orders_total"]);
    // The snapshot no longer matches the live schema.
    let stale = plan("adopt-wrangler-stale", Some("deploy.json"));
    assert_eq!(stale.status.code(), Some(4), "{}", result(stale));
    // The later steps adopt without Wrangler.
    write(&["DROP TABLE d1_migrations"]);
    assert_eq!(authority(), 0);
}

/// An empty database starts with the first Wrangler file: the adoption makes
/// the ledger as Wrangler would, unless something appeared after planning.
fn wrangler_start(cli: &FixtureCli<'_>, target: &str, database: &dyn Transport) {
    let query = |sql: &str| {
        let batch = [Statement::sql(sql)];
        database.query(&batch, false, RAW).unwrap().remove(0)
    };
    let write = |sql: &str| drop(database.query(&[Statement::sql(sql)], true, RAW).unwrap());
    let ledger = || {
        query("SELECT count(*) AS n FROM main.sqlite_schema WHERE name = 'd1_migrations'")[0]["n"]
            == 1
    };
    let endpoint: Value = serde_json::from_slice(
        &fs::read(std::env::var_os("MIGRA_ATOMIC_D1_CONFIG").unwrap()).unwrap(),
    )
    .unwrap();
    let files = cli.source.join("start/migrations");
    fs::create_dir_all(&files).unwrap();
    for (name, text) in [
        (
            "0001_init.sql",
            "CREATE TABLE notes (id INTEGER PRIMARY KEY);\n",
        ),
        ("0002_text.sql", "ALTER TABLE notes ADD COLUMN body TEXT;\n"),
    ] {
        fs::write(files.join(name), text).unwrap();
    }
    fs::write(
        cli.source.join("start/wrangler.json"),
        json!({"name":"start","d1_databases":[{"binding":"DB","database_name":"start",
            "database_id":endpoint["database_id"]}]})
        .to_string(),
    )
    .unwrap();
    let select = [
        "--target",
        target,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ];
    let plan = |request: &str, how: &[&str]| {
        let command = ["plan", "create", "--request-id", request];
        cli.output(&[&command[..], &select, how].concat())
    };
    let planned = |request: &str, how: &[&str]| {
        let output = plan(request, how);
        assert!(output.status.success(), "{}", result(output));
        let id = result(output)["data"]["plan"]["id"].clone();
        id.as_str().unwrap().to_owned()
    };
    let applied = |id: &str, request: &str| {
        let output = cli.invoke(&["apply", "--plan", id, "--request-id", request]);
        assert_eq!(output["data"]["run"]["status"], "succeeded", "{output}");
    };
    let source = || {
        let status = cli.invoke(&[&["status", "--live"][..], &select].concat());
        let history = status["data"]["items"][0]["external_history"].clone();
        assert_eq!(history["schema_state"], "current", "{status}");
        assert_eq!(history["sources"][0]["state"], "current", "{status}");
        history["sources"][0]["wrangler"].clone()
    };
    // There is nothing to adopt without the files that come next.
    let alone = result(plan("start-alone", &["--adopt-existing"]));
    assert!(
        alone.to_string().contains("adoption.empty-target"),
        "{alone}"
    );
    let adopting = [
        "--adopt-existing",
        "--wrangler-config",
        "start/wrangler.json",
        "--wrangler-binding",
        "DB",
    ];
    let shown = |id: &str| {
        let shown = cli.invoke(&["plan", "show", id]);
        shown["data"]["adoption"]["wrangler"].clone()
    };
    // `wrangler d1 migrations list` leaves its table without a row.
    write(
        "CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, \
         applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL)",
    );
    let listed = shown(&planned("start-listed", &adopting));
    assert_eq!(listed["creates_table"], false, "{listed}");
    assert_eq!(listed["applied_count"], "0", "{listed}");
    write("DROP TABLE d1_migrations");
    let adopt = planned("start-adopt", &adopting);
    let wrangler = shown(&adopt);
    assert_eq!(wrangler["creates_table"], true, "{wrangler}");
    assert_eq!(wrangler["applied_count"], "0", "{wrangler}");
    assert_eq!(wrangler["pending_count"], "2", "{wrangler}");
    assert!(!ledger());
    write("CREATE TABLE late (id INTEGER)");
    let late = apply(cli, &adopt, "start-late", None).output().unwrap();
    assert_eq!(conflict_reason(&result(late)), "adoption.schema-drift");
    assert!(!ledger());
    write("DROP TABLE late");
    applied(&adopt, "start-adopt-apply");
    assert!(ledger());
    assert_eq!(source()["last_applied"], Value::Null);
    // An empty run needs no deploy manifest.
    for (at, name) in ["0001_init.sql", "0002_text.sql"].into_iter().enumerate() {
        let id = planned(&format!("start-plan-{at}"), &["--wrangler-next", name]);
        applied(&id, &format!("start-apply-{at}"));
        let last = json!({"id":(at + 1).to_string(),"name":name});
        assert_eq!(source()["last_applied"], last);
    }
    let rows = query("SELECT id, name FROM d1_migrations ORDER BY id");
    assert_eq!(rows.len(), 2, "{rows:?}");
}

/// All pending files up to the named one run as one plan behind the files of
/// [`wrangler_start`]: together or not at all, whatever file fails.
fn wrangler_range(cli: &FixtureCli<'_>, target: &str, database: &dyn Transport) {
    let query = |sql: &str| {
        let batch = [Statement::sql(sql)];
        database.query(&batch, false, RAW).unwrap().remove(0)
    };
    let files = cli.source.join("start/migrations");
    let file = |name: &str, text: &str| fs::write(files.join(name), text).unwrap();
    // The first one leaves its deferral on, and the second drops a parent
    // that only the first one makes.
    file(
        "0003_people.sql",
        "PRAGMA defer_foreign_keys = ON;
CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT);
CREATE TABLE pets (id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE);
INSERT INTO pets VALUES (1, 1), (2, 2);
INSERT INTO people VALUES (1, 'a'), (2, 'b');
",
    );
    let rebuild = "CREATE TABLE people_new (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
INSERT INTO people_new SELECT id, name FROM people;
DROP TABLE people;
ALTER TABLE people_new RENAME TO people;
";
    file("0004_rebuild.sql", rebuild);
    file(
        "0005_tags.sql",
        "CREATE TABLE tags (id INTEGER PRIMARY KEY, pet INTEGER REFERENCES pets(id));\nINSERT INTO tags VALUES (1, 1);\n",
    );
    file("0006_last.sql", "CREATE INDEX tags_pet ON tags(pet);\n");
    let select = [
        "--target",
        target,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ];
    let plan = |request: &str, how: &[&str]| {
        let command = ["plan", "create", "--request-id", request];
        cli.output(&[&command[..], &select, how].concat())
    };
    let planned = |request: &str, how: &[&str]| {
        let output = plan(request, how);
        assert!(output.status.success(), "{}", result(output));
        let id = result(output)["data"]["plan"]["id"].clone();
        id.as_str().unwrap().to_owned()
    };
    let refused = |request: &str, how: &[&str], at: &str, rule: &str| {
        let output = plan(request, how);
        assert_eq!(output.status.code(), Some(2), "{}", result(output));
        let refusal = result(output)["diagnostics"][0].to_string();
        assert!(
            refusal.contains(rule) && refusal.contains(at),
            "{rule} at {at}: {refusal}"
        );
    };
    let rows = || query("SELECT id, name FROM d1_migrations ORDER BY id");
    let tables = || {
        query(
            "SELECT name FROM main.sqlite_schema WHERE name IN ('people', 'pets', 'tags', 'tags_pet') ORDER BY name",
        )
    };
    let undone = |id: &str, request: &str| {
        let output = apply(cli, id, request, None).output().unwrap();
        assert!(!output.status.success(), "{}", result(output));
        let output = result(output);
        assert_eq!(output["effect_status"], "none", "{output}");
        assert_eq!((rows().len(), tables().len()), (2, 0), "{output}");
    };
    let last = ["--wrangler-through", "0006_last.sql"];
    let through = "/body/intent/through";
    refused(
        "range-applied",
        &["--wrangler-through", "0002_text.sql"],
        through,
        "file-applied",
    );
    refused(
        "range-missing",
        &["--wrangler-through", "0009_x.sql"],
        through,
        "file-missing",
    );
    refused(
        "range-later",
        &["--wrangler-next", "0004_rebuild.sql", last[0], last[1]],
        "/body/intent/name",
        "file-not-next",
    );
    refused(
        "range-mode",
        &[
            &last[..],
            &[
                "--wrangler-expected-sha256",
                &"a".repeat(64),
                "--wrangler-mode",
                "online",
            ],
        ]
        .concat(),
        "",
        "plan.wrangler-approval",
    );
    refused(
        "range-cascade",
        &[&last[..], &["--wrangler-allow-cascade", "tags"]].concat(),
        "/body/intent/allow_cascade/0",
        "cascade-unknown",
    );
    let selection = SelectionInput {
        target: Some(OpaqueId(target.into())),
        scope: Some(OpaqueId("fixture-scope".into())),
        graph: Some(OpaqueId("fixture-graph".into())),
        ..Default::default()
    };
    write_plan_input(
        cli,
        &selection,
        json!({"type":"wrangler_forward"}),
        "range-nothing",
    );
    let nothing = cli.output(&["plan", "create", "--input", "plan.json"]);
    assert!(result(nothing).to_string().contains("plan.wrangler-start"));
    // The rebuild deletes the pets that the file before it made.
    let unprotected = planned("range-unprotected", &last);
    undone(&unprotected, "range-unprotected-apply");
    let kept = format!(
        "CREATE TABLE pets_kept AS SELECT * FROM pets;\n{rebuild}INSERT INTO pets SELECT * FROM pets_kept;\nDROP TABLE pets_kept;\n"
    );
    file("0004_rebuild.sql", &kept);
    // A row that only the database refuses, behind files that worked.
    file(
        "0006_last.sql",
        "CREATE INDEX tags_pet ON tags(pet);\nINSERT INTO tags VALUES (2, 9);\n",
    );
    undone(&planned("range-row", &last), "range-row-apply");
    file("0006_last.sql", "CREATE INDEX tags_pet ON tags(pet);\n");
    // Too many files, and files too large for one request together.
    let more: Vec<_> = (7..=131).map(|at| format!("{at:04}_more.sql")).collect();
    for name in &more {
        file(name, "SELECT 1;\n");
    }
    refused(
        "range-many",
        &["--wrangler-through", &more[124]],
        through,
        "file-range-limit",
    );
    for name in &more {
        fs::remove_file(files.join(name)).unwrap();
    }
    let wide = format!(
        "CREATE VIEW wide AS SELECT 1 /*{}*/;\nDROP VIEW wide;\n",
        "-".repeat(90_000)
    );
    let large = ["0007_large.sql", "0008_large.sql", "0009_large.sql"];
    for name in large {
        file(name, &wide.repeat(10));
    }
    refused(
        "range-large",
        &["--wrangler-through", large[2]],
        "/body/intent/migrations/8",
        "file-range-limit",
    );
    for name in large {
        fs::remove_file(files.join(name)).unwrap();
    }

    let range = planned("range", &last);
    let shown = cli.invoke(&["plan", "show", &range]);
    let source = &shown["data"]["external_history"]["sources"][0]["wrangler"];
    assert_eq!(
        source["last_applied"],
        json!({"id":"2","name":"0002_text.sql"}),
        "{shown}"
    );
    assert_eq!(source["next"]["name"], "0003_people.sql", "{shown}");
    let view = &shown["data"]["external_file"];
    let listed: Vec<_> = (view["files"].as_array().unwrap().iter())
        .map(|file| {
            json!([
                file["name"],
                file["ledger_id"],
                file["statement_count"],
                file["cascades"]
            ])
        })
        .collect();
    let dropped = json!([{"parent":"people","child":"pets","action":"cascade","allowed":false}]);
    assert_eq!(
        json!(listed),
        json!([
            ["0003_people.sql", "3", "5", []],
            ["0004_rebuild.sql", "4", "7", dropped],
            ["0005_tags.sql", "5", "2", []],
            ["0006_last.sql", "6", "1", []],
        ]),
        "{shown}"
    );
    assert_eq!(
        (&view["file_name"], &view["ledger_id"]),
        (&json!("0006_last.sql"), &json!("6"))
    );
    let text = Command::new(cli.executable)
        .args(["plan", "show", &range, "--output", "text"])
        .current_dir(cli.source)
        .env("HOME", cli.home)
        .env("USERPROFILE", cli.home)
        .output()
        .unwrap();
    let text = String::from_utf8(text.stdout).unwrap();
    let order: Vec<_> = (text.lines())
        .filter(|line| line.contains("Wrangler file"))
        .collect();
    assert_eq!(order.len(), 4, "{text}");
    assert!(
        order[0].contains("0003_people.sql") && order[3].contains("0006_last.sql"),
        "{text}"
    );
    assert!(
        text.contains("Dropping people must not change pets"),
        "{text}"
    );
    // A lost reply is settled as for one file, and the request is not repeated.
    let gate = cli.source.join("range-reply-gate");
    private_dir(&gate);
    let lost = await_gate(apply(cli, &range, "range-apply", Some("drop-reply")), &gate);
    private_file(&gate.join("continue"), b"");
    let uncertain = result(lost.wait_with_output().unwrap());
    assert_eq!(uncertain["data"]["run"]["status"], "unknown", "{uncertain}");
    let run = uncertain["data"]["run"]["id"].as_str().unwrap();
    let settled = cli.invoke(&["run", "reconcile", run]);
    assert_eq!(settled["data"]["run"]["status"], "succeeded", "{settled}");
    let names: Vec<_> = rows().iter().map(|row| row["name"].clone()).collect();
    assert_eq!(
        json!(names),
        json!([
            "0001_init.sql",
            "0002_text.sql",
            "0003_people.sql",
            "0004_rebuild.sql",
            "0005_tags.sql",
            "0006_last.sql"
        ])
    );
    assert_eq!(tables().len(), 4);
    assert_eq!(
        query("SELECT count(*) AS n FROM pets JOIN people ON people.id = owner")[0]["n"],
        2
    );
    let status = cli.invoke(&[&["status", "--live"][..], &select].concat());
    let history = &status["data"]["items"][0]["external_history"];
    assert_eq!(history["schema_state"], "current", "{status}");
    assert_eq!(history["sources"][0]["state"], "current", "{status}");
    assert_eq!(
        history["sources"][0]["wrangler"]["last_applied"],
        json!({"id":"6","name":"0006_last.sql"}),
        "{status}"
    );
    // One file continues what a range left, and a range may be one file.
    for (at, how) in [(7, "--wrangler-next"), (8, "--wrangler-through")] {
        let name = format!("{at:04}_after.sql");
        file(&name, &format!("CREATE TABLE after_{at} (id INTEGER);\n"));
        let id = planned(&format!("range-after-{at}"), &[how, &name]);
        let done = cli.invoke(&[
            "apply",
            "--plan",
            &id,
            "--request-id",
            &format!("range-after-{at}-apply"),
        ]);
        assert_eq!(done["data"]["run"]["status"], "succeeded", "{done}");
        assert_eq!(rows().len(), at);
    }
    refused(
        "range-nothing-left",
        &["--wrangler-through", "0008_after.sql"],
        through,
        "file-applied",
    );
}

/// A deployer that ran Wrangler hands each approved file to Migra: the file
/// and its `d1_migrations` row commit together, a lost reply is reconciled,
/// a rebuild that drops cascade children rolls back, and rows Wrangler adds
/// after the handback block the plans made before it.
fn wrangler_files(cli: &FixtureCli<'_>, target: &str, database: &dyn Transport) {
    use sha2::{Digest as _, Sha256};
    let timeout = RAW;
    let write = |sql: &[&str]| {
        let batch: Vec<_> = sql.iter().map(|sql| Statement::sql(*sql)).collect();
        database.query(&batch, true, timeout).unwrap();
    };
    let count = |sql: &str| -> i64 {
        database
            .query(&[Statement::sql(sql)], false, timeout)
            .unwrap()[0][0]["n"]
            .as_i64()
            .unwrap()
    };
    // What a Worker reads to learn the deployed migration.
    let max_id = || count("SELECT max(id) AS n FROM d1_migrations");
    let ledger_rows = || count("SELECT count(*) AS n FROM d1_migrations");
    // Column checks read the stored definition: D1 refuses pragma functions.
    let column = |table: &str, text: &str| {
        count(&format!(
            "SELECT count(*) AS n FROM main.sqlite_schema WHERE name = '{table}' AND sql LIKE '%{text}%'"
        ))
    };
    let rows = || {
        count("SELECT (SELECT count(*) FROM customers) * 100 + (SELECT count(*) FROM orders) AS n")
    };
    let names = || {
        database
            .query(
                &[Statement::sql(
                    "SELECT id, name, applied_at FROM d1_migrations ORDER BY id",
                )],
                false,
                timeout,
            )
            .unwrap()
            .remove(0)
    };
    let sha = |text: &str| -> String {
        Sha256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let endpoint: Value = serde_json::from_slice(
        &fs::read(std::env::var_os("MIGRA_ATOMIC_D1_CONFIG").unwrap()).unwrap(),
    )
    .unwrap();
    let (account, database_id) = (
        endpoint["account_id"].as_str().unwrap(),
        endpoint["database_id"].as_str().unwrap(),
    );
    let init = "CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
CREATE TABLE orders (id INTEGER PRIMARY KEY, customer INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE, total INTEGER);
";
    let online = "ALTER TABLE orders ADD COLUMN note TEXT;\n";
    // Rebuilding the parent drops it, which deletes every child order.
    let unprotected = "PRAGMA defer_foreign_keys = ON;
CREATE TABLE customers_new (id INTEGER PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL DEFAULT '');
INSERT INTO customers_new (id, email) SELECT id, email FROM customers;
DROP TABLE customers;
ALTER TABLE customers_new RENAME TO customers;
PRAGMA defer_foreign_keys = OFF;
";
    let restored = "CREATE TABLE orders_backup AS SELECT * FROM orders;
PRAGMA defer_foreign_keys = ON;
CREATE TABLE customers_new (id INTEGER PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL DEFAULT '');
INSERT INTO customers_new (id, email) SELECT id, email FROM customers;
DROP TABLE customers;
ALTER TABLE customers_new RENAME TO customers;
INSERT INTO orders SELECT * FROM orders_backup;
DROP TABLE orders_backup;
PRAGMA defer_foreign_keys = OFF;
";
    let audit = "CREATE TABLE audit (id INTEGER PRIMARY KEY, note TEXT);\n";
    let files = cli.source.join("deploy/migrations");
    fs::create_dir_all(&files).unwrap();
    // A later rebuild that means to drop the orders: the deployer allows it.
    let reshape = "PRAGMA defer_foreign_keys = ON;
CREATE TABLE customers_next (id INTEGER PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', phone TEXT);
INSERT INTO customers_next (id, email, name) SELECT id, email, name FROM customers;
DROP TABLE customers;
ALTER TABLE customers_next RENAME TO customers;
PRAGMA defer_foreign_keys = OFF;
";
    for (name, text) in [
        ("0001_init.sql", init),
        ("0002_note.sql", online),
        ("0003_rebuild.sql", unprotected),
        ("0004_reshape.sql", reshape),
        ("0006_audit.sql", audit),
    ] {
        fs::write(files.join(name), text).unwrap();
    }
    fs::write(
        cli.source.join("deploy/wrangler.jsonc"),
        format!(
            "{{\n  \"name\": \"deploy\",\n  \"account_id\": \"{account}\",\n  \"d1_databases\": [\n    {{\"binding\": \"DB\", \"database_name\": \"deploy\", \"database_id\": \"{database_id}\"}}\n  ]\n}}\n"
        ),
    )
    .unwrap();
    // Wrangler 4.147.0 applied the first file before Migra.
    let mut first: Vec<&str> = init
        .trim()
        .split(";\n")
        .map(|sql| sql.trim_end_matches(';'))
        .collect();
    first.extend([
        "CREATE TABLE IF NOT EXISTS \"d1_migrations\"(\n\t\tid         INTEGER PRIMARY KEY AUTOINCREMENT,\n\t\tname       TEXT UNIQUE,\n\t\tapplied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL\n)",
        "INSERT INTO d1_migrations (name) VALUES ('0001_init.sql')",
        "INSERT INTO customers (id, email) VALUES (1, 'a@example.com'), (2, 'b@example.com')",
        "INSERT INTO orders (id, customer, total) VALUES (1, 1, 10), (2, 1, 20), (3, 2, 30)",
    ]);
    write(&first);
    assert_eq!(rows(), 203);
    // The deploy manifest comes from the bytes of the original deployment
    // commit and approves the applied run.
    fs::write(
        cli.source.join("deploy.json"),
        serde_json::to_vec(
            &json!({"format_revision":1,"account_id":account,"database_id":database_id,
            "source_revision":"0123456789abcdef0123456789abcdef01234567",
            "applied_migrations":[{"name":"0001_init.sql","sha256":sha(init)}]}),
        )
        .unwrap(),
    )
    .unwrap();
    let selection = SelectionInput {
        target: Some(OpaqueId(target.into())),
        scope: Some(OpaqueId("fixture-scope".into())),
        graph: Some(OpaqueId("fixture-graph".into())),
        ..Default::default()
    };
    let adoption = plan_input(
        cli,
        &selection,
        json!({"type":"adopt_existing","wrangler":{"config_path":"deploy/wrangler.jsonc",
            "binding":"DB","applied_manifest_path":"deploy.json"}}),
        "deploy-adopt",
    );
    let adopted = cli.invoke(&[
        "apply",
        "--plan",
        &adoption,
        "--request-id",
        "deploy-adopt-apply",
    ]);
    assert_eq!(adopted["data"]["run"]["status"], "succeeded", "{adopted}");
    let select = [
        "--target",
        target,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ];
    let status = || {
        let mut args = vec!["status", "--live"];
        args.extend(select);
        let status = cli.invoke(&args);
        status["data"]["items"][0]["external_history"].clone()
    };
    let live = status();
    assert_eq!(live["schema_state"], "current", "{live}");
    let source = &live["sources"][0];
    assert_eq!(source["source_type"], "wrangler.d1", "{live}");
    assert_eq!(source["state"], "current", "{live}");
    assert_eq!(source["wrangler"]["trust"], "matched", "{live}");
    assert_eq!(
        source["wrangler"]["last_applied"],
        json!({"id":"1","name":"0001_init.sql"}),
        "{live}"
    );
    assert!(source["wrangler"].get("next").is_none(), "{live}");
    // The deployer passes the approved name, SHA-256 and mode.
    let plan_allowing = |request: &str, name: &str, sha256: &str, mode: &str, allow: &[&str]| {
        let mut args = vec!["plan", "create"];
        args.extend(select);
        args.extend([
            "--wrangler-next",
            name,
            "--wrangler-expected-sha256",
            sha256,
            "--wrangler-mode",
            mode,
            "--request-id",
            request,
        ]);
        for child in allow {
            args.extend(["--wrangler-allow-cascade", child]);
        }
        cli.output(&args)
    };
    let plan = |request: &str, name: &str, sha256: &str, mode: &str| {
        plan_allowing(request, name, sha256, mode, &[])
    };
    let planned = |output: std::process::Output| {
        assert!(output.status.success(), "{}", result(output));
        result(output)["data"]["plan"]["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let refused = |output: std::process::Output, rule: &str| {
        assert!(!output.status.success(), "{}", result(output));
        let output = result(output);
        assert!(output.to_string().contains(rule), "{rule}: {output}");
        assert_eq!(max_id(), ledger_rows(), "{output}");
    };
    refused(
        plan("deploy-wrong-sha", "0002_note.sql", &sha("other"), "online"),
        "sha256-mismatch",
    );
    refused(
        plan(
            "deploy-skip",
            "0003_rebuild.sql",
            &sha(unprotected),
            "maintenance",
        ),
        "file-not-next",
    );
    let note = planned(plan("deploy-note", "0002_note.sql", &sha(online), "online"));
    let shown = cli.invoke(&["plan", "show", &note]);
    let wrangler = &shown["data"]["external_history"]["sources"][0]["wrangler"];
    assert_eq!(
        wrangler["next"],
        json!({"name":"0002_note.sql","sha256":sha(online),"mode":"online"}),
        "{shown}"
    );
    assert_eq!(
        wrangler["last_applied"],
        json!({"id":"1","name":"0001_init.sql"})
    );
    assert_eq!(shown["data"]["external_file"]["ledger_id"], "2", "{shown}");
    // The checkpoint keeps the request ID; a lost reply is reconciled and
    // the same request returns the same receipt.
    let gate = cli.source.join("deploy-reply-gate");
    private_dir(&gate);
    let lost = await_gate(
        apply(cli, &note, "deploy-note-apply", Some("drop-reply")),
        &gate,
    );
    private_file(&gate.join("continue"), b"");
    let uncertain = result(lost.wait_with_output().unwrap());
    assert_eq!(uncertain["data"]["run"]["status"], "unknown", "{uncertain}");
    let run = uncertain["data"]["run"]["id"].as_str().unwrap();
    let settled = cli.invoke(&["run", "reconcile", run]);
    assert_eq!(settled["data"]["run"]["status"], "succeeded", "{settled}");
    let replayed = cli.invoke(&[
        "apply",
        "--plan",
        &note,
        "--request-id",
        "deploy-note-apply",
    ]);
    assert_eq!(
        replayed["data"]["receipt_ref"],
        settled["data"]["receipt_ref"]
    );
    assert_eq!(max_id(), 2);
    let ledger = names();
    assert_eq!(ledger[1]["name"], "0002_note.sql", "{ledger:?}");
    // Wrangler's own `CURRENT_TIMESTAMP` spelling.
    assert_eq!(
        ledger[1]["applied_at"].as_str().unwrap().len(),
        19,
        "{ledger:?}"
    );
    assert_eq!(column("orders", "note TEXT"), 1);
    assert_eq!(rows(), 203);
    let live = status();
    assert_eq!(live["schema_state"], "current", "{live}");
    assert_eq!(live["sources"][0]["state"], "current", "{live}");
    assert_eq!(
        live["sources"][0]["wrangler"]["last_applied"],
        json!({"id":"2","name":"0002_note.sql"}),
        "{live}"
    );
    // An unprotected rebuild deletes the child orders; the batch rolls back
    // the file, its ledger row and the Migra version.
    let rebuild = planned(plan(
        "deploy-rebuild",
        "0003_rebuild.sql",
        &sha(unprotected),
        "maintenance",
    ));
    let shown = cli.invoke(&["plan", "show", &rebuild]);
    assert_eq!(
        shown["data"]["external_file"]["cascades"],
        json!([{"parent":"customers","child":"orders","action":"cascade","allowed":false}]),
        "{shown}"
    );
    let dropped = apply(cli, &rebuild, "deploy-rebuild-apply", None)
        .output()
        .unwrap();
    assert!(!dropped.status.success(), "{}", result(dropped));
    let dropped = result(dropped);
    assert_eq!(dropped["effect_status"], "none", "{dropped}");
    assert_eq!(max_id(), 2);
    assert_eq!(rows(), 203);
    assert_eq!(column("customers", "name TEXT"), 0);
    // The approved file backs up and restores the children instead.
    fs::write(files.join("0003_rebuild.sql"), restored).unwrap();
    let rebuild = planned(plan(
        "deploy-restored",
        "0003_rebuild.sql",
        &sha(restored),
        "maintenance",
    ));
    let rebuilt = cli.invoke(&[
        "apply",
        "--plan",
        &rebuild,
        "--request-id",
        "deploy-restored-apply",
    ]);
    assert_eq!(rebuilt["data"]["run"]["status"], "succeeded", "{rebuilt}");
    assert_eq!(max_id(), 3);
    assert_eq!(rows(), 203);
    assert_eq!(column("customers", "name TEXT"), 1);
    // Every order still has its customer.
    assert_eq!(
        count("SELECT count(*) AS n FROM orders WHERE customer NOT IN (SELECT id FROM customers)"),
        0
    );
    let live = status();
    assert_eq!(live["schema_state"], "current", "{live}");
    assert_eq!(live["sources"][0]["state"], "current", "{live}");
    // Only a child the file drops can be allowed.
    refused(
        plan_allowing(
            "deploy-reshape-unknown",
            "0004_reshape.sql",
            &sha(reshape),
            "maintenance",
            &["invoices"],
        ),
        "cascade-unknown",
    );
    let reshaped = planned(plan_allowing(
        "deploy-reshape",
        "0004_reshape.sql",
        &sha(reshape),
        "maintenance",
        &["orders"],
    ));
    let shown = cli.invoke(&["plan", "show", &reshaped]);
    assert_eq!(
        shown["data"]["external_file"]["cascades"],
        json!([{"parent":"customers","child":"orders","action":"cascade","allowed":true}]),
        "{shown}"
    );
    assert_eq!(
        shown["data"]["external_file"]["allow_cascade"],
        json!(["orders"])
    );
    let applied = cli.invoke(&[
        "apply",
        "--plan",
        &reshaped,
        "--request-id",
        "deploy-reshape-apply",
    ]);
    assert_eq!(applied["data"]["run"]["status"], "succeeded", "{applied}");
    // The allowed orders went with their customers, as the file intends.
    assert_eq!(max_id(), 4);
    assert_eq!(rows(), 200);
    assert_eq!(column("customers", "phone TEXT"), 1);
    let live = status();
    assert_eq!(live["schema_state"], "current", "{live}");
    assert_eq!(live["sources"][0]["state"], "current", "{live}");
    // More statements than one record holds. Their rows refer to customers
    // only the target has, so a missing one is found there and undoes all.
    let mut many = "WITH known AS (SELECT id FROM customers) UPDATE customers SET name = 'known' WHERE id IN (SELECT id FROM known);\n".to_owned();
    for id in 1..=2_000 {
        let customer = id % 2 + 1;
        many +=
            &format!("INSERT INTO orders (id, customer, total) VALUES ({id}, {customer}, 1);\n");
    }
    let plan_many = |request: &str, text: &str| {
        fs::write(files.join("0005_many.sql"), text).unwrap();
        planned(plan(request, "0005_many.sql", &sha(text), "online"))
    };
    let missing = plan_many(
        "deploy-missing",
        &format!("{many}REPLACE INTO orders (id, customer, total) VALUES (1, 9, 1);\n"),
    );
    let undone = apply(cli, &missing, "deploy-missing-apply", None)
        .output()
        .unwrap();
    assert!(!undone.status.success(), "{}", result(undone));
    let undone = result(undone);
    assert_eq!(undone["effect_status"], "none", "{undone}");
    assert_eq!(
        undone["diagnostics"][0]["parameters"]["reason"]["value"], "apply.transaction-rejected",
        "{undone}"
    );
    assert_eq!((max_id(), rows()), (4, 200));
    let many = plan_many("deploy-many", &many);
    let applied = cli.invoke(&[
        "apply",
        "--plan",
        &many,
        "--request-id",
        "deploy-many-apply",
    ]);
    assert_eq!(applied["data"]["run"]["status"], "succeeded", "{applied}");
    assert_eq!((max_id(), rows()), (5, 2_200));
    // A plan made for the next file before the handback.
    let stale = planned(plan(
        "deploy-audit",
        "0006_audit.sql",
        &sha(audit),
        "online",
    ));
    // Under the same lock the deployer returns to Wrangler, which applies
    // the next file and records it after Migra's rows.
    write(&[
        audit.trim().trim_end_matches(';'),
        "INSERT INTO d1_migrations (name) VALUES ('0006_audit.sql')",
    ]);
    assert_eq!(max_id(), 6);
    let live = status();
    assert_eq!(live["sources"][0]["state"], "external_advance", "{live}");
    assert_eq!(live["schema_state"], "drift", "{live}");
    let blocked = apply(cli, &stale, "deploy-audit-apply", None)
        .output()
        .unwrap();
    assert!(!blocked.status.success(), "{}", result(blocked));
    assert_eq!(result(blocked)["effect_status"], "none");
    assert_eq!(max_id(), 6);
    assert_eq!(ledger_rows(), 6);
    assert_eq!(rows(), 2_200);
    // The refused run is settled, so planning the same file again stops at
    // the changed ledger, which is compared before the schema.
    let mut args = vec!["status", "--live"];
    args.extend(select);
    let settled = cli.invoke(&args);
    assert_eq!(
        settled["data"]["items"][0]["unresolved_effects"],
        json!([]),
        "{settled}"
    );
    assert_eq!(settled["data"]["items"][0]["active_runs"], json!([]));
    let replanned = plan(
        "deploy-after-handback",
        "0006_audit.sql",
        &sha(audit),
        "online",
    );
    assert_eq!(replanned.status.code(), Some(4), "{}", result(replanned));
    let replanned = result(replanned);
    assert_eq!(
        replanned["diagnostics"][0]["code"], "migra.storage.transition_conflict",
        "{replanned}"
    );
    assert_eq!(replanned["effect_status"], "none", "{replanned}");
    assert_eq!(ledger_rows(), 6);
}

fn adopt_existing(cli: &FixtureCli<'_>, target: &str, database: &dyn Transport, d1: bool) {
    let write = |sql: &[&str]| {
        let batch: Vec<_> = sql.iter().map(|sql| Statement::sql(*sql)).collect();
        database.query(&batch, true, RAW).unwrap();
    };
    let count = |sql: &str| -> i64 {
        database.query(&[Statement::sql(sql)], false, RAW).unwrap()[0][0]["n"]
            .as_i64()
            .unwrap()
    };
    let authority =
        || count("SELECT count(*) AS n FROM main.sqlite_schema WHERE name GLOB '_migra_*'");
    let selection = SelectionInput {
        target: Some(OpaqueId(target.into())),
        scope: Some(OpaqueId("fixture-scope".into())),
        graph: Some(OpaqueId("fixture-graph".into())),
        ..Default::default()
    };
    let plan = |id: &str| {
        write_plan_input(cli, &selection, json!({"type":"adopt_existing"}), id);
        cli.output(&["plan", "create", "--input", "plan.json"])
    };
    // An empty database is initialized, not adopted.
    let empty = plan("adopt-empty");
    assert_eq!(empty.status.code(), Some(2));
    assert_eq!(result(empty)["effect_status"], "none");
    let business = [
        "CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE)",
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE, total INTEGER)",
        "CREATE INDEX orders_customer ON orders(customer)",
        "CREATE VIEW order_totals AS SELECT customer, sum(total) AS total FROM orders GROUP BY customer",
        "CREATE TRIGGER orders_positive BEFORE INSERT ON orders WHEN NEW.total < 0 BEGIN SELECT RAISE(ABORT, 'negative'); END",
    ];
    write(&business);
    write(&[
        "INSERT INTO customers (id, email) VALUES (1, 'a@example.com')",
        "INSERT INTO orders (id, customer, total) VALUES (1, 1, 10)",
    ]);
    let rows =
        || count("SELECT (SELECT count(*) FROM customers) + (SELECT count(*) FROM orders) AS n");
    let planned = plan("adopt-plan");
    assert!(planned.status.success(), "{}", result(planned));
    let planned = result(planned);
    assert_eq!(planned["data"]["plan"]["intent"], "adopt_existing");
    let plan_id = planned["data"]["plan"]["id"].as_str().unwrap().to_owned();
    assert_eq!(authority(), 0);
    let shown = cli.invoke(&["plan", "show", &plan_id]);
    let evidence = shown["data"]["adoption"]["evidence_ref"].clone();
    assert_eq!(evidence["kind"], "migra.adoption_evidence");
    assert_eq!(shown["data"]["core"]["intent"]["state"], evidence);
    // Each change is refused before a run exists and leaves no metadata. A
    // view whose text differs only in letter case is a different definition.
    let drifts = [
        (
            "CREATE INDEX orders_total ON orders(total)",
            "DROP INDEX orders_total",
        ),
        (
            "DROP VIEW order_totals; CREATE VIEW order_totals AS SELECT customer, SUM(total) AS total FROM orders GROUP BY customer",
            "DROP VIEW order_totals; CREATE VIEW order_totals AS SELECT customer, sum(total) AS total FROM orders GROUP BY customer",
        ),
    ];
    for (index, (change, revert)) in drifts.into_iter().enumerate() {
        write(&change.split("; ").collect::<Vec<_>>());
        let drifted = cli.invoke_status(
            &[
                "apply",
                "--plan",
                &plan_id,
                "--request-id",
                &format!("adopt-drift-{index}"),
            ],
            4,
        );
        assert_eq!(drifted["effect_status"], "none");
        // The guide tells users to look for this reason.
        let reason = &drifted["diagnostics"][0];
        assert_eq!(
            reason["parameters"]["reason"]["value"], "adoption.schema-drift",
            "{drifted}"
        );
        assert_eq!(
            reason["message"],
            "The request conflicts with the current state (adoption.schema-drift).",
        );
        assert_eq!(authority(), 0);
        write(&revert.split("; ").collect::<Vec<_>>());
    }
    // A change between the two catalog read batches is a concurrent change.
    let gate = cli.source.join("adopt-catalog-gate");
    private_dir(&gate);
    write_plan_input(
        cli,
        &selection,
        json!({"type":"adopt_existing"}),
        "adopt-catalog",
    );
    let mut observing = Command::new(cli.executable);
    observing
        .args(["plan", "create", "--input", "plan.json", "--output", "json"])
        .current_dir(cli.source)
        .env("HOME", cli.home)
        .env("USERPROFILE", cli.home)
        .env("MIGRA_ATOMIC_FIXTURE_FAULT", "hold-catalog")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let observing = await_gate(observing, &gate);
    write(&["CREATE INDEX orders_total ON orders(total)"]);
    private_file(&gate.join("continue"), b"");
    let changed = observing.wait_with_output().unwrap();
    assert_eq!(changed.status.code(), Some(4), "{}", result(changed));
    let changed = result(changed);
    assert_eq!(changed["effect_status"], "none");
    assert_eq!(
        changed["diagnostics"][0]["code"], "migra.storage.transition_conflict",
        "{changed}"
    );
    write(&["DROP INDEX orders_total"]);
    // A panic shows Migra's own line, never the panic text or its location.
    let stopped = Command::new(cli.executable)
        .args(["plan", "create", "--input", "plan.json", "--output", "json"])
        .current_dir(cli.source)
        .env("HOME", cli.home)
        .env("USERPROFILE", cli.home)
        .env("MIGRA_ATOMIC_FIXTURE_FAULT", "panic-catalog")
        .output()
        .unwrap();
    assert_eq!(stopped.status.code(), Some(1), "{stopped:?}");
    assert!(stopped.stdout.is_empty(), "{stopped:?}");
    assert_eq!(
        String::from_utf8_lossy(&stopped.stderr),
        "migra: an internal error stopped the command. Its result is unknown; \
         check the current state before you run it again.\n"
    );
    if d1 {
        d1_restrictions(database);
    }
    // A change after the last read reaches the guard inside the bootstrap
    // transaction, which rolls the authority tables back with it.
    let gate = cli.source.join("adopt-race-gate");
    private_dir(&gate);
    let raced = await_gate(
        apply(cli, &plan_id, "adopt-race", Some("hold-before")),
        &gate,
    );
    write(&["CREATE INDEX orders_total ON orders(total)"]);
    private_file(&gate.join("continue"), b"");
    let raced = raced.wait_with_output().unwrap();
    assert!(!raced.status.success(), "{}", result(raced));
    assert_eq!(authority(), 0);
    write(&["DROP INDEX orders_total"]);
    // Operator manifests name the selection as `inspect` reports it.
    let inspected = cli.invoke(&[
        "inspect",
        "--target",
        target,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    let chosen = &inspected["data"]["selection"]["selection"];
    let named = json!({
        "project_id": chosen["project_id"], "physical_target_id": chosen["physical_target_id"],
        "scope_id": chosen["scope_id"], "graph_id": chosen["graph_id"],
    });
    let manifest = |target: &Value, sources: Value| {
        json!({"kind":"migra.external_history_manifest","format_revision":1,
            "target":target,"sources":sources})
    };
    let legacy = |state: &str| {
        json!([{"source_id":"legacy","source_type":"operator.sql","source_format_revision":1,
            "history":{"type":"entries","entries":[
                {"record_key":["0002"],"revision":["0002"],"state":state},
                {"record_key":["0001"],"revision":["0001"],"state":"applied","ordinal":"1",
                 "recorded_at":"2024-01-02T03:04:05Z",
                 "checksum":{"algorithm":"sha256","scope":"file_bytes","value":"00ff"}}]}}])
    };
    let snapshot = json!([{"source_id":"snapshot","source_type":"operator.checkpoint",
        "source_format_revision":2,"history":{"type":"checkpoint","heads":[["v3"]]}}]);
    let with_history = |id: &str, files: &[(&str, Value)]| {
        let mut names = vec![];
        for (name, document) in files {
            fs::write(cli.source.join(name), serde_json::to_vec(document).unwrap()).unwrap();
            names.push(*name);
        }
        write_plan_input(
            cli,
            &selection,
            json!({"type":"adopt_existing","history_manifests":names}),
            id,
        );
        cli.output(&["plan", "create", "--input", "plan.json"])
    };
    // The captured files are a local source snapshot, hence a partial effect;
    // the target itself is never written.
    let refused = |output: std::process::Output, exit: i32, code: &str| {
        assert_eq!(output.status.code(), Some(exit), "{}", result(output));
        let output = result(output);
        assert_eq!(output["effect_status"], "partial", "{output}");
        assert_eq!(output["diagnostics"][0]["code"], code, "{output}");
        assert_eq!(authority(), 0);
    };
    let mut elsewhere = named.clone();
    elsewhere["physical_target_id"] = json!("another-target");
    refused(
        with_history(
            "adopt-history-target",
            &[("history-a.json", manifest(&elsewhere, legacy("applied")))],
        ),
        2,
        "migra.adoption.history_input_invalid",
    );
    let mut unknown = manifest(&named, legacy("applied"));
    unknown["sources"][0]["note"] = json!("x");
    refused(
        with_history("adopt-history-field", &[("history-a.json", unknown)]),
        2,
        "migra.adoption.history_input_invalid",
    );
    for state in ["failed", "in_progress"] {
        refused(
            with_history(
                &format!("adopt-history-{state}"),
                &[("history-a.json", manifest(&named, legacy(state)))],
            ),
            4,
            "migra.adoption.history_incomplete",
        );
    }
    let mut dirty = snapshot.clone();
    dirty[0]["history"]["dirty"] = json!(true);
    refused(
        with_history(
            "adopt-history-dirty",
            &[("history-b.json", manifest(&named, dirty))],
        ),
        4,
        "migra.adoption.history_incomplete",
    );
    refused(
        with_history(
            "adopt-history-repeated",
            &[
                ("history-a.json", manifest(&named, legacy("applied"))),
                ("history-b.json", manifest(&named, legacy("rolled_back"))),
            ],
        ),
        2,
        "migra.adoption.history_input_invalid",
    );
    assert_eq!(authority(), 0);
    // An earlier tool's ledger in `main`, mapped by the operator. It leaves
    // the business schema and is fixed with its rows.
    write(&[
        "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, dirty INTEGER NOT NULL)",
        "INSERT INTO schema_migrations VALUES (3, 0)",
    ]);
    fs::write(
        cli.source.join("ledger-map.json"),
        serde_json::to_vec(&json!({
            "kind":"migra.external_history_table_map","format_revision":1,
            "source_id":"migrate","table":{"name":"schema_migrations"},
            "layout":"checkpoint","columns":{"key":["version"],"dirty":"dirty"}
        }))
        .unwrap(),
    )
    .unwrap();
    // SQLx 0.8.6 keeps `_sqlx_migrations` in `main`; its applied versions
    // are compared with the files by SHA-384 of their bytes.
    let sqlx_plan = |id: &str| {
        write_plan_input(
            cli,
            &selection,
            json!({"type":"adopt_existing","sqlx":{"migrations_dir":"sqlx"}}),
            id,
        );
        cli.output(&["plan", "create", "--input", "plan.json"])
    };
    if d1 {
        // The SQLx reader is registered for local SQLite files only.
        let unsupported = sqlx_plan("adopt-sqlx-d1");
        assert!(!unsupported.status.success(), "{}", result(unsupported));
        adopt_wrangler(cli, target, &selection, &business, &write, &authority);
    } else {
        // The Wrangler reader is registered for d1-rest-v2 only.
        write_plan_input(
            cli,
            &selection,
            json!({"type":"adopt_existing",
                "wrangler":{"config_path":"wrangler.jsonc","binding":"DB"}}),
            "adopt-wrangler-sqlite",
        );
        let unsupported = cli.output(&["plan", "create", "--input", "plan.json"]);
        assert!(!unsupported.status.success(), "{}", result(unsupported));
        assert_eq!(authority(), 0);
        use sha2::{Digest as _, Sha384};
        let files = [
            ("1_init.sql", "CREATE TABLE sqlx_a (id INTEGER);\n"),
            ("2_add.up.sql", "CREATE TABLE sqlx_b (id INTEGER);\r\n"),
            ("2_add.down.sql", "DROP TABLE sqlx_b;\n"),
            ("3_next.sql", "CREATE TABLE sqlx_c (id INTEGER);\n"),
        ];
        fs::create_dir_all(cli.source.join("sqlx/nested")).unwrap();
        for (name, text) in files {
            fs::write(cli.source.join("sqlx").join(name), text).unwrap();
        }
        // A link to a regular file inside the root is read at its target;
        // one that leaves the root is refused.
        #[cfg(unix)]
        {
            fs::create_dir_all(cli.source.join("shared")).unwrap();
            fs::write(cli.source.join("shared/0.sql"), "SELECT 0;\n").unwrap();
            std::os::unix::fs::symlink("../shared/0.sql", cli.source.join("sqlx/0_shared.sql"))
                .unwrap();
            std::os::unix::fs::symlink("../../outside.sql", cli.source.join("sqlx/9_out.sql"))
                .unwrap();
            let outside = sqlx_plan("adopt-sqlx-link");
            assert_eq!(outside.status.code(), Some(2), "{}", result(outside));
            assert!(result(outside).to_string().contains("versions/9"));
            fs::remove_file(cli.source.join("sqlx/9_out.sql")).unwrap();
            // A broken link inside the root is refused the same way.
            std::os::unix::fs::symlink("../shared/none.sql", cli.source.join("sqlx/8_gone.sql"))
                .unwrap();
            let broken = sqlx_plan("adopt-sqlx-broken-link");
            assert_eq!(broken.status.code(), Some(2), "{}", result(broken));
            assert!(result(broken).to_string().contains("versions/8"));
            fs::remove_file(cli.source.join("sqlx/8_gone.sql")).unwrap();
        }
        let hex = |text: &str| -> String {
            Sha384::digest(text.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        write(&[
            "CREATE TABLE _sqlx_migrations (version BIGINT PRIMARY KEY, description TEXT NOT NULL, installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, success BOOLEAN NOT NULL, checksum BLOB NOT NULL, execution_time BIGINT NOT NULL)",
            &format!(
                "INSERT INTO _sqlx_migrations VALUES (1, 'init', '2024-05-06 07:08:09', TRUE, X'{}', 1500), (2, 'add', '2024-05-06 07:09:00', TRUE, X'{}', -1)",
                hex(files[0].1),
                hex(files[1].1)
            ),
        ]);
        // Changed bytes of an applied file name its version.
        fs::write(
            cli.source.join("sqlx/2_add.up.sql"),
            "CREATE TABLE sqlx_b (id INTEGER);\n",
        )
        .unwrap();
        let changed = sqlx_plan("adopt-sqlx-changed");
        assert_eq!(changed.status.code(), Some(2), "{}", result(changed));
        let changed = result(changed);
        assert_eq!(
            changed["diagnostics"][0]["code"],
            "migra.adoption.history_input_invalid"
        );
        assert!(changed.to_string().contains("versions/2"), "{changed}");
        fs::write(cli.source.join("sqlx/2_add.up.sql"), files[1].1).unwrap();
        // A version SQLx marks unsuccessful holds the plan.
        write(&["UPDATE _sqlx_migrations SET success = FALSE WHERE version = 2"]);
        let dirty = sqlx_plan("adopt-sqlx-dirty");
        assert_eq!(dirty.status.code(), Some(4), "{}", result(dirty));
        assert_eq!(
            result(dirty)["diagnostics"][0]["code"],
            "migra.adoption.history_incomplete"
        );
        write(&["UPDATE _sqlx_migrations SET success = TRUE WHERE version = 2"]);
        // A missing applied file is refused.
        fs::rename(
            cli.source.join("sqlx/1_init.sql"),
            cli.source.join("sqlx-1_init.sql"),
        )
        .unwrap();
        let missing = sqlx_plan("adopt-sqlx-missing");
        assert_eq!(missing.status.code(), Some(2), "{}", result(missing));
        fs::rename(
            cli.source.join("sqlx-1_init.sql"),
            cli.source.join("sqlx/1_init.sql"),
        )
        .unwrap();
        assert_eq!(authority(), 0);
    }
    // A lost reply is recovered from the original receipt.
    fs::write(
        cli.source.join("history-a.json"),
        serde_json::to_vec(&manifest(&named, legacy("rolled_back"))).unwrap(),
    )
    .unwrap();
    fs::write(
        cli.source.join("history-b.json"),
        serde_json::to_vec(&manifest(&named, snapshot.clone())).unwrap(),
    )
    .unwrap();
    let mut intent = json!({"type":"adopt_existing",
        "history_manifests":["history-a.json","history-b.json"],
        "history_table_maps":["ledger-map.json"]});
    if !d1 {
        intent["sqlx"] = json!({"migrations_dir":"sqlx"});
    }
    // Sources after the SQLx ledger, which comes first when read.
    let o = usize::from(!d1);
    write_plan_input(cli, &selection, intent, "adopt-plan-again");
    let planned = cli.output(&["plan", "create", "--input", "plan.json"]);
    assert!(planned.status.success(), "{}", result(planned));
    // Later edits of the files never reach the fixed plan.
    fs::write(cli.source.join("history-a.json"), b"{}").unwrap();
    let plan_id = result(planned)["data"]["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The fixed ledger rows and definition are compared again inside the
    // bootstrap transaction.
    for (change, undo) in [
        (
            "UPDATE schema_migrations SET version = 4",
            "UPDATE schema_migrations SET version = 3",
        ),
        (
            "CREATE INDEX schema_migrations_dirty ON schema_migrations(dirty)",
            "DROP INDEX schema_migrations_dirty",
        ),
    ] {
        write(&[change]);
        let request = format!("adopt-ledger-drift:{}", change.len());
        let drifted = apply(cli, &plan_id, &request, None).output().unwrap();
        assert!(!drifted.status.success(), "{}", result(drifted));
        assert_eq!(authority(), 0);
        write(&[undo]);
    }
    let gate = cli.source.join("adopt-reply-gate");
    private_dir(&gate);
    let lost = await_gate(
        apply(cli, &plan_id, "adopt-apply", Some("drop-reply")),
        &gate,
    );
    private_file(&gate.join("continue"), b"");
    let uncertain = result(lost.wait_with_output().unwrap());
    assert_eq!(uncertain["data"]["run"]["status"], "unknown", "{uncertain}");
    let run = uncertain["data"]["run"]["id"].as_str().unwrap();
    let created = cli.invoke(&["run", "reconcile", run]);
    assert_eq!(created["data"]["run"]["status"], "succeeded", "{created}");
    let replayed = cli.invoke(&["apply", "--plan", &plan_id, "--request-id", "adopt-apply"]);
    assert_eq!(
        replayed["data"]["receipt_ref"],
        created["data"]["receipt_ref"]
    );
    let shown = cli.invoke(&["plan", "show", &plan_id]);
    let evidence = shown["data"]["adoption"]["evidence_ref"].clone();
    let history = &shown["data"]["external_history"];
    assert_eq!(history["format_revision"], 1, "{shown}");
    assert_eq!(history["schema_state"], "current");
    let sources = history["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 3 + o, "{history}");
    if !d1 {
        // Two applied versions and one forward file not yet applied.
        assert_eq!(sources[0]["source_id"], "sqlx");
        assert_eq!(sources[0]["source_type"], "sqlx");
        assert_eq!(sources[0]["provenance"], "live_ledger");
        assert_eq!(sources[0]["layout"], "entries");
        // On Unix the linked version 0 is pending too.
        assert_eq!(
            sources[0]["entry_count"],
            if cfg!(unix) { "4" } else { "3" }
        );
        assert_eq!(sources[0]["checksum_matched"], true, "{history}");
        assert_eq!(sources[0]["table"], json!({"table":"_sqlx_migrations"}));
    }
    // Readers and table maps come before manifests.
    assert_eq!(sources[o]["source_id"], "migrate");
    assert_eq!(sources[o]["source_type"], "mapped.table");
    assert_eq!(sources[o]["provenance"], "live_ledger");
    assert_eq!(sources[o]["layout"], "checkpoint");
    assert_eq!(sources[o]["heads"], json!([["3"]]));
    assert_eq!(sources[o]["table"], json!({"table":"schema_migrations"}));
    assert_eq!(sources[o + 1]["source_id"], "legacy");
    assert_eq!(sources[o + 1]["provenance"], "operator_manifest");
    assert_eq!(sources[o + 1]["layout"], "entries");
    assert_eq!(sources[o + 1]["entry_count"], "2");
    assert_eq!(sources[o + 1]["state"], "archived");
    assert_eq!(sources[o + 2]["source_id"], "snapshot");
    assert_eq!(sources[o + 2]["source_format_revision"], 2);
    assert_eq!(sources[o + 2]["layout"], "checkpoint");
    assert_eq!(sources[o + 2]["heads"], json!([["v3"]]));
    assert_eq!(
        shown["data"]["adoption"]["sources"][o + 1]["normalized_ref"],
        sources[o + 1]["evidence_ref"]
    );
    let status = cli.invoke(&[
        "status",
        "--live",
        "--target",
        target,
        "--scope",
        "fixture-scope",
        "--graph",
        "fixture-graph",
    ]);
    assert_eq!(status["data"]["items"][0]["authority_state"], "initialized");
    assert_eq!(status["data"]["items"][0]["adoption_ref"], evidence);
    let live = &status["data"]["items"][0]["external_history"];
    assert_eq!(live["schema_state"], "current", "{status}");
    assert_eq!(live["sources"][o + 1]["state"], "archived");
    assert_eq!(live["sources"][o + 2]["heads"], json!([["v3"]]));
    if !d1 {
        assert_eq!(live["sources"][0]["state"], "current", "{status}");
    }
    // A business schema change after adoption is reported as drift.
    let schema_state = || {
        cli.invoke(&[
            "status",
            "--live",
            "--target",
            target,
            "--scope",
            "fixture-scope",
            "--graph",
            "fixture-graph",
        ])["data"]["items"][0]["external_history"]["schema_state"]
            .clone()
    };
    write(&["CREATE INDEX orders_total ON orders(total)"]);
    assert_eq!(schema_state(), "drift");
    write(&["DROP INDEX orders_total"]);
    assert_eq!(schema_state(), "current");
    // The adopted ledger is outside the business schema.
    write(&["CREATE INDEX schema_migrations_dirty ON schema_migrations(dirty)"]);
    assert_eq!(schema_state(), "current");
    write(&["DROP INDEX schema_migrations_dirty"]);
    // Its rows are read again: only added rows are an external advance.
    let ledger_state = || {
        cli.invoke(&[
            "status",
            "--live",
            "--target",
            target,
            "--scope",
            "fixture-scope",
            "--graph",
            "fixture-graph",
        ])["data"]["items"][0]["external_history"]["sources"][o]["state"]
            .clone()
    };
    assert_eq!(ledger_state(), "current");
    write(&["INSERT INTO schema_migrations VALUES (5, 0)"]);
    assert_eq!(ledger_state(), "external_advance");
    write(&["UPDATE schema_migrations SET dirty = 1 WHERE version = 3"]);
    assert_eq!(ledger_state(), "ledger_drift");
    write(&[
        "UPDATE schema_migrations SET dirty = 0 WHERE version = 3",
        "DELETE FROM schema_migrations WHERE version = 5",
    ]);
    assert_eq!(ledger_state(), "current");
    // Only Migra metadata was written.
    assert_eq!(authority(), 5);
    assert_eq!(rows(), 2);
    let again = plan("adopt-again");
    assert_eq!(again.status.code(), Some(4));
    assert_eq!(result(again)["effect_status"], "none");
    // A forward operation never writes to the adopted ledger.
    fs::write(cli.source.join("change.toml"), CHANGE).unwrap();
    fs::write(
        cli.source.join("payload.json"),
        serde_json::to_vec(&json!({"kind":"create_index","table":"Schema_Migrations",
            "index":"ledger_dirty","columns":["dirty"]}))
        .unwrap(),
    )
    .unwrap();
    let draft = cli.invoke(&[
        "change",
        "new",
        "--name",
        "Ledger write",
        "--source-file",
        "change.toml",
    ]);
    let draft = draft["data"]["resource"]["id"].as_str().unwrap();
    let shown = cli.invoke(&["change", "show", draft]);
    let built = cli.invoke(&[
        "change",
        "build",
        draft,
        "--if-revision",
        shown["data"]["revision"].as_str().unwrap(),
    ]);
    write_plan_input(
        cli,
        &selection,
        json!({"type":"forward","to":{"type":"exact","artifact":built["data"]["candidate"]}}),
        "ledger-forward",
    );
    let protected = cli.output(&["plan", "create", "--input", "plan.json"]);
    assert_eq!(protected.status.code(), Some(4), "{}", result(protected));
    // A typed change continues from the adopted baseline.
    fs::write(
        cli.source.join("payload.json"),
        serde_json::to_vec(&json!({"kind":"create_index","table":"orders",
            "index":"orders_total","columns":["total"]}))
        .unwrap(),
    )
    .unwrap();
    let state = cli.invoke(&["change", "show", draft]);
    let built = cli.invoke(&[
        "change",
        "build",
        draft,
        "--if-revision",
        state["data"]["revision"].as_str().unwrap(),
    ]);
    write_plan_input(
        cli,
        &selection,
        json!({"type":"forward","to":{"type":"exact","artifact":built["data"]["candidate"]}}),
        "adopted-forward",
    );
    let forward = cli.invoke(&["plan", "create", "--input", "plan.json"]);
    let forward = forward["data"]["plan"]["id"].as_str().unwrap().to_owned();
    let applied = cli.invoke(&[
        "apply",
        "--plan",
        &forward,
        "--request-id",
        "adopted-forward-apply",
    ]);
    assert_eq!(applied["data"]["run"]["status"], "succeeded", "{applied}");
    assert_eq!(
        count("SELECT count(*) AS n FROM main.sqlite_schema WHERE name = 'orders_total'"),
        1
    );
    assert_eq!(rows(), 2);
    observe_ledger(database, d1);
}

/// Raw ledger reads and their comparison guard on the same journal mode.
fn observe_ledger(database: &dyn Transport, d1: bool) {
    use migra_sqlite_schema::{
        Failure,
        ledger::{self, Cell, Refusal, Scalar},
    };
    let timeout = RAW;
    let write = |sql: &str| {
        database
            .query(&[Statement::sql(sql)], true, timeout)
            .unwrap();
    };
    write("CREATE TABLE history (id INTEGER, name TEXT COLLATE NOCASE, checksum BLOB)");
    write("INSERT INTO history VALUES (2, 'second.sql', NULL), (1, 'First.sql', x'00ff')");
    let spec = ledger::Spec {
        table: "history".into(),
        columns: vec![
            ("id".into(), Scalar::Integer),
            ("name".into(), Scalar::Text),
            ("checksum".into(), Scalar::Blob),
        ],
        key: vec!["id".into()],
        sequence: false,
    };
    let observe = || {
        let definition = database
            .query(&ledger::definition(&spec), false, timeout)
            .unwrap();
        let definition = ledger::admit(&spec, definition)?;
        let mut rows = database
            .query(&[ledger::rows(&spec)], false, timeout)
            .unwrap();
        ledger::read(&spec, definition, rows.pop().unwrap())
    };
    let observed = observe().unwrap();
    let text = |value: &str| Cell::Text(value.into());
    assert_eq!(
        observed.rows,
        [
            vec![
                Cell::Integer("1".into()),
                text("First.sql"),
                Cell::Blob("00ff".into())
            ],
            vec![Cell::Integer("2".into()), text("second.sql"), Cell::Null],
        ]
    );
    let guard_on = |spec: &ledger::Spec, canonical: &[String]| {
        let (condition, params) = ledger::unchanged(spec, canonical).unwrap();
        database.query(
            &[
                Statement::new(
                    format!("INSERT INTO _migra_guard (id) VALUES (CASE WHEN {condition} THEN 1 ELSE 0 END)"),
                    params,
                ),
                Statement::sql("DELETE FROM _migra_guard"),
            ],
            true,
            timeout,
        )
    };
    let guard = |canonical: &[String]| guard_on(&spec, canonical);
    assert!(guard(&observed.canonical).is_ok());
    // Equal under NOCASE, different bytes.
    write("UPDATE history SET name = 'first.sql' WHERE id = 1");
    assert_eq!(guard(&observed.canonical).unwrap_err(), Failure::RolledBack);
    write("INSERT INTO history VALUES (2, 'again.sql', NULL)");
    assert_eq!(observe().unwrap_err(), Refusal::DuplicateKey);
    write("DELETE FROM history WHERE name = 'again.sql'");
    write("INSERT INTO history VALUES (NULL, 'null.sql', NULL)");
    assert_eq!(observe().unwrap_err(), Refusal::NullKey);
    write("UPDATE history SET id = 'x3' WHERE id IS NULL");
    assert_eq!(observe().unwrap_err(), Refusal::ColumnType);

    // The full 10,000-row history is read in one response, and its guard is
    // split into several bound values that still compare every row. On D1
    // this writes 10,000 rows of the daily quota, so it and the oversized
    // request check below run there only when asked; the local SQLite runs
    // check the same bounds every time.
    if d1 && std::env::var_os("MIGRA_ATOMIC_D1_BULK").is_none() {
        return;
    }
    write("CREATE TABLE bulk (id INTEGER PRIMARY KEY, name TEXT)");
    write(&format!(
        "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < 10000) INSERT INTO bulk SELECT i, '{}' || i FROM k",
        "n".repeat(80)
    ));
    let bulk = ledger::Spec {
        table: "bulk".into(),
        columns: vec![
            ("id".into(), Scalar::Integer),
            ("name".into(), Scalar::Text),
        ],
        key: vec!["id".into()],
        sequence: false,
    };
    let observe_bulk = || {
        let definition = database
            .query(&ledger::definition(&bulk), false, timeout)
            .unwrap();
        let definition = ledger::admit(&bulk, definition)?;
        let mut rows = database
            .query(&[ledger::rows(&bulk)], false, timeout)
            .unwrap();
        ledger::read(&bulk, definition, rows.pop().unwrap())
    };
    let observed = observe_bulk().unwrap();
    assert_eq!(observed.rows.len(), ledger::MAX_ROWS);
    assert!(
        ledger::unchanged(&bulk, &observed.canonical)
            .unwrap()
            .1
            .len()
            >= 2
    );
    assert!(guard_on(&bulk, &observed.canonical).is_ok());
    write("UPDATE bulk SET name = 'changed' WHERE id = 9999");
    assert_eq!(
        guard_on(&bulk, &observed.canonical).unwrap_err(),
        Failure::RolledBack
    );
    write("INSERT INTO bulk VALUES (10001, 'over')");
    assert_eq!(observe_bulk().unwrap_err(), Refusal::Truncated);
    // A guard larger than one REST request is refused before it is sent.
    let oversized = vec!["r".repeat(1000); 2500];
    let (condition, params) = ledger::unchanged(&bulk, &oversized).unwrap();
    assert!(
        params
            .iter()
            .all(|value| value.len() <= migra_sqlite_schema::MAX_VALUE_BYTES)
    );
    if d1 {
        assert_eq!(
            database
                .query(&[Statement::new(condition, params)], true, timeout)
                .unwrap_err(),
            Failure::Limit
        );
    }
}

/// D1 refuses pragma table functions over catalog columns and TEMP objects,
/// so observation binds names as JSON and keeps everything in `main`.
fn d1_restrictions(database: &dyn Transport) {
    let timeout = RAW;
    // A name D1 keeps for itself fails the whole query, whether or not there is
    // such a table, so the catalog asks only for names it has filtered.
    assert!(
        database
            .query(
                &[Statement::sql(
                    "SELECT name FROM pragma_table_xinfo('_cf_METADATA')",
                )],
                false,
                timeout,
            )
            .is_err()
    );
    let columns = database
        .query(
            &[Statement::new(
                "SELECT j.value AS t, c.name AS c FROM json_each(?) AS j, pragma_table_xinfo(j.value) AS c",
                vec![r#"["customers"]"#.into()],
            )],
            false,
            timeout,
        )
        .unwrap();
    assert_eq!(columns[0].len(), 2);
    assert!(
        database
            .query(
                &[Statement::sql("CREATE TEMP TABLE probe (x)")],
                true,
                timeout
            )
            .is_err()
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
