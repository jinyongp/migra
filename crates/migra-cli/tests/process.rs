//! Actual process/native-file journeys. Intentionally reserved for the final
//! integration batch; library tests cover the cheaper schema/format matrix.
#![cfg(target_os = "linux")]
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Project(PathBuf);
impl Project {
    fn new() -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("migra-cli-{}-{unique}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

#[cfg(feature = "native-local")]
#[path = "process/checkouts.rs"]
mod checkouts;
#[cfg(all(feature = "native-local", target_arch = "x86_64"))]
#[path = "process/runtime_pin_fixture.rs"]
mod runtime_pin_fixture;
#[cfg(feature = "native-local")]
#[path = "process/waivers.rs"]
mod waivers;
impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(directory: &Path, arguments: &[&str]) -> Output {
    run_with_home(directory, arguments, None)
}
fn run_with_home(directory: &Path, arguments: &[&str], home: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_migra"));
    command
        .current_dir(directory)
        .args(arguments)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(home) = home {
        command.env("HOME", home);
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(if home.is_some() { 90 } else { 10 });
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("migra process exceeded its test deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

#[test]
fn help_uses_task_order_and_colors_only_when_requested_for_a_pipe() {
    let fixture = Project::new();
    let plain = run(&fixture.0, &[]);
    let explicit = run(&fixture.0, &["--help"]);
    assert!(plain.status.success() && explicit.status.success());
    assert!(plain.stderr.is_empty() && explicit.stderr.is_empty());
    assert_eq!(plain.stdout, explicit.stdout);
    let text = std::str::from_utf8(&plain.stdout).unwrap();
    let names: Vec<_> = text
        .split("\nMigration workflow\n")
        .nth(1)
        .unwrap()
        .lines()
        .take_while(|line| !line.is_empty())
        .map(|line| line.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(names, ["change", "plan", "apply", "verify", "run"]);
    assert!(!text.contains(['\t', '\x1b']));

    let colored = run(&fixture.0, &["plan", "--help", "--color", "always"]);
    assert!(colored.status.success() && colored.stderr.is_empty());
    let styled = std::str::from_utf8(&colored.stdout).unwrap();
    assert!(styled.contains("\x1b[1mCommands\x1b[0m"));
    assert!(styled.contains("\x1b[36mcreate\x1b[0m"));
    let group = run(&fixture.0, &["plan", "--help", "--color", "never"]);
    assert!(group.status.success() && group.stderr.is_empty());
    let group = std::str::from_utf8(&group.stdout).unwrap();
    assert_eq!(
        styled
            .replace("\x1b[1m", "")
            .replace("\x1b[36m", "")
            .replace("\x1b[0m", ""),
        group
    );
    let unexpected_child = run(&fixture.0, &["plan", "--help", "create"]);
    assert_eq!(unexpected_child.status.code(), Some(2));

    let json = Command::new(env!("CARGO_BIN_EXE_migra"))
        .current_dir(&fixture.0)
        .args(["--help", "--output", "json", "--color", "always"])
        .output()
        .unwrap();
    assert!(json.status.success() && json.stderr.is_empty());
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(json["data"]["text"], text);
    assert!(
        json["data"]["specs"]
            .as_array()
            .is_some_and(|specs| !specs.is_empty())
    );
}

#[cfg(feature = "native-local")]
#[test]
fn plan_show_refuses_missing_plan_in_initialized_project() {
    let fixture = Project::new();
    let source = fixture.0.join("checkout");
    let home = fixture.0.join("home");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&home).unwrap();
    let init = run_with_home(&source, &["init", "--output", "json"], Some(&home));
    assert_eq!(init.status.code(), Some(0), "{:?}", init);
    let output = run_with_home(
        &source,
        &["plan", "show", "missing-plan", "--output", "json"],
        Some(&home),
    );
    let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_ne!(output.status.code(), Some(0), "{view}");
    assert_eq!(view["effect_status"], "none", "{view}");
    assert_eq!(
        view["diagnostics"][0]["code"], "migra.observation.unavailable",
        "{view}"
    );
    assert!(view["data"].is_null(), "{view}");
}

#[cfg(feature = "native-local")]
#[test]
fn test_suite_queries_report_only_declared_cases() {
    let fixture = Project::new();
    let source = fixture.0.join("checkout");
    let home = fixture.0.join("home");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&home).unwrap();
    let suite = include_str!("../../migra-authoring/fixtures/labels.migra-test.toml");
    fs::write(source.join("suite.toml"), suite).unwrap();
    let run = |args: &[&str]| run_with_home(&source, args, Some(&home));
    assert!(run(&["init"]).status.success());
    let query = |args: &[&str], code| {
        let output = run(args);
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let list = query(
        &["test", "list", "--suite", "suite.toml", "--output", "json"],
        0,
    );
    assert_eq!(list["effect_status"], "none");
    assert_eq!(list["data"]["cases"].as_array().unwrap().len(), 2);
    let show = query(
        &[
            "test",
            "show",
            "--suite",
            "suite.toml",
            "--case-id",
            "exact-expected-conflict",
            "--output",
            "json",
        ],
        0,
    );
    assert_eq!(show["data"]["suite_ref"], list["data"]["suite_ref"]);
    assert_eq!(show["data"]["case"], list["data"]["cases"][1]);
    assert_eq!(
        show["data"]["case"]["assertions"][0],
        "Migration exits 4 with migra.conflict.stale_revision"
    );
    assert_eq!(
        fs::read_to_string(source.join("suite.toml")).unwrap(),
        suite
    );
}

#[cfg(feature = "native-local")]
#[test]
fn draft_split_retains_its_original_partition_and_rejects_reordered_operations() {
    let fixture = Project::new();
    let source = fixture.0.join("checkout");
    let home = fixture.0.join("home");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&home).unwrap();
    let invoke = |args: &[&str], expected| {
        let mut args = args.to_vec();
        args.extend(["--output", "json"]);
        let output = run_with_home(&source, &args, Some(&home));
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    invoke(&["init"], 0);
    let header = |id| {
        format!(
            "kind = \"migra.change\"\ndsl_version = 1\nchange_id = \"{id}\"\nresources = [{{name = \"database\", kind = \"sql_database\"}}]\ninputs = []\nobligations = []\n"
        )
    };
    let step = |id, file| {
        format!(
            r#"
[[steps]]
kind = "invoke"
id = "{id}"
needs = []
[steps.operation]
type = "postgresql.schema.transactional"
version = 1
resource = "database"
effects = []
transaction = "required"
completion = "effect_receipt"
recovery = {{ strategy = "transaction_receipt", receipt_schema = "migra.plan_run_receipt" }}
payload = {{ file = "{file}", bindings = {{}} }}
"#
        )
    };
    let first = step("create_a", "a.json");
    let second = step("create_b", "b.json");
    let original = format!("{}{first}{second}", header("whole"));
    fs::write(source.join("whole.toml"), &original).unwrap();
    fs::write(
        source.join("a.toml"),
        format!("{}{first}", header("part_a")),
    )
    .unwrap();
    fs::write(
        source.join("b.toml"),
        format!("{}{second}", header("part_b")),
    )
    .unwrap();
    for table in ["a", "b"] {
        fs::write(
            source.join(format!("{table}.json")),
            serde_json::to_vec(&serde_json::json!({
                "kind":"create_table", "table": {"schema":"public", "name":table},
                "columns":[{"name":"id", "scalar":"int64", "nullable":false}],
            }))
            .unwrap(),
        )
        .unwrap();
    }
    let parent = invoke(
        &[
            "change",
            "new",
            "--name",
            "Whole",
            "--source-file",
            "whole.toml",
        ],
        0,
    );
    let parent = &parent["data"]["resource"];
    let parent_id = parent["id"].as_str().unwrap();
    let split_file = source.join("split.json");
    let put = |first: &str, second: &str, request: &str| {
        fs::write(
            &split_file,
            serde_json::to_vec(&serde_json::json!({
                "api_version":1, "command":["change", "split"], "request_id":request,
                "body":{"draft":parent_id,"if_revision":parent["revision"],"parts":[
                    {"name":"First","source_file":first}, {"name":"Second","source_file":second}
                ]},
            }))
            .unwrap(),
        )
        .unwrap()
    };
    let split = ["change", "split", "--input", "split.json"];
    put("b.toml", "a.toml", "draft-split-reversed");
    invoke(&split, 4);
    assert_eq!(invoke(&["change", "show", parent_id], 0)["data"], *parent);
    put("a.toml", "b.toml", "draft-split-request");
    let selected = invoke(&split, 0);
    let drafts = selected["data"]["drafts"].as_array().unwrap();
    assert_eq!(drafts.len(), 2);
    for draft in drafts {
        assert_eq!(
            &invoke(&["change", "show", draft["id"].as_str().unwrap()], 0)["data"],
            draft
        );
    }
    assert!(
        !run_with_home(&source, &["change", "show", parent_id], Some(&home))
            .status
            .success()
    );
    assert_eq!(
        fs::read_to_string(source.join("whole.toml")).unwrap(),
        original
    );
    fs::write(
        source.join("a.toml"),
        format!("# later edit\n{}{first}", header("part_a")),
    )
    .unwrap();
    assert_eq!(invoke(&split, 0)["data"], selected["data"]);
    assert_eq!(
        invoke(&["request", "show", "draft-split-request"], 0)["data"]["disposition"],
        "committed"
    );
}

#[cfg(feature = "native-local")]
#[test]
fn plan_create_refuses_an_unregistered_target_before_any_effect() {
    let fixture = Project::new();
    let source = fixture.0.join("checkout");
    let home = fixture.0.join("home");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&home).unwrap();
    let init = run_with_home(&source, &["init", "--output", "json"], Some(&home));
    assert_eq!(init.status.code(), Some(0), "{:?}", init);
    let output = run_with_home(
        &source,
        &[
            "plan",
            "create",
            "--target",
            "unregistered",
            "--scope",
            "public",
            "--graph",
            "ledger",
            "--request-id",
            "first-plan-rejected",
            "--output",
            "json",
        ],
        Some(&home),
    );
    let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_ne!(output.status.code(), Some(0), "{view}");
    assert_eq!(view["request_id"], "first-plan-rejected", "{view}");
    assert_eq!(view["effect_status"], "none", "{view}");
    assert_eq!(
        view["diagnostics"][0]["code"], "migra.observation.unavailable",
        "{view}"
    );
    assert!(view["data"].is_null(), "{view}");
}

#[cfg(feature = "native-local")]
#[test]
fn apply_and_run_show_refuse_missing_originals_without_dispatching() {
    let fixture = Project::new();
    let source = fixture.0.join("checkout");
    let home = fixture.0.join("home");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&home).unwrap();
    let init = run_with_home(&source, &["init", "--output", "json"], Some(&home));
    assert_eq!(init.status.code(), Some(0), "{:?}", init);
    let apply = run_with_home(
        &source,
        &[
            "apply",
            "--plan",
            "absent-plan",
            "--request-id",
            "should-not-execute",
            "--output",
            "json",
        ],
        Some(&home),
    );
    let view: serde_json::Value = serde_json::from_slice(&apply.stdout).unwrap();
    assert_ne!(apply.status.code(), Some(0), "{view}");
    assert_eq!(view["request_id"], "should-not-execute", "{view}");
    assert_eq!(view["effect_status"], "none", "{view}");
    assert_eq!(
        view["diagnostics"][0]["code"], "migra.observation.unavailable",
        "{view}"
    );
    let request = run_with_home(
        &source,
        &["request", "show", "should-not-execute", "--output", "json"],
        Some(&home),
    );
    assert_ne!(request.status.code(), Some(0));
    let shown = run_with_home(
        &source,
        &["run", "show", "absent-run", "--output", "json"],
        Some(&home),
    );
    let view: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_ne!(shown.status.code(), Some(0), "{view}");
    assert_eq!(view["effect_status"], "none", "{view}");
    assert_eq!(
        view["diagnostics"][0]["code"], "migra.observation.unavailable",
        "{view}"
    );
}

#[cfg(feature = "native-local")]
#[test]
fn init_process_creates_project_and_restores_original_after_user_edit() {
    let fixture = Project::new();
    let source = fixture.0.join("checkout");
    let home = fixture.0.join("home");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&home).unwrap();
    let first = run_with_home(&source, &["init", "--output", "json"], Some(&home));
    assert_eq!(
        first.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let original: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert!(original["request_id"].as_str().is_some());
    assert_eq!(original["data"]["execution_eligible"], false);
    assert_eq!(
        original["data"]["missing_pins"],
        serde_json::json!(["cli.release"])
    );
    assert!(source.join("migra.toml").is_file());
    assert!(source.join("migra.lock.json").is_file());
    assert!(home.join(".migra/runtime.sqlite").is_file());
    let lock_file = source.join("migra.lock.json");
    let lock_bytes = fs::read(&lock_file).unwrap();
    let locked = run_with_home(
        &source,
        &["lock", "check", "--cli", "--output", "json"],
        Some(&home),
    );
    let gate: serde_json::Value = serde_json::from_slice(&locked.stdout).unwrap_or_else(|_| {
        panic!(
            "{}\n{}",
            String::from_utf8_lossy(&locked.stdout),
            String::from_utf8_lossy(&locked.stderr)
        )
    });
    assert_eq!(locked.status.code(), Some(5), "{gate}");
    assert_eq!(gate["condition_status"], "unsatisfied");
    assert_eq!(gate["effect_status"], "none");
    assert_eq!(gate["data"]["gate"]["checks"][0]["status"], "satisfied");
    assert_eq!(gate["data"]["gate"]["checks"][1]["status"], "unsatisfied");
    assert!(gate["data"]["required_cli"].is_null());
    assert!(
        gate["data"]["actual_cli"]["executable_digest"]
            .as_str()
            .is_some()
    );
    assert_eq!(fs::read(&lock_file).unwrap(), lock_bytes);

    let wrong_revision = run_with_home(
        &source,
        &[
            "lock",
            "update",
            "--cli",
            "1.2.3",
            "--if-revision",
            "older-lock",
            "--output",
            "json",
        ],
        Some(&home),
    );
    let reply: serde_json::Value = serde_json::from_slice(&wrong_revision.stdout).unwrap();
    assert_eq!(wrong_revision.status.code(), Some(4), "{reply}");
    assert_eq!(reply["effect_status"], "none");
    assert_eq!(
        reply["diagnostics"][0]["code"],
        "migra.storage.transition_conflict"
    );
    assert_eq!(
        reply["diagnostics"][0]["message"],
        "The request conflicts with the current state (lock.expected-revision)."
    );

    let unavailable = run_with_home(
        &source,
        &[
            "lock",
            "update",
            "--cli",
            "1.2.3",
            "--if-revision",
            gate["data"]["lock_revision"].as_str().unwrap(),
            "--output",
            "json",
        ],
        Some(&home),
    );
    let reply: serde_json::Value = serde_json::from_slice(&unavailable.stdout).unwrap();
    assert_ne!(unavailable.status.code(), Some(0), "{reply}");
    assert_eq!(reply["effect_status"], "none");
    assert_eq!(
        reply["diagnostics"][0]["code"],
        "migra.observation.unavailable"
    );
    assert!(!home.join(".migra/release-pins").exists());
    assert_eq!(fs::read(&lock_file).unwrap(), lock_bytes);

    let mut edited = lock_bytes.clone();
    edited.push(b'\n');
    fs::write(&lock_file, &edited).unwrap();
    let changed = run_with_home(&source, &["lock", "check", "--output", "json"], Some(&home));
    let changed_result: serde_json::Value = serde_json::from_slice(&changed.stdout).unwrap();
    assert_eq!(changed.status.code(), Some(5), "{changed_result}");
    assert_eq!(
        changed_result["data"]["gate"]["checks"][0]["status"],
        "unsatisfied"
    );
    assert_eq!(
        changed_result["data"]["lock_revision"],
        gate["data"]["lock_revision"]
    );
    assert_eq!(fs::read(&lock_file).unwrap(), edited);
    fs::write(&lock_file, lock_bytes).unwrap();
    fs::write(source.join("migra.toml"), "# user edit after init\n").unwrap();
    let again = run_with_home(&source, &["init", "--output", "json"], Some(&home));
    assert_eq!(
        again.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    let replay: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(replay["request_id"], original["request_id"]);
    assert_eq!(replay["data"]["project_id"], original["data"]["project_id"]);
    assert_eq!(
        replay["data"]["config_revision"],
        original["data"]["config_revision"]
    );
    assert_eq!(
        fs::read_to_string(source.join("migra.toml")).unwrap(),
        "# user edit after init\n"
    );
    assert!(
        replay["data"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .all(|file| file["created"] == false)
    );
}

#[cfg(feature = "native-local")]
#[test]
fn init_missing_source_does_not_create_state_or_claim_unknown_effects() {
    let fixture = Project::new();
    let home = fixture.0.join("home");
    fs::create_dir(&home).unwrap();
    let output = run_with_home(
        &fixture.0,
        &["init", "--directory", "absent", "--output", "json"],
        Some(&home),
    );
    assert_ne!(output.status.code(), Some(0));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["effect_status"], "none");
    assert!(!home.join(".migra").exists());
    assert!(!fixture.0.join("absent").exists());
}

#[cfg(feature = "native-local")]
#[test]
fn init_replaces_only_an_explicit_original_before_source_binding() {
    let fixture = Project::new();
    let home = fixture.0.join("home");
    let first = fixture.0.join("first");
    let second = fixture.0.join("second");
    for path in [&home, &first, &second] {
        fs::create_dir(path).unwrap();
    }
    let created = run_with_home(
        &first,
        &[
            "init",
            "--project-id",
            "shared-project",
            "--request-id",
            "first-request",
            "--output",
            "json",
        ],
        Some(&home),
    );
    assert_eq!(created.status.code(), Some(0));
    let collision = run_with_home(
        &second,
        &[
            "init",
            "--project-id",
            "shared-project",
            "--request-id",
            "second-request",
            "--output",
            "json",
        ],
        Some(&home),
    );
    assert_ne!(collision.status.code(), Some(0));
    assert!(!second.join("migra.toml").exists());
    let failure: serde_json::Value = serde_json::from_slice(&collision.stdout).unwrap();
    let revision = failure["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|diagnostic| diagnostic["facts"]["request"]["observed_revision"].as_str())
        .expect("actual original reservation revision");
    let recovered = run_with_home(
        &second,
        &[
            "init",
            "--project-id",
            "replacement-project",
            "--request-id",
            "replacement-request",
            "--replace-request-id",
            "second-request",
            "--if-revision",
            revision,
            "--output",
            "json",
        ],
        Some(&home),
    );
    assert_eq!(
        recovered.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&recovered.stdout)
    );
    let result: serde_json::Value = serde_json::from_slice(&recovered.stdout).unwrap();
    assert_eq!(result["data"]["project_id"], "replacement-project");
    let historical = run_with_home(
        &second,
        &["request", "show", "second-request", "--output", "json"],
        Some(&home),
    );
    assert_eq!(historical.status.code(), Some(0));
    let historical: serde_json::Value = serde_json::from_slice(&historical.stdout).unwrap();
    assert_eq!(historical["data"]["request_id"], "second-request");
    assert_eq!(historical["data"]["disposition"], "accepted");
    assert!(historical["data"]["receipt_ref"].is_null());
    assert!(
        historical["data"]["resource_refs"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("current-request:replacement-request"))
    );
    let original_config = fs::read(first.join("migra.toml")).unwrap();
    let refusal = run_with_home(
        &first,
        &[
            "init",
            "--project-id",
            "forbidden-replacement",
            "--request-id",
            "after-source-request",
            "--replace-request-id",
            "first-request",
            "--if-revision",
            revision,
            "--output",
            "json",
        ],
        Some(&home),
    );
    assert_ne!(refusal.status.code(), Some(0));
    assert_eq!(fs::read(first.join("migra.toml")).unwrap(), original_config);
}

#[cfg(feature = "native-local")]
#[test]
fn invalid_replacement_selectors_fail_before_state_creation() {
    let fixture = Project::new();
    let home = fixture.0.join("home");
    let source = fixture.0.join("source");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&source).unwrap();
    for arguments in [
        vec!["init", "--replace-request-id", "old", "--output", "json"],
        vec![
            "init",
            "--replace-request-id",
            "old",
            "--if-revision",
            "revision",
            "--output",
            "json",
        ],
        vec![
            "init",
            "--replace-request-id",
            "old",
            "--if-revision",
            "revision",
            "--request-id",
            "old",
            "--output",
            "json",
        ],
        vec![
            "init",
            "--if-revision",
            "revision",
            "--request-id",
            "new",
            "--output",
            "json",
        ],
    ] {
        let output = run_with_home(&source, &arguments, Some(&home));
        assert_eq!(output.status.code(), Some(2));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["effect_status"], "none");
        assert!(!result["diagnostics"].as_array().unwrap().is_empty());
        assert!(!home.join(".migra").exists());
        assert_eq!(fs::read_dir(&source).unwrap().count(), 0);
    }
}

#[cfg(feature = "native-local")]
#[test]
fn request_show_reads_original_after_edits_and_never_bootstraps_a_missing_store() {
    let fixture = Project::new();
    let home = fixture.0.join("home");
    let source = fixture.0.join("source");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&source).unwrap();
    let absent = run_with_home(
        &source,
        &["request", "show", "original-request", "--output", "json"],
        Some(&home),
    );
    assert_ne!(absent.status.code(), Some(0));
    assert!(!home.join(".migra").exists());
    assert_eq!(fs::read_dir(&source).unwrap().count(), 0);
    let absent_write = run_with_home(
        &source,
        &[
            "env",
            "create",
            "arbitrary/고객",
            "--request-id",
            "missing-environment-owner",
            "--output",
            "json",
        ],
        Some(&home),
    );
    assert_ne!(absent_write.status.code(), Some(0));
    assert!(!home.join(".migra").exists());
    assert_eq!(fs::read_dir(&source).unwrap().count(), 0);
    let initialized = run_with_home(
        &source,
        &[
            "init",
            "--request-id",
            "original-request",
            "--output",
            "json",
        ],
        Some(&home),
    );
    assert_eq!(initialized.status.code(), Some(0));
    let original: serde_json::Value = serde_json::from_slice(&initialized.stdout).unwrap();
    fs::write(source.join("migra.toml"), "# unrelated user edits\n").unwrap();
    let query = run_with_home(
        &source,
        &["request", "show", "original-request", "--output", "json"],
        Some(&home),
    );
    assert_eq!(
        query.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&query.stdout)
    );
    let result: serde_json::Value = serde_json::from_slice(&query.stdout).unwrap();
    assert_eq!(result["effect_status"], "none");
    assert_eq!(result["data"]["request_id"], "original-request");
    assert_eq!(result["data"]["disposition"], "committed");
    assert!(result["data"]["receipt_ref"].is_object());
    assert!(
        result["data"]["resource_refs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value.as_str()
                == Some(
                    format!(
                        "project:{}",
                        original["data"]["project_id"].as_str().unwrap()
                    )
                    .as_str()
                ))
    );
    assert_eq!(
        fs::read_to_string(source.join("migra.toml")).unwrap(),
        "# unrelated user edits\n"
    );
    let missing = run_with_home(
        &source,
        &["request", "show", "unrecorded-request", "--output", "json"],
        Some(&home),
    );
    assert_ne!(missing.status.code(), Some(0));
    let result: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(result["effect_status"], "none");
    assert!(result["data"].is_null());
}

#[cfg(feature = "native-local")]
#[test]
fn environment_list_uses_real_project_snapshot_and_never_initializes_missing_state() {
    let fixture = Project::new();
    let home = fixture.0.join("home");
    let source = fixture.0.join("source");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&source).unwrap();
    let absent = run_with_home(&source, &["env", "list", "--output", "json"], Some(&home));
    assert_ne!(absent.status.code(), Some(0));
    assert!(!home.join(".migra").exists());
    assert_eq!(fs::read_dir(&source).unwrap().count(), 0);
    let init = run_with_home(
        &source,
        &[
            "init",
            "--request-id",
            "environment-query-init",
            "--output",
            "json",
        ],
        Some(&home),
    );
    assert_eq!(init.status.code(), Some(0));
    let original: serde_json::Value = serde_json::from_slice(&init.stdout).unwrap();
    let config = fs::read(source.join("migra.toml")).unwrap();
    let lock = fs::read(source.join("migra.lock.json")).unwrap();
    let output = run_with_home(
        &source,
        &["env", "list", "--limit", "1", "--output", "json"],
        Some(&home),
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["effect_status"], "none");
    assert_eq!(result["data"]["items"], serde_json::json!([]));
    assert_eq!(
        result["data"]["scope"]["project_id"],
        original["data"]["project_id"]
    );
    assert_eq!(result["data"]["consistency"]["type"], "snapshot");
    let targets = run_with_home(
        &source,
        &["target", "list", "--limit", "1", "--output", "json"],
        Some(&home),
    );
    assert_eq!(
        targets.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&targets.stdout)
    );
    let targets: serde_json::Value = serde_json::from_slice(&targets.stdout).unwrap();
    assert_eq!(targets["effect_status"], "none");
    assert_eq!(targets["data"]["items"], serde_json::json!([]));
    assert_eq!(
        targets["data"]["scope"]["project_id"],
        original["data"]["project_id"]
    );
    assert_eq!(targets["data"]["consistency"]["type"], "snapshot");
    let context = run_with_home(
        &source,
        &["context", "show", "--output", "json"],
        Some(&home),
    );
    assert_eq!(
        context.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&context.stdout)
    );
    let context: serde_json::Value = serde_json::from_slice(&context.stdout).unwrap();
    assert_eq!(context["effect_status"], "none");
    assert_eq!(context["data"]["origin"], "absent");
    assert_eq!(context["data"]["selection"], serde_json::json!({}));
    assert!(context["data"]["revision"].is_null());
    assert!(
        context["data"]["worktree_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
    let target = run_with_home(
        &source,
        &["target", "show", "missing-target", "--output", "json"],
        Some(&home),
    );
    assert_ne!(target.status.code(), Some(0));
    let target: serde_json::Value = serde_json::from_slice(&target.stdout).unwrap();
    assert_eq!(target["effect_status"], "none");
    assert!(target["data"].is_null());
    assert!(result["data"]["consistency"]["revision"].as_str().is_some());
    assert!(result["data"]["next_cursor"].is_null());
    let missing = run_with_home(
        &source,
        &["env", "show", "Preview/고객 α", "--output", "json"],
        Some(&home),
    );
    assert_ne!(missing.status.code(), Some(0));
    let missing: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(missing["effect_status"], "none");
    assert!(missing["data"].is_null());
    assert!(missing["diagnostics"].as_array().is_some_and(|items| {
        items
            .iter()
            .any(|item| item["code"] == "migra.observation.unavailable")
    }));
    assert_eq!(fs::read(source.join("migra.toml")).unwrap(), config);
    assert_eq!(fs::read(source.join("migra.lock.json")).unwrap(), lock);
}
#[cfg(feature = "native-local")]
#[test]
fn environment_crud_preserves_arbitrary_names_cas_history_and_original_results() {
    let fixture = Project::new();
    let home = fixture.0.join("home");
    let source = fixture.0.join("source");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&source).unwrap();
    let invoke = |arguments: &[&str]| {
        let mut arguments = arguments.to_vec();
        arguments.extend(["--output", "json"]);
        let output = run_with_home(&source, &arguments, Some(&home));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stdout)));
        (output, json)
    };
    let (output, _) = invoke(&["init", "--request-id", "environment-crud-init"]);
    assert_eq!(output.status.code(), Some(0));
    let config = fs::read(source.join("migra.toml")).unwrap();
    let lock = fs::read(source.join("migra.lock.json")).unwrap();
    let name = "客户/서유럽 α";
    let renamed = "tenant/preview review";
    let (output, created) = invoke(&["env", "create", name]);
    assert_eq!(output.status.code(), Some(0), "{created}");
    let original_request = created["request_id"].as_str().unwrap().to_owned();
    let first_revision = created["data"]["revision"].as_str().unwrap().to_owned();
    let first_id = created["data"]["resource"]["id"].clone();
    assert_eq!(created["data"]["resource"]["name"], name);
    assert_eq!(
        created["data"]["resource"]["bindings"],
        serde_json::json!([])
    );
    let (output, original_history) = invoke(&["request", "show", &original_request]);
    assert_eq!(output.status.code(), Some(0), "{original_history}");
    assert_eq!(original_history["effect_status"], "none");
    assert_eq!(original_history["data"]["request_id"], original_request);
    assert_eq!(original_history["data"]["disposition"], "committed");
    let (output, reused_initialization_id) = invoke(&[
        "env",
        "create",
        "must-not-reserve",
        "--request-id",
        "environment-crud-init",
    ]);
    assert_eq!(output.status.code(), Some(4), "{reused_initialization_id}");
    assert_eq!(reused_initialization_id["effect_status"], "none");
    assert_eq!(
        original_history["data"]["receipt_ref"],
        created["data"]["receipt_ref"]
    );
    let (output, duplicate) = invoke(&["env", "create", name, "--request-id", "duplicate-name"]);
    assert_eq!(output.status.code(), Some(4), "{duplicate}");
    assert_eq!(duplicate["effect_status"], "none");
    let (output, changed_meaning) = invoke(&[
        "env",
        "create",
        "foreign-name",
        "--request-id",
        &original_request,
    ]);
    assert_eq!(output.status.code(), Some(4), "{changed_meaning}");
    assert_eq!(changed_meaning["effect_status"], "none");
    let (output, updated) = invoke(&[
        "env",
        "update",
        name,
        "--name",
        renamed,
        "--if-revision",
        &first_revision,
        "--request-id",
        "rename-environment",
    ]);
    assert_eq!(output.status.code(), Some(0), "{updated}");
    let renamed_revision = updated["data"]["revision"].as_str().unwrap().to_owned();
    assert_ne!(renamed_revision, first_revision);
    let (output, stale) = invoke(&[
        "env",
        "remove",
        renamed,
        "--if-revision",
        &first_revision,
        "--request-id",
        "stale-removal",
    ]);
    assert_eq!(output.status.code(), Some(4), "{stale}");
    assert_eq!(stale["effect_status"], "none");
    let (output, restored_name) = invoke(&[
        "env",
        "update",
        renamed,
        "--name",
        name,
        "--if-revision",
        &renamed_revision,
        "--request-id",
        "rename-back",
    ]);
    assert_eq!(output.status.code(), Some(0), "{restored_name}");
    let restored_revision = restored_name["data"]["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    let (output, removed) = invoke(&[
        "env",
        "remove",
        name,
        "--if-revision",
        &restored_revision,
        "--request-id",
        "remove-environment",
    ]);
    assert_eq!(output.status.code(), Some(0), "{removed}");
    let (output, empty) = invoke(&["env", "list"]);
    assert_eq!(output.status.code(), Some(0), "{empty}");
    assert_eq!(empty["data"]["items"], serde_json::json!([]));
    let (output, recreated) = invoke(&[
        "env",
        "create",
        name,
        "--request-id",
        "recreate-environment",
    ]);
    assert_eq!(output.status.code(), Some(0), "{recreated}");
    assert_ne!(recreated["data"]["resource"]["id"], first_id);
    let (output, replayed) = invoke(&["env", "create", name, "--request-id", &original_request]);
    assert_eq!(output.status.code(), Some(0), "{replayed}");
    assert_eq!(replayed["data"]["resource"], created["data"]["resource"]);
    assert_eq!(replayed["data"]["revision"], first_revision);
    assert_eq!(replayed["data"]["replayed"], true);
    assert_eq!(replayed["effect_status"], "none");
    let (output, retained_history) = invoke(&["request", "show", &original_request]);
    assert_eq!(output.status.code(), Some(0), "{retained_history}");
    assert_eq!(retained_history["effect_status"], "none");
    assert_eq!(
        retained_history["data"]["semantic_digest"],
        original_history["data"]["semantic_digest"]
    );
    assert_eq!(
        retained_history["data"]["receipt_ref"],
        original_history["data"]["receipt_ref"]
    );
    let (output, current) = invoke(&["env", "show", name]);
    assert_eq!(output.status.code(), Some(0), "{current}");
    assert_eq!(current["data"]["id"], recreated["data"]["resource"]["id"]);
    assert_eq!(fs::read(source.join("migra.toml")).unwrap(), config);
    assert_eq!(fs::read(source.join("migra.lock.json")).unwrap(), lock);
}

#[cfg(feature = "native-local")]
#[test]
fn target_registration_freezes_declarations_and_replays_without_the_current_config() {
    let fixture = Project::new();
    let home = fixture.0.join("home");
    let source = fixture.0.join("source");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&source).unwrap();
    let invoke = |args: &[&str]| {
        let mut args = args.to_vec();
        args.extend(["--output", "json"]);
        let output = run_with_home(&source, &args, Some(&home));
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let detail: Vec<_> = value["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| (&item["code"], &item["message"]))
            .collect();
        (
            output.status.code(),
            value.clone(),
            format!("{detail:?} {}", String::from_utf8_lossy(&output.stderr)),
        )
    };
    let (status, initial, detail) = invoke(&["init"]);
    assert_eq!(status, Some(0), "{detail}");
    let project = initial["data"]["project_id"].as_str().unwrap();
    let config = source.join("migra.toml");
    fs::write(&config, format!(r#"kind = "migra.project"
project_id = "{project}"
store_ref = "local"
sources = []
graphs = []
environments = []

[[scopes]]
id = "orders"
adapter = "postgresql"
selector = {{ type = "postgresql.schemas", version = 1, names = ["first_change"] }}

[[connections]]
id = "local-orders"
adapter = "postgresql"
endpoint = {{ kind = "tcp_database", host = "127.0.0.1", port = 1, database = "not_connected", user = "migration", tls = {{ kind = "verify_full", trust_ref = "ca" }} }}
credential = {{ kind = "none" }}
"#)).unwrap();
    let registration = [
        "target",
        "register",
        "orders/서울",
        "--adapter",
        "postgresql",
        "--connection-ref",
        "local-orders",
        "--scope-ref",
        "orders",
        "--request-id",
        "target-original",
    ];
    let (status, first, detail) = invoke(&registration);
    assert_eq!(status, Some(0), "{detail}");
    let target = &first["data"]["resource"];
    assert_eq!(target["name"], "orders/서울");
    assert_eq!(target["scope_refs"], serde_json::json!(["orders"]));
    assert!(target["observed_identity"].is_null());
    assert_eq!(
        target["scope_snapshots"][0]["revision"],
        target["connection_revision"]
    );
    let id = target["id"].as_str().unwrap();
    let (status, observed, detail) = invoke(&["target", "show", id]);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(observed["data"], *target);

    let updated_config = format!(
        "{}\n[[scopes]]\nid = 'billing'\nadapter = 'postgresql'\nselector = {{type = 'postgresql.schemas', version = 1, names = ['billing']}}\n",
        fs::read_to_string(&config).unwrap()
    );
    fs::write(&config, updated_config).unwrap();
    let (status, scoped, detail) = invoke(&[
        "target",
        "update",
        id,
        "--scope-ref",
        "orders",
        "--scope-ref",
        "billing",
        "--if-revision",
        target["revision"].as_str().unwrap(),
        "--request-id",
        "target-update-scopes",
    ]);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(
        scoped["data"]["resource"]["scope_refs"],
        serde_json::json!(["orders", "billing"])
    );
    assert_eq!(
        scoped["data"]["resource"]["scope_snapshots"][0],
        target["scope_snapshots"][0]
    );

    fs::write(&config, "# replaced after registration\n").unwrap();
    let (status, replay, detail) = invoke(&registration);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(replay["data"]["resource"], *target);
    assert_eq!(replay["data"]["replayed"], true);
    assert_eq!(replay["effect_status"], "none");
    let target = &scoped["data"]["resource"];
    let revision = target["revision"].as_str().unwrap();
    let env_a = "고객/서울";
    let env_b = "preview/継続";
    for env in [env_a, env_b] {
        let (status, _, detail) = invoke(&["env", "create", env]);
        assert_eq!(status, Some(0), "{detail}");
    }
    let bind = |env, scope, request| {
        [
            "env",
            "bind",
            env,
            "--resource",
            "orders-db",
            "--target",
            id,
            "--scope",
            scope,
            "--graph",
            "orders-graph",
            "--request-id",
            request,
        ]
    };
    let binding_a = bind(env_a, "orders", "orders-binding");
    let binding_b = bind(env_b, "billing", "billing-binding");
    let (status, a, detail) = invoke(&binding_a);
    assert_eq!(status, Some(0), "{detail}");
    let (status, b, detail) = invoke(&binding_b);
    assert_eq!(status, Some(0), "{detail}");
    assert_ne!(a["data"]["resource"]["id"], b["data"]["resource"]["id"]);
    for (env, scope) in [(env_a, "orders"), (env_b, "billing")] {
        let (status, current, detail) = invoke(&["env", "show", env]);
        assert_eq!(status, Some(0), "{detail}");
        assert_eq!(current["data"]["bindings"].as_array().unwrap().len(), 1);
        assert_eq!(current["data"]["bindings"][0]["scope_ref"], scope);
    }
    let (status, protected, detail) = invoke(&[
        "target",
        "remove",
        id,
        "--if-revision",
        revision,
        "--request-id",
        "target-still-bound",
    ]);
    assert_eq!(status, Some(4), "{detail}");
    assert_eq!(protected["effect_status"], "none");
    let (status, duplicate, detail) = invoke(&bind(env_a, "orders", "binding-absent-only"));
    assert_eq!(status, Some(4), "{detail}");
    assert_eq!(duplicate["effect_status"], "none");
    let prior_b = b["data"]["revision"].as_str().unwrap();
    let mut replace_b = bind(env_b, "orders", "binding-replacement").to_vec();
    replace_b.extend(["--if-revision", prior_b]);
    let (status, replacement, detail) = invoke(&replace_b);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(
        replacement["data"]["resource"]["id"],
        b["data"]["resource"]["id"]
    );
    assert_ne!(replacement["data"]["revision"], prior_b);
    let (status, stale_unbind, detail) = invoke(&[
        "env",
        "unbind",
        env_b,
        "--resource",
        "orders-db",
        "--if-revision",
        prior_b,
    ]);
    assert_eq!(status, Some(4), "{detail}");
    assert_eq!(stale_unbind["effect_status"], "none");
    for (env, binding) in [(env_a, &a), (env_b, &replacement)] {
        let (status, _, detail) = invoke(&[
            "env",
            "unbind",
            env,
            "--resource",
            "orders-db",
            "--if-revision",
            binding["data"]["revision"].as_str().unwrap(),
        ]);
        assert_eq!(status, Some(0), "{detail}");
    }
    let (status, replayed_binding, detail) = invoke(&binding_a);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(replayed_binding["data"]["resource"], a["data"]["resource"]);
    assert_eq!(replayed_binding["data"]["replayed"], true);
    let (status, current, detail) = invoke(&["env", "show", env_a]);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(current["data"]["bindings"], serde_json::json!([]));
    let update = [
        "target",
        "update",
        id,
        "--name",
        "orders/부산",
        "--if-revision",
        revision,
        "--request-id",
        "target-rename",
    ];
    let (status, updated, detail) = invoke(&update);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(updated["data"]["resource"]["name"], "orders/부산");
    assert_eq!(
        updated["data"]["resource"]["connection_revision"],
        target["connection_revision"]
    );
    assert_eq!(
        updated["data"]["resource"]["scope_snapshots"],
        target["scope_snapshots"]
    );
    let updated_revision = updated["data"]["revision"].as_str().unwrap();
    assert_ne!(revision, updated_revision);
    let (status, stale, detail) = invoke(&[
        "target",
        "remove",
        id,
        "--if-revision",
        revision,
        "--request-id",
        "target-remove-stale",
    ]);
    assert_eq!(status, Some(4), "{detail}");
    assert_eq!(stale["effect_status"], "none");
    let remove = [
        "target",
        "remove",
        id,
        "--if-revision",
        updated_revision,
        "--request-id",
        "target-remove-original",
    ];
    let (status, removed, detail) = invoke(&remove);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(removed["data"]["resource"]["id"], id);
    let (status, page, detail) = invoke(&["target", "list"]);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(page["data"]["items"], serde_json::json!([]));
    let (status, replayed_update, detail) = invoke(&update);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(
        replayed_update["data"]["resource"],
        updated["data"]["resource"]
    );
    assert_eq!(replayed_update["data"]["replayed"], true);
    let (status, replayed_removal, detail) = invoke(&remove);
    assert_eq!(status, Some(0), "{detail}");
    assert_eq!(
        replayed_removal["data"]["receipt_ref"],
        removed["data"]["receipt_ref"]
    );
    assert_eq!(replayed_removal["data"]["replayed"], true);
    assert_eq!(
        fs::read_to_string(config).unwrap(),
        "# replaced after registration\n"
    );
}

#[cfg(feature = "native-local")]
#[test]
fn draft_tracks_source_edits_and_replays_original_creation_and_removal() {
    let fixture = Project::new();
    let source = fixture.0.join("source");
    let home = fixture.0.join("home");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&home).unwrap();
    let invoke = |args: &[&str], expected| {
        let mut args = args.to_vec();
        args.extend(["--output", "json"]);
        let output = run_with_home(&source, &args, Some(&home));
        assert_eq!(
            output.status.code(),
            Some(expected),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    invoke(&["init"], 0);
    let create = [
        "change",
        "new",
        "--name",
        "Write labels",
        "--request-id",
        "draft-first",
    ];
    let initial = invoke(&create, 0);
    let view = &initial["data"]["resource"];
    assert_eq!(view["name"], "Write labels");
    let id = view["id"].as_str().unwrap();
    let old_revision = view["revision"].as_str().unwrap();
    let path = source.join(view["source"]["source_file"].as_str().unwrap());
    let original = fs::read_to_string(&path).unwrap();
    assert!(original.starts_with("kind = \"migra.change\"\n"));
    assert_eq!(invoke(&["change", "show", id], 0)["data"], *view);

    let replacement = format!("{original}\n# explicit edit\n");
    fs::write(source.join("replacement.toml"), &replacement).unwrap();
    let edit = [
        "change",
        "edit",
        id,
        "--source-file",
        "replacement.toml",
        "--if-revision",
        old_revision,
        "--request-id",
        "draft-fixed-edit",
    ];
    let edited = invoke(&edit, 0);
    let edited_view = &edited["data"]["resource"];
    assert_eq!(fs::read_to_string(&path).unwrap(), replacement);
    assert_eq!(invoke(&["change", "show", id], 0)["data"], *edited_view);
    assert_ne!(edited_view["revision"], old_revision);
    assert_eq!(
        invoke(&["request", "show", "draft-fixed-edit"], 0)["data"]["disposition"],
        "committed"
    );

    fs::write(&path, format!("{original}\n# user edit\n")).unwrap();
    let replayed_edit = invoke(&edit, 0);
    assert_eq!(replayed_edit["data"]["replayed"], true);
    assert_eq!(replayed_edit["data"]["resource"], *edited_view);
    assert!(
        fs::read_to_string(&path)
            .unwrap()
            .ends_with("# user edit\n")
    );
    invoke(
        &[
            "change",
            "edit",
            id,
            "--source-file",
            "replacement.toml",
            "--if-revision",
            old_revision,
        ],
        4,
    );
    let current = invoke(&["change", "show", id], 0);
    let revision = current["data"]["revision"].as_str().unwrap();
    assert_ne!(revision, old_revision);
    assert_ne!(current["data"]["source_digest"], view["source_digest"]);
    let prefix = fs::read_to_string(&path).unwrap();
    let edit_request = |start: usize, end: usize, revision: &str, replacement: &str| {
        serde_json::json!({
            "api_version": 1, "command": ["change", "edit"], "body": {
                "draft": id, "if_revision": revision, "edit": {
                    "type": "patch", "patch_format": "migra.source_edits.v1",
                    "edits": [{ "start_byte": start.to_string(), "end_byte": end.to_string(), "replacement_utf8": replacement }]
                }
            }
        })
    };
    let write_request = |request: serde_json::Value| {
        fs::write(
            source.join("edit.json"),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap()
    };
    let patch = ["change", "edit", "--input", "edit.json"];
    write_request(edit_request(
        prefix.len(),
        prefix.len(),
        revision,
        "# 수정\n",
    ));
    let patched = invoke(&patch, 0);
    let revision = patched["data"]["resource"]["revision"].as_str().unwrap();
    let patched_source = format!("{prefix}# 수정\n");
    assert_eq!(fs::read_to_string(&path).unwrap(), patched_source);
    write_request(edit_request(
        prefix.len() + 3,
        prefix.len() + 3,
        revision,
        "x",
    ));
    assert_ne!(
        run_with_home(&source, &patch, Some(&home)).status.code(),
        Some(0)
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), patched_source);
    invoke(&["change", "remove", id, "--if-revision", old_revision], 4);
    let replay = invoke(&create, 0);
    assert_eq!(replay["data"]["resource"], *view);
    assert_eq!(replay["data"]["replayed"], true);
    assert_eq!(replay["effect_status"], "none");
    assert!(
        fs::read_to_string(&path)
            .unwrap()
            .ends_with("# user edit\n# 수정\n")
    );

    let remove = [
        "change",
        "remove",
        id,
        "--if-revision",
        revision,
        "--request-id",
        "draft-remove",
    ];
    let removed = invoke(&remove, 0);
    assert_eq!(removed["data"]["resource"]["id"], id);
    let replayed_removal = invoke(&remove, 0);
    assert_eq!(replayed_removal["data"]["replayed"], true);
    assert!(path.is_file());
    let missing = run_with_home(&source, &["change", "show", id], Some(&home));
    assert!(!missing.status.success());

    let external = source.join("external");
    fs::create_dir(&external).unwrap();
    let manifest = external.join("change.toml");
    let asset = external.join("payload.json");
    let authored = r#"kind = "migra.change"
dsl_version = 1
change_id = "external"
resources = [{ name = "orders", kind = "sql_database" }]
inputs = []
obligations = []
[[steps]]
id = "first"
kind = "invoke"
needs = []
[steps.operation]
type = "postgresql.example"
version = 1
resource = "orders"
effects = []
transaction = "required"
completion = "effect_receipt"
recovery = { strategy = "transaction_receipt", receipt_schema = "example" }
payload = { file = "payload.json", bindings = {} }
"#;
    fs::write(&manifest, authored).unwrap();
    fs::write(&asset, "{}").unwrap();
    let existing = [
        "change",
        "new",
        "--name",
        "External",
        "--source-file",
        manifest.to_str().unwrap(),
        "--request-id",
        "draft-external",
    ];
    let registered = invoke(&existing, 0);
    let external_view = &registered["data"]["resource"];
    assert_eq!(
        external_view["source"]["source_file"],
        "external/change.toml"
    );
    assert_eq!(fs::read_to_string(&manifest).unwrap(), authored);
    let external_id = external_view["id"].as_str().unwrap();
    assert_eq!(
        invoke(&["change", "show", external_id], 0)["data"],
        *external_view
    );
    fs::write(&asset, "{\"changed\":true}").unwrap();
    let changed = invoke(&["change", "show", external_id], 0);
    assert_ne!(changed["data"]["revision"], external_view["revision"]);
    fs::remove_file(&manifest).unwrap();
    assert_eq!(invoke(&existing, 0)["data"]["resource"], *external_view);
}

#[cfg(feature = "native-local")]
#[test]
fn static_build_replays_the_published_candidate_after_source_changes() {
    let fixture = Project::new();
    let home = fixture.0.join("home");
    let source = fixture.0.join("checkout");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&source).unwrap();
    let invoke = |args: &[&str], expected| {
        let mut args = args.to_vec();
        args.extend(["--output", "json"]);
        let output = run_with_home(&source, &args, Some(&home));
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
                panic!(
                    "output: {}\nstderr: {}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
            });
        let codes = value["diagnostics"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|item| {
                (
                    item["code"].as_str(),
                    item["message"].as_str(),
                    &item["facts"]["context_slots"]["operation"],
                    &item["facts"]["context_slots"]["subject"],
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(output.status.code(), Some(expected), "{args:?}: {codes:?}");
        value
    };
    let initialized = invoke(&["init"], 0);
    let project = initialized["data"]["project_id"].as_str().unwrap();
    fs::write(
        source.join("migra.toml"),
        format!(
            r#"kind = "migra.project"
project_id = "{project}"
store_ref = "local"
sources = [{{ id = "authored", file = "change.toml" }}]
graphs = [{{ id = "migration-graph", source_refs = ["authored"] }}]
scopes = []
environments = []
"#
        ),
    )
    .unwrap();
    let authored = "kind = \"migra.change\"\ndsl_version = 1\nchange_id = \"first\"\nresources = []\ninputs = []\nsteps = []\nobligations = []\n";
    let input = source.join("change.toml");
    fs::write(&input, authored).unwrap();
    let draft = invoke(
        &[
            "change",
            "new",
            "--name",
            "First",
            "--source-file",
            "change.toml",
        ],
        0,
    );
    let id = draft["data"]["resource"]["id"].as_str().unwrap();
    let old = draft["data"]["resource"]["revision"].as_str().unwrap();
    let args = [
        "change",
        "build",
        id,
        "--if-revision",
        old,
        "--request-id",
        "build-first",
    ];
    let built = invoke(&args, 0);
    assert_eq!(built["data"]["candidate"]["kind"], "migra.candidate");
    assert_eq!(built["data"]["graph_id"], "migration-graph");
    assert_eq!(built["data"]["writer_execution"], "not_required");
    assert_eq!(built["data"]["replayed"], false);
    let original = &built["data"]["candidate"];
    let unchanged = invoke(
        &[
            "change",
            "build",
            id,
            "--if-revision",
            old,
            "--request-id",
            "build-second",
        ],
        0,
    );
    assert_eq!(unchanged["data"]["candidate"], *original);
    let observed = invoke(&["request", "show", "build-first"], 0);
    assert_eq!(observed["data"]["disposition"], "committed");
    assert_eq!(
        observed["data"]["receipt_ref"],
        built["data"]["receipt_ref"]
    );
    fs::write(&input, format!("{authored}# updated\n")).unwrap();
    invoke(
        &[
            "change",
            "build",
            id,
            "--if-revision",
            old,
            "--request-id",
            "stale-build",
        ],
        4,
    );
    let restored = invoke(&args, 0);
    assert_eq!(restored["data"]["candidate"], *original);
    assert_eq!(
        restored["data"]["source_snapshot"],
        built["data"]["source_snapshot"]
    );
    assert_eq!(
        restored["data"]["receipt_ref"],
        built["data"]["receipt_ref"]
    );
    assert_eq!(restored["data"]["replayed"], true);
    assert_eq!(restored["effect_status"], "none");
}

#[cfg(feature = "native-local")]
#[test]
fn worktree_context_changes_retain_clear_revision_and_original_request_results() {
    let fixture = Project::new();
    let home = fixture.0.join("home");
    let source = fixture.0.join("source");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&source).unwrap();
    let invoke = |args: &[&str]| {
        let mut args = args.to_vec();
        args.extend(["--output", "json"]);
        let output = run_with_home(&source, &args, Some(&home));
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output, value)
    };
    let (output, _) = invoke(&["init", "--request-id", "context-init"]);
    assert_eq!(output.status.code(), Some(0));
    let args = [
        "context",
        "set",
        "--env",
        "tenant/고객 α",
        "--request-id",
        "context-original",
    ];
    let (output, first) = invoke(&args);
    assert_eq!(output.status.code(), Some(0), "{first}");
    let revision = first["data"]["revision"].as_str().unwrap();
    assert_eq!(
        first["data"]["resource"]["selection"]["env"],
        "tenant/고객 α"
    );
    let (output, conflict) = invoke(&[
        "context",
        "set",
        "--env",
        "other",
        "--request-id",
        "context-no-revision",
    ]);
    assert_eq!(output.status.code(), Some(4), "{conflict}");
    assert_eq!(conflict["effect_status"], "none");
    let (output, cleared) = invoke(&[
        "context",
        "clear",
        "--if-revision",
        revision,
        "--request-id",
        "context-clear",
    ]);
    assert_eq!(output.status.code(), Some(0), "{cleared}");
    let (output, view) = invoke(&["context", "show"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(view["data"]["selection"], serde_json::json!({}));
    assert_eq!(view["data"]["revision"], cleared["data"]["revision"]);
    let (output, conflict) = invoke(&[
        "context",
        "set",
        "--env",
        "new",
        "--request-id",
        "context-cleared-no-revision",
    ]);
    assert_eq!(output.status.code(), Some(4), "{conflict}");
    assert_eq!(conflict["effect_status"], "none");
    let (output, replay) = invoke(&args);
    assert_eq!(output.status.code(), Some(0), "{replay}");
    assert_eq!(replay["data"]["replayed"], true);
    assert_eq!(replay["effect_status"], "none");
    assert_eq!(replay["data"]["resource"], first["data"]["resource"]);
    let (_, current) = invoke(&["context", "show"]);
    assert_eq!(current["data"], view["data"]);
    let (output, history) = invoke(&["request", "show", "context-original"]);
    assert_eq!(output.status.code(), Some(0), "{history}");
    assert_eq!(history["effect_status"], "none");
    let cleared_revision = cleared["data"]["revision"].as_str().unwrap();
    let (output, restored) = invoke(&[
        "context",
        "set",
        "--env",
        "new",
        "--if-revision",
        cleared_revision,
        "--request-id",
        "context-new",
    ]);
    assert_eq!(output.status.code(), Some(0), "{restored}");
    assert_eq!(restored["data"]["resource"]["selection"]["env"], "new");
}

#[test]
fn document_check_reads_real_file_reports_common_json_and_preserves_source_bytes() {
    let project = Project::new();
    let source = include_bytes!("../../migra-authoring/fixtures/project.toml");
    let path = project.0.join("migra.toml");
    fs::write(&path, source).unwrap();
    let output = run(
        &project.0,
        &[
            "document",
            "check",
            "--source-file",
            "migra.toml",
            "--output",
            "json",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["command"], serde_json::json!(["document", "check"]));
    assert_eq!(result["data"]["kind"], "migra.project");
    assert_eq!(result["data"]["locked"], false);
    assert!(
        result["data"]["source_revision"]
            .as_str()
            .unwrap()
            .starts_with("source:")
    );
    assert_eq!(fs::read(path).unwrap(), source);
    assert_eq!(fs::read_dir(&project.0).unwrap().count(), 1);
}
#[test]
fn schema_error_is_input_failure_and_a_symlink_is_not_followed_as_a_source() {
    let project = Project::new();
    fs::write(
        project.0.join("invalid.toml"),
        b"kind='migra.project'\nproject_id=7\n",
    )
    .unwrap();
    let output = run(
        &project.0,
        &[
            "document",
            "check",
            "--source-file",
            "invalid.toml",
            "--output",
            "json",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["effect_status"], "none");
    assert!(result["data"].is_null());
    assert!(!result["diagnostics"].as_array().unwrap().is_empty());
    let private = Project::new();
    fs::write(
        private.0.join("secret.toml"),
        include_bytes!("../../migra-authoring/fixtures/project.toml"),
    )
    .unwrap();
    std::os::unix::fs::symlink(private.0.join("secret.toml"), project.0.join("linked.toml"))
        .unwrap();
    let output = run(
        &project.0,
        &[
            "document",
            "check",
            "--source-file",
            "linked.toml",
            "--output",
            "json",
        ],
    );
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("secret.toml"));
}

#[test]
fn document_format_returns_source_and_check_is_a_read_only_exit_five_gate() {
    let project = Project::new();
    let source = b"# retained comment\nkind='migra.values'\ndsl_version=1\n[values]\n";
    let path = project.0.join("values.toml");
    fs::write(&path, source).unwrap();
    let output = run(
        &project.0,
        &[
            "document",
            "format",
            "--source-file",
            "values.toml",
            "--output",
            "text",
        ],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert!(String::from_utf8_lossy(&output.stdout).contains("# retained comment"));
    assert_ne!(output.stdout, source);
    assert_eq!(fs::read(&path).unwrap(), source);
    let check = run(
        &project.0,
        &[
            "document",
            "format",
            "--source-file",
            "values.toml",
            "--check",
            "--output",
            "json",
        ],
    );
    assert_eq!(check.status.code(), Some(5));
    let result: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(result["data"]["changed"], true);
    assert_eq!(result["effect_status"], "none");
    assert_eq!(fs::read(&path).unwrap(), source);
}

#[cfg(feature = "native-local")]
#[test]
fn document_writes_preserve_meaning_and_replay_the_original_edit() {
    let fixture = Project::new();
    let source = fixture.0.join("checkout");
    let home = fixture.0.join("home");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&home).unwrap();
    let invoke = |args: &[&str], code| {
        let mut args = args.to_vec();
        args.extend(["--output", "json"]);
        let result = run_with_home(&source, &args, Some(&home));
        let parsed: serde_json::Value = serde_json::from_slice(&result.stdout)
            .unwrap_or_else(|_| panic!("{args:?}: {result:?}"));
        assert_eq!(result.status.code(), Some(code), "{args:?}: {parsed}");
        parsed
    };
    invoke(&["init", "--request-id", "fixture-document-init"], 0);
    let path = source.join("migra.toml");
    let original = fs::read_to_string(&path).unwrap();
    let unformatted = format!(
        "# preserve the project comment\n{}",
        original.replacen("kind = ", "kind=", 1)
    );
    fs::write(&path, &unformatted).unwrap();
    let before = invoke(&["document", "check", "--source-file", "migra.toml"], 0);
    let revision = before["data"]["source_revision"].as_str().unwrap();
    invoke(
        &[
            "document",
            "format",
            "--source-file",
            "migra.toml",
            "--write",
            "--if-revision",
            revision,
            "--request-id",
            "fixture-document-init",
        ],
        4,
    );
    let arguments = [
        "document",
        "format",
        "--source-file",
        "migra.toml",
        "--write",
        "--if-revision",
        revision,
        "--request-id",
        "fixture-format-original",
    ];
    let format = invoke(&arguments, 0);
    assert_eq!(format["data"]["changed"], true);
    assert_eq!(
        format["data"]["semantic_digest_before"],
        format["data"]["semantic_digest_after"]
    );
    let formatted = fs::read_to_string(&path).unwrap();
    assert!(formatted.contains("# preserve the project comment"));
    assert!(!formatted.contains("dsl_version"));
    fs::write(&path, format!("{formatted}\n# later edit\n")).unwrap();
    let replay = invoke(&arguments, 0);
    assert_eq!(replay["data"], format["data"]);
    let observed = invoke(&["request", "show", "fixture-format-original"], 0);
    assert_eq!(observed["data"]["disposition"], "committed");
    assert!(fs::read_to_string(&path).unwrap().contains("# later edit"));
    invoke(
        &[
            "document",
            "format",
            "--source-file",
            "migra.toml",
            "--write",
            "--if-revision",
            revision,
        ],
        4,
    );
    let upgrade = [
        "document",
        "upgrade",
        "--source-file",
        "migra.toml",
        "--to-version",
        "1",
        "--out",
        "proposed.toml",
    ];
    let proposal = invoke(&upgrade, 0);
    assert_eq!(proposal["data"]["original_preserved"], true);
    assert!(
        fs::read_to_string(source.join("proposed.toml"))
            .unwrap()
            .contains("# later edit")
    );
    invoke(&upgrade, 4);
    assert!(fs::read_to_string(path).unwrap().contains("# later edit"));
}
