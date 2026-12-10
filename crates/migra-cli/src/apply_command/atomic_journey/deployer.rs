//! Replays an existing Wrangler deployment on the dedicated D1 database:
//! Wrangler applies the first files, Migra adopts the binding and runs every
//! later file with the approved name, SHA-256 and mode, and each step is
//! compared with what local Workerd left after the same file and the same
//! sample rows. With a Wrangler executable the last file is handed back to
//! Wrangler after a plan was made for it.
//!
//! `MIGRA_ATOMIC_D1_DEPLOYER` names the Workerd record: `files_dir` with the
//! migrations and `deployment.json`, and per file the probes (`label`, `sql`,
//! `rows`) after the file (`after`) and after its sample rows (`seeded`), and
//! the sample rows themselves (`seeds`).
use super::*;

struct Replay<'a> {
    cli: &'a FixtureCli<'a>,
    database: &'a dyn Transport,
    select: [&'a str; 6],
    report: Vec<Value>,
}

impl Replay<'_> {
    fn read(&self, sql: &[&str]) -> Vec<Vec<std::collections::BTreeMap<String, Value>>> {
        let batch: Vec<_> = sql.iter().map(|sql| Statement::sql(*sql)).collect();
        self.database
            .query(&batch, false, Duration::from_secs(30))
            .unwrap()
    }

    fn max_id(&self) -> i64 {
        self.read(&["SELECT max(id) AS n FROM d1_migrations"])[0][0]["n"]
            .as_i64()
            .unwrap()
    }

    /// Every probe that differs from Workerd, by label.
    fn compare(&self, probes: &Value) -> Vec<Value> {
        let probes = probes.as_array().unwrap();
        let sql: Vec<&str> = probes.iter().map(|p| p["sql"].as_str().unwrap()).collect();
        let mut differences = vec![];
        for (chunk, probes) in sql.chunks(40).zip(probes.chunks(40)) {
            for (rows, probe) in self.read(chunk).into_iter().zip(probes) {
                let live: Vec<Value> = rows.into_iter().map(|row| row["r"].clone()).collect();
                if live != probe["rows"].as_array().unwrap().as_slice() {
                    differences
                        .push(json!({"label":probe["label"],"d1":live,"workerd":probe["rows"]}));
                }
            }
        }
        differences
    }

    fn seed(&self, seeds: &Value) {
        let seeds: Vec<_> = seeds
            .as_array()
            .unwrap()
            .iter()
            .map(|sql| Statement::sql(sql.as_str().unwrap()))
            .collect();
        for chunk in seeds.chunks(50) {
            self.database
                .query(chunk, true, Duration::from_secs(30))
                .unwrap();
        }
    }

    fn status(&self) -> Value {
        let mut args = vec!["status", "--live"];
        args.extend(self.select);
        self.cli.invoke(&args)["data"]["items"][0]["external_history"].clone()
    }

    fn plan(&self, request: &str, step: &Value, allow: &[String]) -> std::process::Output {
        let mut args = vec!["plan", "create"];
        args.extend(self.select);
        args.extend([
            "--wrangler-next",
            step["name"].as_str().unwrap(),
            "--wrangler-expected-sha256",
            step["sha256"].as_str().unwrap(),
            "--wrangler-mode",
            step["mode"].as_str().unwrap(),
            "--request-id",
            request,
        ]);
        for child in allow {
            args.extend(["--wrangler-allow-cascade", child]);
        }
        self.cli.output(&args)
    }
}

fn row_count(probes: &Value, table: &str) -> Option<usize> {
    probes
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["label"] == format!("rows:{table}"))
        .map(|p| p["rows"].as_array().unwrap().len())
}

fn wrangler(executable: &std::path::Path, project: &std::path::Path, token: &str) {
    let output = Command::new(executable)
        .args(["d1", "migrations", "apply", "DB", "--remote"])
        .current_dir(project)
        .env("CI", "1")
        .env("CLOUDFLARE_API_TOKEN", token)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "wrangler: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(super) fn replay(cli: &FixtureCli<'_>, target: &str, database: &dyn Transport) {
    let record: Value = serde_json::from_slice(
        &fs::read(std::env::var_os("MIGRA_ATOMIC_D1_DEPLOYER").unwrap()).unwrap(),
    )
    .unwrap();
    let executable = PathBuf::from(std::env::var_os("MIGRA_ATOMIC_D1_WRANGLER").unwrap());
    let handback = std::env::var_os("MIGRA_ATOMIC_D1_DEPLOYER_HANDBACK").is_some();
    let revision = std::env::var("MIGRA_ATOMIC_D1_DEPLOYER_REVISION").unwrap();
    let token =
        fs::read_to_string(std::env::var_os("MIGRA_ATOMIC_D1_TOKEN_FILE").unwrap()).unwrap();
    let endpoint: Value = serde_json::from_slice(
        &fs::read(std::env::var_os("MIGRA_ATOMIC_D1_CONFIG").unwrap()).unwrap(),
    )
    .unwrap();
    // A deployment can be replayed up to a file, leaving out the later ones.
    let steps = record["steps"].as_array().unwrap();
    let steps = match std::env::var("MIGRA_ATOMIC_D1_DEPLOYER_FILES") {
        Ok(count) => &steps[..count.parse::<usize>().unwrap()],
        Err(_) => &steps[..],
    };
    let files = PathBuf::from(record["files_dir"].as_str().unwrap());
    let project = cli.source.join("services");
    let migrations = project.join("migrations");
    fs::create_dir_all(&migrations).unwrap();
    fs::write(
        project.join("wrangler.jsonc"),
        serde_json::to_vec(
            &json!({"name":"services","account_id":endpoint["account_id"],
            "d1_databases":[{"binding":"DB","database_name":"services",
            "database_id":endpoint["database_id"],"migrations_dir":"migrations"}]}),
        )
        .unwrap(),
    )
    .unwrap();
    let copy = |step: &Value| {
        let name = step["name"].as_str().unwrap();
        fs::copy(files.join(name), migrations.join(name)).unwrap();
    };
    let mut replay = Replay {
        cli,
        database,
        select: [
            "--target",
            target,
            "--scope",
            "fixture-scope",
            "--graph",
            "fixture-graph",
        ],
        report: vec![],
    };
    // The existing deployer applied the first file with Wrangler.
    copy(&steps[0]);
    wrangler(&executable, &project, token.trim());
    replay.seed(&steps[0]["seeds"]);
    let differences = replay.compare(&steps[0]["seeded"]);
    replay
        .report
        .push(json!({"name":steps[0]["name"],"by":"wrangler","differences":differences}));
    for step in &steps[1..] {
        copy(step);
    }
    fs::write(
        cli.source.join("services-deploy.json"),
        serde_json::to_vec(
            &json!({"format_revision":1,"account_id":endpoint["account_id"],
            "database_id":endpoint["database_id"],"source_revision":revision,
            "applied_migrations":[{"name":steps[0]["name"],"sha256":steps[0]["sha256"]}]}),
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
        json!({"type":"adopt_existing","wrangler":{"config_path":"services/wrangler.jsonc",
            "binding":"DB","applied_manifest_path":"services-deploy.json"}}),
        "services-adopt",
    );
    let adopted = cli.invoke(&[
        "apply",
        "--plan",
        &adoption,
        "--request-id",
        "services-adopt-apply",
    ]);
    assert_eq!(adopted["data"]["run"]["status"], "succeeded", "{adopted}");
    let live = replay.status();
    assert_eq!(live["schema_state"], "current", "{live}");
    assert_eq!(live["sources"][0]["wrangler"]["trust"], "matched", "{live}");
    let last = if handback {
        steps.len() - 1
    } else {
        steps.len()
    };
    let mut finished = true;
    for (index, step) in steps.iter().enumerate().take(last).skip(1) {
        let name = step["name"].as_str().unwrap();
        let before = &steps[index - 1]["seeded"];
        let request = format!("services-{index}");
        let output = replay.plan(&request, step, &[]);
        if !output.status.success() {
            replay
                .report
                .push(json!({"name":name,"by":"migra","plan_refused":result(output)}));
            finished = false;
            break;
        }
        let mut plan = result(output)["data"]["plan"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let shown = cli.invoke(&["plan", "show", &plan]);
        let legacy = shown["data"]["legacy_apply"].clone();
        let wrangler_view = &shown["data"]["external_history"]["sources"][0]["wrangler"];
        assert_eq!(
            wrangler_view["next"],
            json!({"name":name,"sha256":step["sha256"],"mode":step["mode"]}),
            "{shown}"
        );
        assert_eq!(legacy["ledger_id"], (index + 1).to_string(), "{shown}");
        // A reviewed deployment allows exactly the children Wrangler loses.
        let lost: Vec<String> = legacy["cascades"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| pair["child"].as_str().unwrap().to_owned())
            .filter(|child| {
                row_count(&step["after"], child).unwrap_or(0)
                    < row_count(before, child).unwrap_or(0)
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        if !lost.is_empty() {
            let output = replay.plan(&format!("{request}-allowed"), step, &lost);
            assert!(output.status.success(), "{}", result(output));
            plan = result(output)["data"]["plan"]["id"]
                .as_str()
                .unwrap()
                .to_owned();
        }
        let applied = apply(cli, &plan, &format!("{request}-apply"), None)
            .output()
            .unwrap();
        let ok = applied.status.success();
        let applied = result(applied);
        let entry = json!({"name":name,"by":"migra","mode":step["mode"],
            "statements":legacy["statement_count"],"cascades":legacy["cascades"],"allowed":lost,
            "status":applied["data"]["run"]["status"],"effect":applied["effect_status"]});
        if !ok {
            replay.report.push(json!({"step":entry,"refused":applied}));
            finished = false;
            break;
        }
        let max_id = replay.max_id();
        let differences = replay.compare(&step["after"]);
        let live = replay.status();
        replay.report.push(
            json!({"step":entry,"max_id":max_id,"differences":differences,
            "schema_state":live["schema_state"],"source_state":live["sources"][0]["state"],
            "last_applied":live["sources"][0]["wrangler"]["last_applied"]}),
        );
        replay.seed(&step["seeds"]);
        let differences = replay.compare(&step["seeded"]);
        if !differences.is_empty() {
            replay
                .report
                .push(json!({"name":name,"seeded_differences":differences}));
        }
    }
    if handback && finished {
        let step = &steps[last];
        let name = step["name"].as_str().unwrap();
        let output = replay.plan("services-stale", step, &[]);
        assert!(output.status.success(), "{}", result(output));
        let stale = result(output)["data"]["plan"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        // Under the deployer's lock Wrangler takes over again.
        wrangler(&executable, &project, token.trim());
        let live = replay.status();
        let blocked = apply(cli, &stale, "services-stale-apply", None)
            .output()
            .unwrap();
        let blocked_ok = blocked.status.success();
        let blocked = result(blocked);
        let replanned = replay.plan("services-replan", step, &[]);
        let replanned_code = replanned.status.code();
        replay
            .report
            .push(json!({"name":name,"by":"wrangler","max_id":replay.max_id(),
            "source_state":live["sources"][0]["state"],"schema_state":live["schema_state"],
            "stale_plan_succeeded":blocked_ok,"stale_effect":blocked["effect_status"],
            "replan_exit":replanned_code,"replan":result(replanned)["diagnostics"][0]["code"],
            "differences":replay.compare(&step["after"])}));
    }
    let report = serde_json::to_string_pretty(&replay.report).unwrap();
    if let Some(path) = std::env::var_os("MIGRA_ATOMIC_D1_DEPLOYER_REPORT") {
        fs::write(path, &report).unwrap();
    }
    println!("{report}");
}
