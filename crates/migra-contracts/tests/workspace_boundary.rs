//! Architectural rules are checked against declarations and Cargo's resolved
//! graph. These checks do not stand in for provider execution or cross-builds.

use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

const TARGETS: [&str; 6] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn cargo(args: &[&str]) -> String {
    // Preserve the lock while inheriting Cargo's network policy. Fresh CI may
    // need locked foreign-target sources; prepared offline runs set
    // CARGO_NET_OFFLINE without changing these architectural checks.
    let output = Command::new(env!("CARGO"))
        .current_dir(root())
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "Cargo {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn declarations() -> &'static Value {
    static METADATA: OnceLock<Value> = OnceLock::new();
    METADATA.get_or_init(|| {
        serde_json::from_str(&cargo(&[
            "metadata",
            "--format-version=1",
            "--no-deps",
            "--all-features",
            "--locked",
        ]))
        .unwrap()
    })
}

// ADR-0043 / plan31: this is an allowance table, not a snapshot requiring
// unused dependencies to be added to every package.
fn allowed_internal() -> BTreeMap<&'static str, &'static [&'static str]> {
    [
        ("migra-core", [].as_slice()),
        ("migra-platform", ["migra-platform-sys"].as_slice()),
        ("migra-platform-sys", [].as_slice()),
        ("migra-contracts", ["migra-core"].as_slice()),
        ("migra-presentation", ["migra-contracts"].as_slice()),
        ("migra-app", ["migra-core", "migra-contracts"].as_slice()),
        (
            "migra-catalog",
            ["migra-core", "migra-contracts", "migra-platform"].as_slice(),
        ),
        (
            "migra-authoring",
            ["migra-core", "migra-contracts", "migra-app"].as_slice(),
        ),
        (
            "migra-adapter-postgres",
            [
                "migra-core",
                "migra-contracts",
                "migra-app",
                "migra-platform",
            ]
            .as_slice(),
        ),
        ("migra-sqlite-schema", ["migra-contracts"].as_slice()),
        (
            "migra-adapter-sqlite",
            ["migra-sqlite-schema", "migra-platform"].as_slice(),
        ),
        (
            "migra-adapter-d1",
            ["migra-app", "migra-sqlite-schema"].as_slice(),
        ),
        (
            "migra-release",
            [
                "migra-core",
                "migra-contracts",
                "migra-catalog",
                "migra-platform",
            ]
            .as_slice(),
        ),
        (
            "migra-store",
            [
                "migra-core",
                "migra-contracts",
                "migra-app",
                "migra-catalog",
                "migra-platform",
            ]
            .as_slice(),
        ),
        (
            "migra-host",
            [
                "migra-core",
                "migra-contracts",
                "migra-app",
                "migra-release",
                "migra-platform",
            ]
            .as_slice(),
        ),
        (
            "migra-cli",
            [
                "migra-core",
                "migra-contracts",
                "migra-presentation",
                "migra-app",
                "migra-authoring",
                "migra-adapter-postgres",
                "migra-adapter-sqlite",
                "migra-adapter-d1",
                "migra-sqlite-schema",
                "migra-store",
                "migra-host",
                "migra-release",
                "migra-platform",
            ]
            .as_slice(),
        ),
        (
            "migra-installer",
            [
                "migra-contracts",
                "migra-presentation",
                "migra-release",
                "migra-platform",
            ]
            .as_slice(),
        ),
        (
            "migra-test-support",
            ["migra-core", "migra-contracts", "migra-app"].as_slice(),
        ),
    ]
    .into()
}

fn packages(metadata: &Value) -> Vec<&Value> {
    let members: BTreeSet<_> = metadata["workspace_members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect();
    metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|package| members.contains(package["id"].as_str().unwrap()))
        .collect()
}

fn allowed_external(owner: &str, dev: bool) -> &'static [&'static str] {
    if dev {
        return match owner {
            "migra-contracts" => &[
                "serde_json",
                "jsonschema",
                "taplo",
                "syn",
                "unicode-width",
                "unicode-segmentation",
            ],
            "migra-platform" => &["serde_json", "jsonschema"],
            "migra-authoring" => &["serde_json", "jsonschema", "schemars", "taplo"],
            "migra-release" => &["serde", "serde_json", "jsonschema", "schemars"],
            "migra-installer" => &["serde_json", "jsonschema", "schemars"],
            "migra-app" | "migra-catalog" => &["serde_json"],
            "migra-test-support" => &["serde_json", "taplo"],
            // Engine tests link a bundled SQLite.
            "migra-adapter-sqlite" => &["rusqlite"],
            // The worker journey holds the project catalog's write lock.
            "migra-cli" => &["rusqlite"],
            _ => &[],
        };
    }
    match owner {
        "migra-contracts" => &[
            "serde",
            "schemars",
            "serde_json",
            "jsonschema",
            "sha2",
            "serde_json_canonicalizer",
        ],
        "migra-platform" => &[
            "serde",
            "schemars",
            "sha2",
            "rustix",
            "getrandom",
            "calcifer-macos-acl",
            "libproc",
        ],
        "migra-platform-sys" => &["libc", "windows-sys"],
        "migra-release" => &["serde", "serde_json", "sha2", "jiff", "semver"],
        "migra-installer" => &["semver"],
        "migra-catalog" => &["rusqlite", "serde", "serde_json"],
        "migra-adapter-postgres" => &[
            "tokio",
            "tokio-postgres",
            "futures-core",
            "aws-lc-rs",
            "serde",
            "serde_json",
            "jsonschema",
            "schemars",
            "rustls",
            "tokio-postgres-rustls",
            "zeroize",
            "log",
        ],
        "migra-store" => &["serde_json"],
        "migra-host" => &["zeroize", "serde", "serde_json"],
        "migra-authoring" => &["serde", "serde_json", "taplo", "jsonschema"],
        "migra-presentation" => &["serde_json", "unicode-width", "unicode-segmentation"],
        "migra-sqlite-schema" => &["serde", "serde_json"],
        "migra-adapter-sqlite" => &["rusqlite", "serde_json", "fallible-iterator"],
        "migra-adapter-d1" => &["serde", "serde_json", "rustls", "ureq", "zeroize"],
        "migra-cli" => &[
            "serde",
            "serde_json",
            "clap",
            "clap_complete",
            "tokio",
            "jiff",
            "zeroize",
            "rustls",
            "ureq",
            "semver",
            "sha2",
            // The evidence of runs is stored compressed in the managed database.
            "flate2",
            // Wrangler configuration and migration discovery for D1 adoption.
            "jsonc-parser",
            "globset",
        ],
        "migra-test-support" => &["serde"],
        _ => &[],
    }
}

fn exact_requirement(requirement: &str) -> bool {
    // Cargo has already parsed the version grammar. An '=' comparator with
    // omitted minor/patch components still admits a range of versions.
    requirement.strip_prefix('=').is_some_and(|version| {
        let release: Vec<_> = version
            .split(['-', '+'])
            .next()
            .unwrap()
            .split('.')
            .collect();
        release.len() == 3
            && release
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            && version
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte))
    })
}

fn reviewed_product_target(package: &str, target: &Value, manifest: &Path) -> bool {
    let kinds = target["kind"].as_array().unwrap();
    if !kinds
        .iter()
        .any(|kind| kind == "bin" || kind == "proc-macro" || kind == "custom-build")
    {
        return true;
    }
    let directory = manifest.parent().unwrap();
    let source = target["src_path"].as_str().map(Path::new);
    if kinds == &[json!("bin")] && source == Some(directory.join("src/main.rs").as_path()) {
        return matches!(
            (package, target["name"].as_str()),
            ("migra-cli", Some("migra")) | ("migra-installer", Some("migra-install"))
        );
    }
    if package == "migra-installer" && kinds == &[json!("bin")] {
        return target["name"] == "migra-selector"
            && source == Some(directory.join("src/selector.rs").as_path())
            && target["required-features"] == json!(["native-install"]);
    }
    package == "migra-cli"
        && kinds == &[json!("custom-build")]
        && target["name"] == "build-script-build"
        && source == Some(directory.join("build.rs").as_path())
}

/// Resolved features can put an approved provider into its callers' closure.
/// The direct-dependency rules still restrict who can select that provider.
fn permitted_runtime_dependency(root: &str, dependency: &str) -> bool {
    match dependency {
        "taplo" => matches!(root, "migra-authoring" | "migra-cli"),
        "clap" => root == "migra-cli",
        "tokio" | "tokio-postgres" => matches!(root, "migra-adapter-postgres" | "migra-cli"),
        "rusqlite" => matches!(
            root,
            "migra-catalog"
                | "migra-adapter-sqlite"
                | "migra-store"
                | "migra-host"
                | "migra-release"
                | "migra-installer"
                | "migra-cli"
        ),
        "jsonschema" => !matches!(root, "migra-core" | "migra-platform"),
        "reqwest" => false,
        "ureq" => matches!(root, "migra-adapter-d1" | "migra-cli"),
        _ => true,
    }
}

fn declaration_errors(metadata: &Value) -> Vec<String> {
    let allowed = allowed_internal();
    let packages = packages(metadata);
    let names: BTreeSet<_> = packages
        .iter()
        .map(|package| package["name"].as_str().unwrap())
        .collect();
    let mut errors = Vec::new();
    if names != allowed.keys().copied().collect() {
        errors.push("missing or unreviewed workspace member".into());
    }
    for package in packages {
        let name = package["name"].as_str().unwrap();
        let Some(internal) = allowed.get(name) else {
            continue;
        };
        let expected_manifest = root().join("crates").join(name).join("Cargo.toml");
        if !package["source"].is_null()
            || package["manifest_path"].as_str().map(Path::new) != Some(expected_manifest.as_path())
        {
            errors.push(format!("workspace package identity/path mismatch: {name}"));
        }
        if package["publish"] != json!([]) {
            errors.push(format!("public package not reviewed: {name}"));
        }
        for target in package["targets"].as_array().unwrap() {
            if !reviewed_product_target(name, target, &expected_manifest) {
                errors.push(format!("product implementation/build side channel: {name}"));
            }
        }
        for dependency in package["dependencies"].as_array().unwrap() {
            let dependency_name = dependency["name"].as_str().unwrap();
            let dev = dependency["kind"] == "dev";
            let edge = format!(
                "{name} -> {dependency_name} ({:?}, target={:?}, alias={:?})",
                dependency["kind"], dependency["target"], dependency["rename"]
            );
            if !dev && !dependency["kind"].is_null() {
                errors.push(format!("build dependency must be reviewed: {edge}"));
                continue;
            }
            if dependency_name.starts_with("migra-") {
                let harness =
                    dev && name != "migra-test-support" && dependency_name == "migra-test-support";
                if !internal.contains(&dependency_name) && !harness {
                    errors.push(format!("forbidden internal dependency: {edge}"));
                }
                if name == "migra-platform"
                    && dependency_name == "migra-platform-sys"
                    && dependency["target"] != r#"cfg(target_os = "macos")"#
                    && dependency["target"] != "cfg(windows)"
                {
                    errors.push(format!(
                        "native ABI dependency exceeds its reviewed target scope: {edge}"
                    ));
                }
                let expected_path = root().join("crates").join(dependency_name);
                if !dependency["source"].is_null()
                    || dependency["path"].as_str().map(Path::new) != Some(expected_path.as_path())
                {
                    errors.push(format!(
                        "internal dependency identity/path mismatch: {edge}"
                    ));
                }
            } else {
                if !allowed_external(name, dev).contains(&dependency_name) {
                    errors.push(format!("unreviewed external dependency: {edge}"));
                }
                if name == "migra-cli"
                    && matches!(
                        dependency_name,
                        "rustls" | "ureq" | "semver" | "sha2" | "flate2"
                    )
                    && (dependency["target"]
                        != r#"cfg(any(target_os = "linux", target_os = "macos", windows))"#
                        || dependency["optional"] != true
                        || dependency["uses_default_features"] != false)
                {
                    errors.push(format!(
                        "native command dependency exceeds its reviewed scope: {edge}"
                    ));
                }
                if name == "migra-cli"
                    && matches!(dependency_name, "jsonc-parser" | "globset")
                    && (dependency["target"]
                        != r#"cfg(any(target_os = "linux", target_os = "macos", windows))"#
                        || dependency["optional"] != true
                        || dependency["uses_default_features"] != false
                        || dependency["features"] != json!([]))
                {
                    errors.push(format!(
                        "Wrangler reader dependency exceeds its reviewed native scope: {edge}"
                    ));
                }
                if name == "migra-platform"
                    && dependency_name == "getrandom"
                    && (dependency["target"] != r#"cfg(any(target_os = "macos", windows))"#
                        || dependency["uses_default_features"] != false
                        || dependency["features"] != json!([]))
                {
                    errors.push(format!(
                        "platform entropy dependency exceeds its reviewed scope: {edge}"
                    ));
                }
                if name == "migra-platform"
                    && matches!(dependency_name, "calcifer-macos-acl" | "libproc")
                    && (dependency["target"] != r#"cfg(target_os = "macos")"#
                        || dependency["uses_default_features"] != false
                        || dependency["features"] != json!([]))
                {
                    errors.push(format!(
                        "native dependency exceeds its reviewed macOS scope: {edge}"
                    ));
                }
                if dependency["source"].as_str()
                    != Some("registry+https://github.com/rust-lang/crates.io-index")
                    || !dependency["path"].is_null()
                    || !dependency["req"].as_str().is_some_and(exact_requirement)
                {
                    errors.push(format!(
                        "external source/version not pinned to review: {edge}"
                    ));
                }
            }
        }
    }
    errors
}

fn resolved_errors(metadata: &Value) -> Vec<String> {
    let mut errors = declaration_errors(metadata);
    let allowed = allowed_internal();
    let packages: BTreeMap<_, _> = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| (package["id"].as_str().unwrap(), package))
        .collect();
    let nodes: BTreeMap<_, _> = metadata["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| (node["id"].as_str().unwrap(), node))
        .collect();
    for package in self::packages(metadata) {
        let name = package["name"].as_str().unwrap();
        let mut pending = vec![package["id"].as_str().unwrap()];
        let mut seen = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            let node = nodes[id];
            let owner = packages[id]["name"].as_str().unwrap();
            for dependency in node["deps"].as_array().unwrap() {
                // Cargo includes dev roots in metadata. Ignore dev edges for
                // the production closure, while declaration_errors checks them.
                let production = dependency["dep_kinds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|kind| kind["kind"].is_null() || kind["kind"] == "build");
                if !production {
                    continue;
                }
                let child_id = dependency["pkg"].as_str().unwrap();
                let child = packages[child_id]["name"].as_str().unwrap();
                if let Some(internal) = allowed.get(owner)
                    && child.starts_with("migra-")
                    && !internal.contains(&child)
                {
                    errors.push(format!("forbidden resolved dependency: {owner} -> {child}"));
                }
                if child == "migra-test-support" && name != "migra-test-support" {
                    errors.push(format!("dev harness leaked into {name} production closure"));
                }
                if !permitted_runtime_dependency(name, child) {
                    errors.push(format!(
                        "execution/verification dependency in {name}: {child}"
                    ));
                }
                if name == "migra-installer"
                    && [
                        "migra-app",
                        "migra-store",
                        "migra-authoring",
                        "migra-adapter-postgres",
                        "migra-host",
                        "migra-cli",
                    ]
                    .contains(&child)
                {
                    errors.push(format!(
                        "installer opened project/provider closure: {child}"
                    ));
                }
                pending.push(child_id);
            }
        }
        if name == "migra-core" && seen.len() != 1 {
            errors.push("core production closure is not dependency free".into());
        }
    }
    let workspace_ids: BTreeSet<_> = metadata["workspace_members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect();
    for (id, package) in packages {
        // [patch.crates-io] can preserve the declaration's registry requirement
        // while selecting unrelated path/git code. Inspect the selected package
        // identity as well as the declaration, including transitive packages.
        if !workspace_ids.contains(id)
            && package["source"].as_str()
                != Some("registry+https://github.com/rust-lang/crates.io-index")
        {
            errors.push(format!(
                "unreviewed resolved source replacement: {}",
                package["name"]
            ));
        }
        if package["name"] == "jsonschema" {
            for feature in nodes[id]["features"].as_array().unwrap() {
                if ["resolve-http", "resolve-file", "resolve-async"]
                    .iter()
                    .any(|forbidden| feature == forbidden)
                {
                    errors.push(format!(
                        "schema validator retrieval feature enabled: {feature}"
                    ));
                }
            }
        }
    }
    errors
}

#[test]
fn workspace_dependencies_follow_the_declared_layer_direction() {
    assert_eq!(declaration_errors(declarations()), Vec::<String>::new());
}

#[test]
fn resolved_production_graphs_preserve_boundaries_on_all_six_declared_targets() {
    for target in TARGETS {
        let metadata: Value = serde_json::from_str(&cargo(&[
            "metadata",
            "--format-version=1",
            "--all-features",
            "--locked",
            "--filter-platform",
            target,
        ]))
        .unwrap();
        assert_eq!(resolved_errors(&metadata), Vec::<String>::new(), "{target}");
    }
}

#[test]
fn isolated_library_feature_trees_do_not_inherit_workspace_dev_features() {
    for package in allowed_internal().keys() {
        let tree = cargo(&[
            "tree",
            "-p",
            package,
            "--edges",
            "normal,build",
            "--no-default-features",
            "--locked",
            "--prefix",
            "none",
            "--format",
            "{p}|{f}",
        ]);
        for line in tree.lines() {
            let (identity, features) = line.split_once('|').unwrap();
            let name = identity.split_whitespace().next().unwrap();
            assert!(
                name != "schemars" && permitted_runtime_dependency(package, name),
                "{package} selected library closure leaked tooling: {line}"
            );
            assert!(
                !features.split(',').any(|feature| feature == "schema"),
                "{package} selected library inherited dev-only schema feature: {line}"
            );
            assert!(name != "migra-test-support" || *package == "migra-test-support");
        }
    }
    for package in ["migra-contracts", "migra-platform"] {
        let tree = cargo(&[
            "tree",
            "-p",
            package,
            "--edges",
            "normal,build",
            "--no-default-features",
            "--features",
            "schema",
            "--locked",
            "--prefix",
            "none",
            "--format",
            "{p}|{f}",
        ]);
        assert!(tree.lines().any(|line| line.starts_with("schemars ")));
        assert_eq!(
            tree.lines().any(|line| line.starts_with("jsonschema ")),
            package == "migra-contracts"
        );
    }
}

fn package_mut<'a>(metadata: &'a mut Value, name: &str) -> &'a mut Value {
    metadata["packages"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|package| package["name"] == name)
        .unwrap()
}

#[test]
fn dependency_guard_rejects_forbidden_directions_even_when_optional_or_target_inactive() {
    for (owner, child, kind, target, alias) in [
        (
            "migra-app",
            "migra-adapter-postgres",
            Value::Null,
            Value::Null,
            Value::Null,
        ),
        (
            "migra-installer",
            "migra-core",
            Value::Null,
            Value::Null,
            Value::Null,
        ),
        (
            "migra-cli",
            "migra-catalog",
            Value::Null,
            Value::Null,
            Value::Null,
        ),
        (
            "migra-cli",
            "migra-test-support",
            Value::Null,
            Value::Null,
            Value::Null,
        ),
        (
            "migra-test-support",
            "migra-host",
            json!("dev"),
            Value::Null,
            Value::Null,
        ),
        (
            "migra-core",
            "migra-app",
            Value::Null,
            json!("cfg(target_os = \"windows\")"),
            json!("harmless_alias"),
        ),
    ] {
        let mut metadata = declarations().clone();
        package_mut(&mut metadata, owner)["dependencies"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "name": child, "source": null, "path": root().join("crates").join(child),
                "req": "*", "kind": kind, "target": target, "rename": alias, "optional": true,
            }));
        assert!(
            declaration_errors(&metadata)
                .iter()
                .any(|error| error.contains("forbidden internal")),
            "accepted {owner} -> {child}"
        );
    }
}

#[test]
fn dependency_guard_rejects_unreviewed_sources_versions_and_build_side_channels() {
    for (package, target) in [
        (
            "migra-core",
            json!({
                "kind": ["bin"], "name": "migra", "src_path": root().join("crates/migra-core/src/main.rs")
            }),
        ),
        (
            "migra-cli",
            json!({
                "kind": ["custom-build"], "name": "build-script-build", "src_path": root().join("crates/migra-cli/alternate.rs")
            }),
        ),
        (
            "migra-cli",
            json!({
                "kind": ["proc-macro"], "name": "migra_macro", "src_path": root().join("crates/migra-cli/src/lib.rs")
            }),
        ),
        (
            "migra-installer",
            json!({
                "kind": ["bin"], "name": "migra-install", "src_path": root().join("crates/migra-installer/src/alternate.rs")
            }),
        ),
    ] {
        let mut metadata = declarations().clone();
        package_mut(&mut metadata, package)["targets"]
            .as_array_mut()
            .unwrap()
            .push(target);
        assert!(
            declaration_errors(&metadata)
                .iter()
                .any(|error| error.contains("build side channel"))
        );
    }
    for (field, value, expected) in [
        (
            "path",
            json!("/tmp/replaced-core"),
            "identity/path mismatch",
        ),
        (
            "source",
            json!("registry+https://example.invalid/index"),
            "identity/path mismatch",
        ),
        ("kind", json!("build"), "build dependency"),
    ] {
        let mut metadata = declarations().clone();
        package_mut(&mut metadata, "migra-contracts")["dependencies"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|dependency| dependency["name"] == "migra-core")
            .unwrap()[field] = value;
        assert!(
            declaration_errors(&metadata)
                .iter()
                .any(|error| error.contains(expected))
        );
    }
    for requirement in ["^1", "=1", "=1.0", ">=1.0.0", "*"] {
        let mut metadata = declarations().clone();
        let external = package_mut(&mut metadata, "migra-contracts")["dependencies"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|dependency| dependency["name"] == "serde")
            .unwrap();
        external["req"] = json!(requirement);
        assert!(
            declaration_errors(&metadata)
                .iter()
                .any(|error| error.contains("not pinned")),
            "accepted nonexact requirement {requirement}"
        );
    }
}

#[test]
fn dependency_guard_allows_reviewed_dev_harness_without_promoting_it_to_production() {
    let mut metadata = declarations().clone();
    package_mut(&mut metadata, "migra-adapter-postgres")["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "name": "migra-test-support", "source": null,
            "path": root().join("crates/migra-test-support"),
            "req": "*", "kind": "dev", "target": null, "rename": "fixtures", "optional": false,
        }));
    assert_eq!(declaration_errors(&metadata), Vec::<String>::new());
}

#[test]
fn resolved_guard_rejects_transitive_harness_leaks_and_retrieval_feature_unification() {
    let baseline: Value = serde_json::from_str(&cargo(&[
        "metadata",
        "--format-version=1",
        "--all-features",
        "--locked",
        "--filter-platform",
        TARGETS[0],
    ]))
    .unwrap();
    let id_for = |name| {
        baseline["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|package| package["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    // Keep all direct workspace declarations valid. The invalid edge exists
    // only below an external normal dependency, so declaration-only checks
    // cannot detect this regression in the resolved-closure validator.
    let mut metadata = baseline.clone();
    let serde_id = id_for("serde");
    metadata["resolve"]["nodes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|node| node["id"] == serde_id)
        .unwrap()["deps"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "name": "harness_alias", "pkg": id_for("migra-test-support"),
            "dep_kinds": [{"kind": null, "target": null}],
        }));
    assert_eq!(declaration_errors(&metadata), Vec::<String>::new());
    assert!(
        resolved_errors(&metadata)
            .iter()
            .any(|error| error.contains("dev harness leaked"))
    );
    for provider in ["tokio", "tokio-postgres", "taplo", "clap", "rusqlite"] {
        let mut metadata = baseline.clone();
        metadata["resolve"]["nodes"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|node| node["id"] == serde_id)
            .unwrap()["deps"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "name": provider, "pkg": id_for(provider),
                "dep_kinds": [{"kind": null, "target": null}],
            }));
        assert_eq!(declaration_errors(&metadata), Vec::<String>::new());
        assert!(
            resolved_errors(&metadata).iter().any(|error| error
                == &format!("execution/verification dependency in migra-contracts: {provider}")),
            "accepted a transitive {provider} provider in the contracts crate"
        );
    }
    for feature in ["resolve-http", "resolve-file", "resolve-async"] {
        let mut metadata = baseline.clone();
        let validator_id = id_for("jsonschema");
        metadata["resolve"]["nodes"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|node| node["id"] == validator_id)
            .unwrap()["features"]
            .as_array_mut()
            .unwrap()
            .push(json!(feature));
        assert_eq!(declaration_errors(&metadata), Vec::<String>::new());
        assert!(
            resolved_errors(&metadata)
                .iter()
                .any(|error| error.contains("retrieval feature enabled")),
            "accepted unified {feature} feature"
        );
    }
    for source in [Value::Null, json!("git+https://example.invalid/serde#abc")] {
        let mut metadata = baseline.clone();
        package_mut(&mut metadata, "serde")["source"] = source;
        assert_eq!(declaration_errors(&metadata), Vec::<String>::new());
        assert!(
            resolved_errors(&metadata)
                .iter()
                .any(|error| error.contains("resolved source replacement")),
            "accepted patched selected serde package"
        );
    }
}
