use std::collections::{BTreeMap, BTreeSet};

use migra_contracts::documents::*;
use schemars::schema_for;
use serde_json::{Value, json};

const FIXTURES: [(&str, &str); 6] = [
    ("project", include_str!("../fixtures/project.toml")),
    ("change", include_str!("../fixtures/change.toml")),
    ("fragment", include_str!("../fixtures/fragment.toml")),
    ("values", include_str!("../fixtures/values.toml")),
    ("targets", include_str!("../fixtures/rollout.targets.toml")),
    (
        "test_suite",
        include_str!("../fixtures/labels.migra-test.toml"),
    ),
];

// Test harness only. This exercises the independently selected TOML library and
// source contract; it is not migra's future parser, normalizer, or source mapper.
fn normalize(bytes: &[u8]) -> Result<Value, String> {
    let source = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    // The locked profile is deterministic across platforms. Only physical
    // CRLF bytes are normalized, before lexing; escaped characters are untouched.
    let parse_view = source.replace("\r\n", "\n");
    let parsed = taplo::parser::parse(&parse_view);
    if !parsed.errors.is_empty() {
        return Err(format!("syntax: {:?}", parsed.errors));
    }
    let dom = parsed.into_dom();
    dom.validate()
        .map_err(|errors| format!("definitions: {errors:?}"))?;
    for (_, node) in dom.flat_iter() {
        if node.is_float() || node.is_date() {
            return Err("unsupported TOML value".into());
        }
    }
    let value = serde_json::to_value(dom).map_err(|error| error.to_string())?;
    fn check(value: &Value) -> bool {
        match value {
            Value::Null => false,
            Value::Number(number) => number
                .as_i64()
                .is_some_and(|n| (-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&n)),
            Value::Array(values) => values.iter().all(check),
            Value::Object(values) => values.values().all(check),
            Value::Bool(_) | Value::String(_) => true,
        }
    }
    if !check(&value) {
        return Err("outside public value profile".into());
    }
    Ok(value)
}

fn fixture(name: &str) -> Value {
    normalize(
        FIXTURES
            .iter()
            .find(|(kind, _)| *kind == name)
            .unwrap()
            .1
            .as_bytes(),
    )
    .unwrap()
}

fn accepts(value: &Value) -> bool {
    let schema = serde_json::to_value(schema_for!(AuthoredDocument)).unwrap();
    jsonschema::draft202012::options()
        .build(&schema)
        .unwrap()
        .is_valid(value)
}

fn valid(value: &Value) -> bool {
    accepts(value) && serde_json::from_value::<AuthoredDocument>(value.clone()).is_ok()
}

fn unique_strings(values: &Value) -> bool {
    let Some(values) = values.as_array() else {
        return false;
    };
    let mut seen = BTreeSet::new();
    values
        .iter()
        .all(|value| value.as_str().is_some_and(|value| seen.insert(value)))
}

fn project_issues(value: &Value) -> BTreeSet<&'static str> {
    let mut issues = BTreeSet::new();
    let mut ids = BTreeMap::new();
    for (field, id) in [
        ("sources", "id"),
        ("scopes", "id"),
        ("graphs", "id"),
        ("environments", "name"),
        ("adapters", "id"),
        ("connections", "id"),
    ] {
        let mut seen = BTreeSet::new();
        for entry in value[field].as_array().into_iter().flatten() {
            if !seen.insert(entry[id].as_str().unwrap()) {
                issues.insert("duplicate_identity");
            }
        }
        ids.insert(field, seen);
    }
    for graph in value["graphs"].as_array().into_iter().flatten() {
        if !unique_strings(&graph["source_refs"]) {
            issues.insert("duplicate_source_reference");
        }
        for reference in graph["source_refs"].as_array().into_iter().flatten() {
            if !ids["sources"].contains(reference.as_str().unwrap()) {
                issues.insert("unknown_source");
            }
        }
    }
    for environment in value["environments"].as_array().into_iter().flatten() {
        let mut resources = BTreeSet::new();
        for binding in environment["bindings"].as_array().into_iter().flatten() {
            if !resources.insert(binding["resource"].as_str().unwrap()) {
                issues.insert("duplicate_binding_resource");
            }
            if let Some(scope) = binding.get("scope_ref") {
                if !ids["scopes"].contains(scope.as_str().unwrap()) {
                    issues.insert("unknown_scope");
                }
                if !ids["graphs"].contains(binding["graph_ref"].as_str().unwrap()) {
                    issues.insert("unknown_graph");
                }
            }
        }
    }
    issues
}

fn target_issues(value: &Value) -> BTreeSet<&'static str> {
    let mut issues = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut selections = BTreeSet::new();
    for target in value["targets"].as_array().unwrap() {
        if !ids.insert(target["id"].as_str().unwrap()) {
            issues.insert("duplicate_identity");
        }
        let selection = [&target["target"], &target["scope"], &target["graph"]];
        if !selections.insert(selection.map(|value| value.as_str().unwrap())) {
            issues.insert("duplicate_selection");
        }
        if target.get("binding").is_some() && target.get("env").is_none() {
            issues.insert("binding_requires_environment");
        }
    }
    issues
}

fn graph_issues(steps: &[Value]) -> BTreeSet<&'static str> {
    let mut issues = BTreeSet::new();
    let mut dependencies = BTreeMap::<&str, Vec<&str>>::new();
    for step in steps {
        let id = step["id"].as_str().unwrap();
        let needs = step["needs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        if dependencies.insert(id, needs).is_some() {
            issues.insert("duplicate_step");
        }
        if !unique_strings(&step["needs"]) {
            issues.insert("duplicate_need");
        }
    }
    for (&id, needs) in &dependencies {
        let mut frontier = needs.clone();
        let mut closure = BTreeSet::new();
        while let Some(dependency) = frontier.pop() {
            if dependency == id {
                issues.insert("dependency_cycle");
            }
            if !dependencies.contains_key(dependency) {
                issues.insert("unknown_need");
            }
            if closure.insert(dependency)
                && let Some(parents) = dependencies.get(dependency)
            {
                frontier.extend(parents);
            }
        }
        fn references<'a>(value: &'a Value, output: &mut Vec<&'a str>) {
            match value {
                Value::Object(object) => {
                    if object.get("kind").and_then(Value::as_str) == Some("step_output")
                        && let Some(id) = object
                            .get("step")
                            .and_then(Value::as_array)
                            .and_then(|path| path.first())
                            .and_then(Value::as_str)
                    {
                        output.push(id);
                    }
                    for nested in object.values() {
                        references(nested, output);
                    }
                }
                Value::Array(values) => {
                    for nested in values {
                        references(nested, output);
                    }
                }
                _ => {}
            }
        }
        let mut refs = Vec::new();
        references(
            steps.iter().find(|step| step["id"] == id).unwrap(),
            &mut refs,
        );
        if refs.iter().any(|reference| !closure.contains(reference)) {
            issues.insert("output_not_in_predecessor_closure");
        }
    }
    issues
}

fn source_issues(value: &Value) -> BTreeSet<&'static str> {
    let mut issues = graph_issues(value["steps"].as_array().unwrap());
    let resources: BTreeSet<_> = value["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|resource| resource["name"].as_str().unwrap())
        .collect();
    let inputs: BTreeMap<_, _> = value["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|input| (input["name"].as_str().unwrap(), input))
        .collect();
    if resources.len() != value["resources"].as_array().unwrap().len() {
        issues.insert("duplicate_resource");
    }
    if inputs.len() != value["inputs"].as_array().unwrap().len() {
        issues.insert("duplicate_input");
    }
    for input in inputs.values() {
        if let Some(default) = input.get("default") {
            match default["kind"].as_str().unwrap() {
                "literal" | "null" => {}
                "input" => match inputs.get(default["name"].as_str().unwrap()) {
                    Some(referred) if referred["phase"] == input["phase"] => {}
                    Some(_) => {
                        issues.insert("input_phase_mismatch");
                    }
                    None => {
                        issues.insert("undeclared_input");
                    }
                },
                _ => {
                    issues.insert("hidden_default_dependency");
                }
            }
        }
    }
    fn inspect<'a>(
        steps: &'a [Value],
        resources: &BTreeSet<&'a str>,
        issues: &mut BTreeSet<&'static str>,
    ) {
        for step in steps {
            match step["kind"].as_str().unwrap() {
                "invoke" | "assert" => {
                    let operation = if step["kind"] == "invoke" {
                        &step["operation"]
                    } else {
                        &step["probe"]
                    };
                    if !resources.contains(operation["resource"].as_str().unwrap()) {
                        issues.insert("undeclared_resource");
                    }
                }
                "atomic" => {
                    let resource = step["resource"].as_str().unwrap();
                    for inner in step["steps"].as_array().unwrap() {
                        let operation = if inner["kind"] == "invoke" {
                            &inner["operation"]
                        } else {
                            &inner["probe"]
                        };
                        if operation["resource"] != resource {
                            issues.insert("atomic_resource_mismatch");
                        }
                        if operation["transaction"] == "forbidden" {
                            issues.insert("atomic_transaction_forbidden");
                        }
                    }
                    let inner = step["steps"].as_array().unwrap();
                    issues.extend(graph_issues(inner));
                    inspect(inner, resources, issues);
                }
                "batch" => {
                    if step["bindings"]
                        .get(step["item_input"].as_str().unwrap())
                        .is_some()
                    {
                        issues.insert("item_input_shadowed");
                    }
                    let inner = step["body"].as_array().unwrap();
                    issues.extend(graph_issues(inner));
                    inspect(inner, resources, issues);
                }
                _ => unreachable!("schema validation precedes semantic checks"),
            }
        }
    }
    inspect(value["steps"].as_array().unwrap(), &resources, &mut issues);
    issues
}

fn operation() -> Value {
    json!({
        "type":"fixture.operation", "version":1, "resource":"orders",
        "payload":{"file":"payload.json","bindings":{}}, "effects":[],
        "transaction":"required", "completion":"effect_receipt", "recovery":{"strategy":"none"}
    })
}
fn invoke(id: &str, needs: &[&str]) -> Value {
    json!({"id":id,"kind":"invoke","needs":needs,"operation":operation()})
}
fn atomic(id: &str) -> Value {
    json!({"id":id,"kind":"atomic","needs":[],"resource":"orders","bindings":{},"steps":[invoke("inside", &[])],"outputs":{}})
}
fn coverage() -> Value {
    json!({"selection":{"type":"postgresql.schemas","version":1,"names":["app"]},"mode":"whole_object","required_facets":[]})
}
fn batch() -> Value {
    json!({
        "id":"backfill","kind":"batch","needs":[],"bindings":{},"item_input":"row",
        "iterator":{"file":"iterator.json","bindings":{}},
        "identity":{"stable_key":"/id","key_type":{"schema":"types/id","pointer":""},"source_version":{"kind":"input","name":"source_version"},"source_set_policy":{"file":"source-policy.json","bindings":{}}},
        "body":[invoke("update", &[]), atomic("commit")],
        "checkpoint":{"codec":"fixture/checkpoint-v1","effect_atomicity":"same_commit","recovery":{"strategy":"transaction_receipt","receipt_schema":"fixture/receipt-v1"}},
        "termination":{"predicate":{"file":"done.json","bindings":{}},"required_coverage":coverage()},
        "budget":{"batch_size":100,"concurrency":2,"execution":{"cpu_ms":"1000"}}
    })
}

#[test]
fn all_six_independent_toml_documents_match_the_public_wire_schemas() {
    for (name, source) in FIXTURES {
        let value = normalize(source.as_bytes()).unwrap();
        assert!(valid(&value), "fixture {name}");
        let document: AuthoredDocument = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(document).unwrap(), value);
    }
    assert!(project_issues(&fixture("project")).is_empty());
    assert!(target_issues(&fixture("targets")).is_empty());
}

#[test]
fn config_is_versionless_while_nested_versions_retain_their_meaning() {
    let original = fixture("project");
    assert!(valid(&original));
    for field in FORBIDDEN_PROJECT_VERSION_FIELDS {
        let mut changed = original.clone();
        changed[field] = json!(1);
        assert!(!accepts(&changed), "project root field {field}");
        assert!(serde_json::from_value::<ProjectDocument>(changed).is_err());
    }
    assert_eq!(original["scopes"][0]["selector"]["version"], 1);
    assert_eq!(original["adapters"][0]["version"], "1.0.0");
    assert_eq!(PROJECT_FILENAME, "migra.toml");
    assert_eq!(LOCK_FILENAME, "migra.lock.json");
}

#[test]
fn environment_names_and_counts_are_not_a_closed_deployment_topology() {
    let mut project = fixture("project");
    project["environments"] = json!([]);
    assert!(valid(&project));
    for name in ["customer/A", "green~candidate", "sandbox-847", "실험/분기"] {
        project["environments"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":name,"bindings":[]}));
    }
    assert!(valid(&project));
    assert!(project_issues(&project).is_empty());
    project["scopes"][0]["adapter"] = json!("filetree");
    project["scopes"][0]["selector"] = json!({"type":"filetree.paths","version":3,"payload":{"file":"selectors/root.json","bindings":{}}});
    assert!(valid(&project));
    project["environments"][0]["bindings"] = json!([
        {"resource":"files","binding_ref":"static-root","profile_ref":"filetree/v1"},
        {"resource":"external-api","binding_ref":"api-account","profile_ref":"api/v2","goal_ref":"contract-v4"}
    ]);
    assert!(valid(&project));
    assert!(project_issues(&project).is_empty());
}

#[test]
fn closed_shapes_reject_unknown_kinds_versions_and_credential_bodies() {
    for (name, _) in FIXTURES {
        let mut unknown = fixture(name);
        unknown["unrecognized_semantics"] = json!(true);
        assert!(!accepts(&unknown), "unknown field on {name}");
        assert!(serde_json::from_value::<AuthoredDocument>(unknown).is_err());
        let mut kind = fixture(name);
        kind["kind"] = json!("migra.arbitrary");
        assert!(!valid(&kind));
        if name != "project" {
            let mut version = fixture(name);
            version["dsl_version"] = json!(2);
            assert!(!accepts(&version));
        }
    }
    let mut project = fixture("project");
    project["connections"][0]["credential"]["password"] = json!("must-not-appear");
    assert!(!accepts(&project));
    let mut project = fixture("project");
    project["connections"][0]["endpoint"]["url"] = json!("postgres://user:secret@host/db");
    assert!(!accepts(&project));
}

#[test]
fn literal_null_absence_and_references_remain_distinct() {
    let values = fixture("values");
    assert!(valid(&values));
    assert_eq!(values["values"]["literal_text"]["value"], "${never_eval}");
    assert_eq!(values["values"]["nullable_label"], json!({"kind":"null"}));
    assert_eq!(values["values"]["context"]["value"], json!({"kind":"null"}));
    for malformed in [
        json!(null),
        json!({"kind":"null","value":null}),
        json!({"kind":"literal","value":null}),
        json!({"kind":"env","name":"HOME"}),
        json!({"kind":"step_output","step":"load/result","pointer":"/job_id"}),
        json!({"kind":"input","name":"limit","pointer":null}),
    ] {
        let mut value = values.clone();
        value["values"]["bad"] = malformed.clone();
        assert!(!accepts(&value), "malformed value {malformed}");
    }
    let mut change = fixture("change");
    change["description"] = Value::Null;
    assert!(!accepts(&change));
}

#[test]
fn toml_profile_rejects_dates_floats_lossy_numbers_yaml_and_invalid_utf8() {
    for raw in [
        "value = 1.5",
        "value = inf",
        "value = nan",
        "value = 1979-05-27",
        "value = 07:32:00",
        "value = 1979-05-27T07:32:00Z",
        "value = 9007199254740992",
        "value = -9007199254740992",
        "kind: migra.project",
        r#"value = "\uD800""#,
    ] {
        assert!(normalize(raw.as_bytes()).is_err(), "{raw}");
    }
    assert!(normalize(&[0xff, 0xfe]).is_err());
    for raw in [
        "value = 9007199254740991",
        "value = -9007199254740991",
        "value = \"1979-05-27\"",
        "value = \"1.5\"",
    ] {
        assert!(normalize(raw.as_bytes()).is_ok(), "{raw}");
    }
}

#[test]
fn duplicate_key_table_and_redefinition_are_not_silently_last_value_wins() {
    for raw in [
        "a=1\na=2",
        "[a]\nx=1\n[a]\ny=2",
        "a.b=1\na=2",
        "a=1\n\"a\"=2",
    ] {
        assert!(normalize(raw.as_bytes()).is_err(), "{raw}");
    }
    let decoded = normalize(b"a.b=1\n\"a.b\"=2").unwrap();
    assert_eq!(decoded, json!({"a":{"b":1},"a.b":2}));
}

#[test]
fn comments_crlf_and_array_table_attachment_preserve_decoded_meaning() {
    let lf = "# first\n[[items]]\nid='one'\n[items.value]\nx=1\n# second\n[[items]]\nid='two'\n[items.value]\nx=2\n";
    let crlf = lf.replace('\n', "\r\n");
    assert_eq!(
        normalize(lf.as_bytes()).unwrap(),
        normalize(crlf.as_bytes()).unwrap()
    );
    let value = normalize(lf.as_bytes()).unwrap();
    assert_eq!(value["items"][0]["value"]["x"], 1);
    assert_eq!(value["items"][1]["value"]["x"], 2);
    // The independent harness still checks the selected library profile.
    assert_eq!(
        migra_authoring::toml::parse(lf.as_bytes(), Default::default())
            .unwrap()
            .value,
        value
    );
}

#[test]
fn locked_newline_profile_normalizes_physical_lines_and_preserves_explicit_escapes() {
    use migra_authoring::{
        EscapedStringNewlines, PhysicalSourceNewlines, RawBytePolicy, TOML_TEXT_POLICY,
    };
    assert_eq!(
        TOML_TEXT_POLICY.physical_source_newlines,
        PhysicalSourceNewlines::CrLfToLfBeforeTomlParse
    );
    assert_eq!(
        TOML_TEXT_POLICY.escaped_string_newlines,
        EscapedStringNewlines::DecodeTomlEscapesWithoutPostDecodeReplacement
    );
    assert_eq!(
        TOML_TEXT_POLICY.source_snapshot_bytes,
        RawBytePolicy::Preserve
    );
    assert_eq!(TOML_TEXT_POLICY.native_asset_bytes, RawBytePolicy::Preserve);

    let physical_lf = "value = \"\"\"\n한글\nsecond line\n\"\"\"\n";
    let physical_crlf = physical_lf.replace('\n', "\r\n");
    let expected = json!({"value":"한글\nsecond line\n"});
    assert_eq!(normalize(physical_lf.as_bytes()).unwrap(), expected);
    assert_eq!(normalize(physical_crlf.as_bytes()).unwrap(), expected);
    assert_ne!(physical_lf.as_bytes(), physical_crlf.as_bytes());

    let escaped = "value = \"first\\r\\nsecond\\rthird\\nfourth\"\r\n";
    assert_eq!(
        normalize(escaped.as_bytes()).unwrap(),
        json!({"value":"first\r\nsecond\rthird\nfourth"})
    );
    let escaped_in_multiline =
        "value = \"\"\"\r\nfirst\\r\\nsecond\r\nthird\\rfourth\r\n\"\"\"\r\n";
    assert_eq!(
        normalize(escaped_in_multiline.as_bytes()).unwrap(),
        json!({"value":"first\r\nsecond\nthird\rfourth\n"})
    );
    let literal_multiline = "value = '''\r\nfirst\\r\\nsecond\r\n'''\r\n";
    assert_eq!(
        normalize(literal_multiline.as_bytes()).unwrap(),
        json!({"value":"first\\r\\nsecond\n"})
    );
}

#[test]
fn exactly_four_step_kinds_and_explicit_container_boundaries_are_supported() {
    let mut change = fixture("change");
    change["steps"]
        .as_array_mut()
        .unwrap()
        .extend([atomic("transaction"), batch()]);
    assert!(valid(&change));
    let mut nested_batch = change.clone();
    nested_batch["steps"][3]["body"][0] = batch();
    assert!(!accepts(&nested_batch));
    let mut atomic_batch = change.clone();
    atomic_batch["steps"][2]["steps"][0] = batch();
    assert!(!accepts(&atomic_batch));
    for kind in ["if", "while", "eval", "shell", "parallel"] {
        let mut altered = change.clone();
        altered["steps"][0]["kind"] = json!(kind);
        assert!(!accepts(&altered));
    }
    let mut zero_budget = change.clone();
    zero_budget["steps"][3]["budget"]["batch_size"] = json!(0);
    assert!(!accepts(&zero_budget));
    let mut unsafe_budget = change;
    unsafe_budget["steps"][3]["budget"]["concurrency"] = json!(9_007_199_254_740_992_u64);
    assert!(!accepts(&unsafe_budget));
}

#[test]
fn array_order_does_not_implicitly_authorize_output_references() {
    let first = invoke("producer", &[]);
    let mut second = invoke("consumer", &[]);
    second["operation"]["payload"]["bindings"]["/id"] =
        json!({"kind":"step_output","step":["producer"],"pointer":"/id"});
    assert_eq!(
        graph_issues(&[first.clone(), second.clone()]),
        BTreeSet::from(["output_not_in_predecessor_closure"])
    );
    second["needs"] = json!(["producer"]);
    assert!(graph_issues(&[second.clone(), first.clone()]).is_empty());
    let mut cycle = first.clone();
    cycle["needs"] = json!(["consumer"]);
    assert!(graph_issues(&[cycle, second]).contains("dependency_cycle"));
    assert!(graph_issues(&[first.clone(), first]).contains("duplicate_step"));
    assert!(graph_issues(&[invoke("orphan", &["missing"])]).contains("unknown_need"));
}

#[test]
fn project_references_and_binding_uniqueness_require_semantic_validation() {
    let original = fixture("project");
    let mut unknown = original.clone();
    unknown["graphs"][0]["source_refs"] = json!(["missing"]);
    assert!(accepts(&unknown));
    assert_eq!(project_issues(&unknown), BTreeSet::from(["unknown_source"]));
    let mut duplicate = original.clone();
    duplicate["sources"]
        .as_array_mut()
        .unwrap()
        .push(original["sources"][0].clone());
    assert!(project_issues(&duplicate).contains("duplicate_identity"));
    let mut duplicate = original.clone();
    duplicate["environments"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(original["environments"][0]["bindings"][0].clone());
    assert!(project_issues(&duplicate).contains("duplicate_binding_resource"));
    let mut missing = original;
    missing["environments"][0]["bindings"][0]["scope_ref"] = json!("missing");
    assert!(project_issues(&missing).contains("unknown_scope"));
}

#[test]
fn target_sets_are_explicit_selections_and_reject_alias_duplicates_after_resolution() {
    let original = fixture("targets");
    let mut empty = original.clone();
    empty["targets"] = json!([]);
    assert!(!accepts(&empty));
    let mut missing_environment = original.clone();
    missing_environment["targets"][0]
        .as_object_mut()
        .unwrap()
        .remove("env");
    assert_eq!(
        target_issues(&missing_environment),
        BTreeSet::from(["binding_requires_environment"])
    );
    let mut duplicate = original.clone();
    duplicate["targets"][1] = original["targets"][0].clone();
    duplicate["targets"][1]["id"] = json!("different-label");
    assert_eq!(
        target_issues(&duplicate),
        BTreeSet::from(["duplicate_selection"])
    );
    let mut missing_graph = original;
    missing_graph["targets"][0]
        .as_object_mut()
        .unwrap()
        .remove("graph");
    assert!(!accepts(&missing_graph));
    // Different aliases resolving to one physical tuple also need adapter/registry
    // evidence; these pure authored documents do not claim such live resolution.
}

#[test]
fn native_assets_are_relative_snapshots_and_not_embedded_shell_or_sql_bodies() {
    let original = fixture("change");
    for path in [
        "/etc/passwd",
        "../payload.json",
        "a/../payload.json",
        "a//b",
        "C:/payload.json",
        "a\\b",
        "./payload.json",
        "payload\0.json",
    ] {
        let mut value = original.clone();
        value["steps"][0]["operation"]["payload"]["file"] = json!(path);
        assert!(!accepts(&value), "{path:?}");
    }
    for field in ["sql", "shell", "command", "url"] {
        let mut value = original.clone();
        value["steps"][0]["operation"]["payload"][field] = json!("unregistered body");
        assert!(!accepts(&value));
    }
}

#[test]
fn expected_failures_require_exact_phase_code_effect_and_nonzero_exit() {
    let original = fixture("test_suite");
    for missing in ["phase", "exit_code", "diagnostic_code", "effect"] {
        let mut value = original.clone();
        value["scenarios"][1]["expectations"][0]
            .as_object_mut()
            .unwrap()
            .remove(missing);
        assert!(!accepts(&value), "missing {missing}");
    }
    let mut any_failure = original.clone();
    any_failure["scenarios"][1]["expectations"][0]["exit_code"] = json!(0);
    assert!(!accepts(&any_failure));
    let mut shell = original.clone();
    shell["scenarios"][0]["runner"]["shell"] = json!("echo done");
    assert!(!accepts(&shell));
    let mut cleanup = original;
    cleanup["scenarios"][0]["cleanup"]
        .as_object_mut()
        .unwrap()
        .remove("ownership_ref");
    assert!(!accepts(&cleanup));
}

#[test]
fn input_defaults_cannot_hide_secrets_outputs_or_cross_phase_references() {
    let original = fixture("change");
    assert!(source_issues(&original).is_empty());
    for default in [
        json!({"kind":"secret","name":"credential"}),
        json!({"kind":"step_output","step":["write"],"pointer":"/id"}),
        json!({"kind":"resource","name":"orders"}),
    ] {
        let mut value = original.clone();
        value["inputs"][0]["default"] = default;
        assert!(accepts(&value));
        assert!(source_issues(&value).contains("hidden_default_dependency"));
    }
    let mut value = original.clone();
    value["inputs"].as_array_mut().unwrap().push(json!({"name":"plan_limit","type":{"schema":"types/count","pointer":""},"phase":"plan","required":true}));
    value["inputs"][0]["default"] = json!({"kind":"input","name":"plan_limit"});
    assert!(source_issues(&value).contains("input_phase_mismatch"));
    value["inputs"][0]["default"] = json!({"kind":"input","name":"not_declared"});
    assert!(source_issues(&value).contains("undeclared_input"));
}

#[test]
fn atomic_resources_and_batch_bindings_require_explicit_semantic_validation() {
    let mut value = fixture("change");
    value["steps"] = json!([atomic("atomic"), batch()]);
    assert!(valid(&value));
    assert!(source_issues(&value).is_empty());
    let mut wrong_resource = value.clone();
    wrong_resource["steps"][0]["steps"][0]["operation"]["resource"] = json!("other-db");
    assert!(source_issues(&wrong_resource).contains("atomic_resource_mismatch"));
    assert!(source_issues(&wrong_resource).contains("undeclared_resource"));
    let mut forbidden = value.clone();
    forbidden["steps"][0]["steps"][0]["operation"]["transaction"] = json!("forbidden");
    assert!(source_issues(&forbidden).contains("atomic_transaction_forbidden"));
    let mut shadowed = value;
    shadowed["steps"][1]["bindings"]["row"] = json!({"kind":"literal","value":10});
    assert!(source_issues(&shadowed).contains("item_input_shadowed"));
}

#[test]
fn registered_payload_slots_and_schema_pointers_are_not_unchecked_names() {
    let original = fixture("change");
    let mut value = original.clone();
    value["steps"][0]["operation"]["payload"]["bindings"]["not/a/pointer"] =
        json!({"kind":"literal","value":1});
    assert!(!accepts(&value));
    let mut value = original;
    value["inputs"][0]["type"]["pointer"] = json!("/invalid~escape");
    assert!(!accepts(&value));
    // Whether an otherwise valid pointer is a registered typed slot is tied to
    // its exact locked operation schema, not proved by the common carrier.
}

#[test]
fn source_map_fixtures_preserve_raw_utf8_ranges_and_unicode_scalar_columns() {
    let cases: Value =
        serde_json::from_str(include_str!("../fixtures/source-map-cases.json")).unwrap();
    let schema =
        serde_json::to_value(schema_for!(migra_contracts::domain::SourceMapEntry)).unwrap();
    let validator = jsonschema::draft202012::options().build(&schema).unwrap();
    for case in cases.as_array().unwrap() {
        let source = case["source"].as_str().unwrap();
        assert_eq!(normalize(source.as_bytes()).unwrap(), case["normalized"]);
        let actual = migra_authoring::toml::parse(source.as_bytes(), Default::default()).unwrap();
        assert_eq!(actual.value, case["normalized"]);
        for (index, entry) in case["entries"].as_array().unwrap().iter().enumerate() {
            assert!(validator.is_valid(entry));
            let parsed: migra_contracts::domain::SourceMapEntry =
                serde_json::from_value(entry.clone()).unwrap();
            let actual_range = &actual
                .source_map
                .iter()
                .find(|mapped| mapped.pointer == entry["pointer"].as_str().unwrap())
                .unwrap()
                .ranges[0];
            assert_eq!(
                actual_range.raw_start.to_string(),
                parsed.primary.raw_start.0
            );
            assert_eq!(actual_range.raw_end.to_string(), parsed.primary.raw_end.0);
            assert_eq!(actual_range.line.to_string(), parsed.primary.line.0);
            assert_eq!(actual_range.column.to_string(), parsed.primary.column.0);
            assert_eq!(serde_json::to_value(parsed).unwrap(), *entry);
            let location = &entry["primary"];
            let start: usize = location["raw_start"].as_str().unwrap().parse().unwrap();
            let end: usize = location["raw_end"].as_str().unwrap().parse().unwrap();
            assert!(start <= end && end <= source.len());
            assert!(source.is_char_boundary(start) && source.is_char_boundary(end));
            assert_eq!(
                &source[start..end],
                case["raw_values"][index].as_str().unwrap()
            );
            let prefix = &source[..start];
            let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
            let column = prefix.rsplit('\n').next().unwrap().chars().count() + 1;
            assert_eq!(line.to_string(), location["line"].as_str().unwrap());
            assert_eq!(column.to_string(), location["column"].as_str().unwrap());
            assert!(
                case["normalized"]
                    .pointer(entry["pointer"].as_str().unwrap())
                    .is_some()
            );
        }
        let mut zero_line = case["entries"][0].clone();
        zero_line["primary"]["line"] = json!("0");
        assert!(!validator.is_valid(&zero_line));
    }
    // Independent acceptance data now exercise the production source mapper.
}
