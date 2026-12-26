#![cfg(feature = "schema")]

#[path = "support/catalog.rs"]
mod catalog_support;

use migra_contracts::{cli::*, commands::*};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

fn source() -> CommandRegistrySource {
    let value = catalog_support::toml_value(include_str!("../catalog/commands.toml")).unwrap();
    serde_json::from_value(value).unwrap()
}

fn parameters<'a>(
    source: &'a CommandRegistrySource,
    command: &'a CommandDeclaration,
) -> Vec<&'a ParameterDeclaration> {
    source
        .common_parameters
        .iter()
        .chain(
            command
                .parameter_sets
                .iter()
                .flat_map(|name| source.parameter_sets.get(name).unwrap()),
        )
        .chain(&command.parameters)
        .collect()
}

fn validate_registry(source: &CommandRegistrySource) -> Result<(), String> {
    if source.api_version != 1 || source.support != CommandSupport::Specified {
        return Err("support/version".into());
    }
    let mut ids = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for command in &source.commands {
        if !ids.insert(command.id) || !paths.insert(command.path.clone()) {
            return Err("duplicate command".into());
        }
        let expected = COMMAND_PATHS
            .iter()
            .find(|(id, _)| *id == command.id)
            .ok_or("unmapped command")?;
        if expected
            .1
            .iter()
            .copied()
            .ne(command.path.iter().map(String::as_str))
        {
            return Err("command/path mismatch".into());
        }
        let profile = source
            .profiles
            .get(&command.profile)
            .ok_or("missing profile")?;
        if command
            .parameter_sets
            .iter()
            .any(|key| !source.parameter_sets.contains_key(key))
        {
            return Err("missing parameter set".into());
        }
        let mut fields = BTreeMap::new();
        let mut spellings = BTreeSet::new();
        for parameter in parameters(source, command) {
            if !parameter.field_path.starts_with('/') {
                return Err("duplicate field".into());
            }
            if let Some(previous) = fields.insert(&parameter.field_path, parameter) {
                // Different flag presences may select distinct values of one
                // tagged union. Supplying both is a semantic duplicate at parse
                // time; declaring both alternatives is valid static discovery.
                // A constant flag may also name one declared value of the
                // unbound enum flag for the same discriminator.
                let shorthand = |enumerated: &ParameterDeclaration, constant: &DefaultValue| {
                    enumerated.kind == ScalarKind::Enum
                        && matches!(constant, DefaultValue::String(value) if enumerated.enum_values.contains(value))
                };
                match (&previous.binding, &parameter.binding) {
                    (
                        Some(ParameterBinding::Constant { value: left }),
                        Some(ParameterBinding::Constant { value: right }),
                    ) if left != right => {}
                    (None, Some(ParameterBinding::Constant { value }))
                        if shorthand(previous, value) => {}
                    (Some(ParameterBinding::Constant { value }), None)
                        if shorthand(parameter, value) => {}
                    _ => return Err("duplicate field".into()),
                }
            }
            let spelling = match &parameter.spelling {
                ParameterSpelling::Flag { long } => {
                    if !long.starts_with("--")
                        || !long[2..]
                            .bytes()
                            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'-')
                    {
                        return Err("noncanonical flag".into());
                    }
                    long.clone()
                }
                ParameterSpelling::Positional { index, variadic } => {
                    if *variadic
                        && (!matches!(command.id, CommandId::Help | CommandId::Schema)
                            || *index != 0
                            || parameter.field_path != "/body/path"
                            || parameter.kind != ScalarKind::String)
                    {
                        return Err(format!("unexpected variadic in {:?}", command.id));
                    }
                    format!("positional:{index}")
                }
                ParameterSpelling::StructuredOnly => continue,
            };
            if !spellings.insert(spelling) {
                return Err("duplicate spelling".into());
            }
            if (parameter.kind == ScalarKind::Enum) == parameter.enum_values.is_empty() {
                return Err("invalid enum values".into());
            }
        }
        if command
            .output_modes
            .contains(&migra_contracts::OutputMode::Jsonl)
            != (command.id == CommandId::RunEvents)
        {
            return Err("stream mode".into());
        }
        if [
            CommandId::Help,
            CommandId::Version,
            CommandId::Schema,
            CommandId::Completion,
        ]
        .contains(&command.id)
            && (!profile.services.is_empty()
                || !profile.permissions.is_empty()
                || profile
                    .effects
                    .iter()
                    .any(|effect| effect.kind != migra_contracts::EffectKind::StaticRead))
        {
            return Err("static discovery effect".into());
        }
    }
    if ids.len() != COMMAND_PATHS.len() {
        return Err("missing command".into());
    }
    Ok(())
}

#[test]
fn independent_leaf_inventory_covers_the_entire_agreed_cli_surface() {
    // Independent task-oriented inventory, not derived from the association macro.
    let expected = [
        ("", "--help version update schema capabilities completion init doctor inspect status diff apply verify"),
        ("env", "list show create update remove bind unbind"),
        ("target", "list show register update remove authorize"),
        ("adapter", "list show check install"),
        ("context", "show set clear"),
        ("worktree", "list link unlink"),
        ("change", "new show edit rebase split remove build"),
        ("source", "compose check show"),
        ("document", "check format upgrade"),
        ("lock", "check update"),
        ("plan", "create show list export"),
        ("test", "run list show"),
        ("run", "list show events wait reconcile resume cancel"),
        ("worker", "serve show"),
        ("request", "show"),
        ("artifact", "list show import export publish"),
        ("squash", "create check show explain publish retire restore-source"),
        ("waiver", "request issue list show revoke"),
        ("policy", "show check"),
        ("report", "create"),
    ].into_iter().flat_map(|(group, leaves)| leaves.split_whitespace().map(move |leaf| if group.is_empty() { leaf.into() } else { format!("{group} {leaf}") })).collect::<BTreeSet<String>>();
    let actual = COMMAND_PATHS
        .iter()
        .map(|(_, path)| path.join(" "))
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
    let registry = source();
    validate_registry(&registry).unwrap();
    assert_eq!(registry.commands.len(), expected.len());
}

#[test]
fn registry_mutants_are_rejected_instead_of_silently_reducing_support() {
    let original = source();
    let mut mutants = Vec::new();
    let mut missing = original.clone();
    missing.commands.pop();
    mutants.push(missing);
    let mut duplicate = original.clone();
    duplicate.commands.push(duplicate.commands[0].clone());
    mutants.push(duplicate);
    let mut wrong_path = original.clone();
    wrong_path.commands[0].path = vec!["apply".into()];
    mutants.push(wrong_path);
    let mut bad_profile = original.clone();
    bad_profile.commands[0].profile = "missing".into();
    mutants.push(bad_profile);
    let mut effect = original.clone();
    effect
        .profiles
        .get_mut("static")
        .unwrap()
        .services
        .push(ServiceRequirement {
            service: ServiceKind::TargetExecutor,
            when: None,
        });
    mutants.push(effect);
    let mut invented = original.clone();
    invented.support = CommandSupport::Implemented;
    mutants.push(invented);
    let mut stream = original.clone();
    stream.commands[0]
        .output_modes
        .push(migra_contracts::OutputMode::Jsonl);
    mutants.push(stream);
    let mut duplicate_flag = original.clone();
    duplicate_flag.commands[0]
        .parameters
        .push(duplicate_flag.common_parameters[0].clone());
    mutants.push(duplicate_flag);
    for mutant in mutants {
        assert!(validate_registry(&mutant).is_err());
    }
}

#[test]
fn command_syntax_preserves_arbitrary_environments_and_versionless_toml() {
    let registry = source();
    assert!(
        !registry.syntax.prefix_abbreviations
            && !registry.syntax.auto_correct_dispatch
            && !registry.syntax.short_aliases
    );
    assert_eq!(
        registry.syntax.environment_names,
        EnvironmentNamePolicy::OpaqueCaseSensitiveUnicode
    );
    assert_eq!(
        registry.syntax.authored_document_format,
        AuthoredFormat::Toml
    );
    assert_eq!(registry.syntax.default_config, "migra.toml");
    assert_eq!(registry.syntax.default_lock, "migra.lock.json");
    assert_eq!(
        (
            registry.exit_policy.kind.as_str(),
            registry.exit_policy.revision
        ),
        ("migra.assessment_policy", 1)
    );
    assert_eq!(
        (
            registry.output_policy.kind.as_str(),
            registry.output_policy.revision
        ),
        ("migra.output_policy", 1)
    );
    assert_eq!(registry.completion_source, CompletionSource::StaticOnly);
    assert_eq!(
        registry.capability_source,
        CapabilitySource::StaticDeclarationAndFixedManifestRequirements
    );
    assert_eq!(registry.example_requests_file, "fixtures/cli-requests.json");
    assert_eq!(
        registry.syntax.inline_config_version_fields,
        ["dsl_version", "version", "config_version", "schema_version"]
    );
    let validator = jsonschema::validator_for(
        &serde_json::to_value(schemars::schema_for!(EnvCreateInput)).unwrap(),
    )
    .unwrap();
    for name in [
        "preview/alice",
        "고객/서울 α",
        "QA-eu-17",
        "prod",
        "Prod",
        "任意の環境",
    ] {
        assert!(validator.is_valid(&json!({"name":name})));
    }
}

macro_rules! check_all_schema_types {
    ($($name:ident [$($path:literal),+] $input:ty => $data:ty;)*) => {
        #[test]
        fn every_leaf_has_typed_request_and_result_schemas() {
            $(let input = serde_json::to_value(schemars::schema_for!(CliRequest<$input>)).unwrap();
              let output = serde_json::to_value(schemars::schema_for!(migra_contracts::ResultEnvelope<$data>)).unwrap();
              jsonschema::draft202012::meta::validate(&input).unwrap();
              jsonschema::draft202012::meta::validate(&output).unwrap();
              jsonschema::validator_for(&input).unwrap();
              jsonschema::validator_for(&output).unwrap();
              assert_eq!(<binding::$name as CommandContract>::PATH, &[$($path),+]);)*
        }
        fn request_schemas() -> BTreeMap<String, Value> {
            let mut schemas = BTreeMap::new();
            $(let mut input = serde_json::to_value(schemars::schema_for!(CliRequest<$input>)).unwrap();
              input["properties"]["command"]["const"] = json!([$($path),+]);
              schemas.insert([$($path),+].join(" "),input);)*
            schemas
        }
    };
}
migra_contracts::for_each_cli_command!(check_all_schema_types);

#[test]
fn every_leaf_accepts_an_independent_request_and_rejects_protocol_mutations() {
    let schemas = request_schemas();
    let fixtures: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/cli-requests.json")).unwrap();
    let mut covered = BTreeSet::new();
    for mut fixture in fixtures {
        let path = fixture["command"]
            .as_array()
            .unwrap()
            .iter()
            .map(|part| part.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(covered.insert(path.clone()), "duplicate fixture {path}");
        fixture["api_version"] = json!(1);
        let validator = jsonschema::validator_for(&schemas[&path]).unwrap();
        let errors = validator
            .iter_errors(&fixture)
            .map(|error| error.to_string())
            .collect::<Vec<_>>();
        assert!(errors.is_empty(), "fixture {path}: {errors:?}");
        let mut wrong_version = fixture.clone();
        wrong_version["api_version"] = json!(2);
        let mut wrong_command = fixture.clone();
        wrong_command["command"] = json!(["not-a-command"]);
        let mut unknown_outer = fixture.clone();
        unknown_outer["unknown_semantics"] = json!(true);
        let mut unknown_body = fixture.clone();
        unknown_body["body"]["unknown_semantics"] = json!(true);
        for mutant in [wrong_version, wrong_command, unknown_outer, unknown_body] {
            assert!(!validator.is_valid(&mutant), "accepted mutation for {path}");
        }
    }
    assert_eq!(covered, schemas.keys().cloned().collect());
}

#[test]
fn structured_examples_remain_typed_and_command_bound() {
    assert!(accepts::<CommandExampleRequest>(
        json!({"api_version":1,"command":["apply"],"body":{"plan":{"type":"stored","plan_id":"p1"}}})
    ));
    assert!(!accepts::<CommandExampleRequest>(
        json!({"api_version":1,"command":["version"],"body":{"plan":{"type":"stored","plan_id":"p1"}}})
    ));
    assert!(!accepts::<CommandExampleRequest>(
        json!({"api_version":1,"command":["unknown"],"body":{}})
    ));
}

fn accepts<T: schemars::JsonSchema>(value: Value) -> bool {
    let schema = serde_json::to_value(schemars::schema_for!(T)).unwrap();
    jsonschema::validator_for(&schema).unwrap().is_valid(&value)
}

#[test]
fn input_unions_and_flag_only_meanings_have_no_implicit_runtime_fallback() {
    assert!(accepts::<ApplyInput>(
        json!({"plan":{"type":"stored","plan_id":"plan_42"}})
    ));
    for value in [
        json!({"plan":{"type":"stored","plan_id":"plan_42","plan_file":"other"}}),
        json!({"plan":{"type":"file","plan_file":"p.json"},"env":"prod"}),
        json!({"plan":{"type":"plan_set","id":"set"}}),
        json!({"plan":{"type":"stored","plan_id":"plan_42"},"runner":null}),
    ] {
        assert!(!accepts::<ApplyInput>(value));
    }
    assert!(accepts::<LockUpdateInput>(
        json!({"if_revision":"lock7","update":{"type":"cli","version":"1.2.3"}})
    ));
    assert!(!accepts::<LockUpdateInput>(
        json!({"if_revision":"lock7","update":{"type":"cli","version":"1.2.3","requirements":[]}})
    ));
    assert!(!accepts::<TargetUpdateInput>(
        json!({"target":"t","if_revision":"r","name":null})
    ));
    assert!(!accepts::<ValuesInput>(
        json!({"type":"inline","values":{"password":"plain-secret"}})
    ));
    assert!(!accepts::<SourceEdit>(
        json!({"start_byte":9007199254740993_u64,"end_byte":"4","replacement_utf8":"x"})
    ));
    assert!(!accepts::<ChangeEdit>(
        json!({"type":"patch","patch_format":"json_patch","edits":[]})
    ));
    assert!(!accepts::<TargetUpdateInput>(
        json!({"target":"t","if_revision":"r"})
    ));
    assert!(!accepts::<TargetRegisterInput>(
        json!({"name":"n","adapter":"postgres","connection_ref":"secret-ref/v1","scope_refs":["s","s"]})
    ));
    assert!(!accepts::<ChangeSplitInput>(
        json!({"draft":"d","if_revision":"r","parts":[]})
    ));
    assert!(!accepts::<CapabilityInput>(
        json!({"selection":{"env":"preview/alice"}})
    ));
    assert!(accepts::<CapabilityInput>(
        json!({"live":true,"selection":{"env":"preview/alice"}})
    ));
    assert!(accepts::<SchemaInput>(
        json!({"type":"document","kind":"project"})
    ));
    assert!(!accepts::<SchemaInput>(
        json!({"type":"document","kind":"change"})
    ));
    assert!(!accepts::<SchemaInput>(
        json!({"type":"document","kind":"project","document_version":null})
    ));
    assert!(!accepts::<PlanCreateInput>(
        json!({"intent":{"type":"adopt","squash":"s"},"selection":{"type":"targets","targets":[{"id":"a","target":"t","scope":"s","graph":"g"}]}})
    ));
    assert!(!accepts::<PlanCreateInput>(
        json!({"intent":{"type":"forward"},"selection":{"type":"storage"}})
    ));
}

#[test]
fn omitted_input_and_required_nullable_output_are_distinct() {
    assert!(accepts::<CapabilityInput>(json!({})));
    assert!(accepts::<PageInput>(json!({})));
    assert!(!accepts::<PageInput>(json!({"limit":0})));
    assert!(!accepts::<PageInput>(json!({"limit":null})));
    assert!(accepts::<ContextView>(
        json!({"worktree_id":"w","selection":{},"revision":null,"origin":"absent"})
    ));
    assert!(!accepts::<ContextView>(
        json!({"worktree_id":"w","selection":{},"origin":"absent"})
    ));
    assert!(!accepts::<CompletionData>(
        json!({"shell":"bash","content":"x","installed":true})
    ));
    assert!(!accepts::<DoctorData>(
        json!({"gate":{"checks":[],"checked_layers":[],"unchecked_layers":[]},"observations":[],"repairs_performed":true})
    ));
}

#[test]
fn semantic_field_duplicates_are_errors_even_when_values_match() {
    #[derive(Clone, Copy, PartialEq)]
    enum Origin {
        Flag,
        Input,
        TargetsFile,
    }
    fn no_duplicates(fields: &[(&str, Origin, &str)]) -> bool {
        let mut seen = BTreeMap::new();
        fields
            .iter()
            .all(|(path, origin, value)| seen.insert(*path, (*origin, *value)).is_none())
    }
    assert!(!no_duplicates(&[
        ("/body/plan/plan_id", Origin::Flag, "p"),
        ("/body/plan/plan_id", Origin::Input, "p")
    ]));
    assert!(!no_duplicates(&[
        ("/body/selection/targets", Origin::TargetsFile, "same"),
        ("/body/selection/targets", Origin::Input, "same")
    ]));
    assert!(no_duplicates(&[
        ("/body/plan/plan_id", Origin::Input, "p"),
        ("/options/output", Origin::Flag, "json")
    ]));
    let registry = source();
    assert_eq!(
        registry.syntax.flag_and_input_same_field,
        SemanticDuplicatePolicy::RejectEvenIfEqual
    );
    assert_eq!(
        registry.syntax.repeated_scalar,
        SemanticDuplicatePolicy::RejectEvenIfEqual
    );
    let apply = registry
        .commands
        .iter()
        .find(|command| command.id == CommandId::Apply)
        .unwrap();
    let flags = parameters(&registry, apply)
        .into_iter()
        .filter_map(|parameter| match &parameter.spelling {
            ParameterSpelling::Flag { long } => Some(long.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    for forbidden in [
        "--env",
        "--target",
        "--scope",
        "--graph",
        "--binding",
        "--to",
        "--force",
        "--yes",
    ] {
        assert!(!flags.contains(forbidden));
    }
    let build = registry
        .commands
        .iter()
        .find(|command| command.id == CommandId::ChangeBuild)
        .unwrap();
    let params = parameters(&registry,build).into_iter().find(|parameter| matches!(&parameter.spelling,ParameterSpelling::Flag{long} if long == "--params-file")).unwrap();
    assert_eq!(params.semantic_path.as_deref(), Some("/body/params"));
    let plan = registry
        .commands
        .iter()
        .find(|command| command.id == CommandId::PlanCreate)
        .unwrap();
    let scope = parameters(&registry,plan).into_iter().find(|parameter| matches!(&parameter.spelling,ParameterSpelling::Flag{long} if long == "--scope")).unwrap();
    assert!(
        scope
            .alternatives
            .iter()
            .any(|destination| destination.when_path == "/body/intent/type"
                && destination.equals == "scope"
                && destination.field_path == "/body/intent/scope")
    );
}

#[test]
fn source_edits_use_the_original_snapshot_and_utf8_byte_boundaries() {
    fn valid(source: &str, edits: &[(usize, usize, &str)]) -> bool {
        let mut previous: Option<(usize, usize)> = None;
        for &(start, end, _) in edits {
            if start > end
                || end > source.len()
                || !source.is_char_boundary(start)
                || !source.is_char_boundary(end)
            {
                return false;
            }
            if previous.is_some_and(|(old_start, old_end)| {
                start < old_end || (start == end && old_start == old_end && start == old_start)
            }) {
                return false;
            }
            previous = Some((start, end));
        }
        !edits.is_empty()
    }
    let original = "A가B"; // UTF-8 boundaries: 0, 1, 4, 5.
    assert!(valid(original, &[(1, 4, "name"), (4, 5, "tail")]));
    assert!(valid(original, &[(0, 0, "prefix"), (5, 5, "suffix")]));
    for edits in [
        vec![(2, 4, "x")],
        vec![(0, 4, "x"), (1, 5, "y")],
        vec![(1, 1, "a"), (1, 1, "b")],
        vec![(4, 5, "x"), (0, 1, "y")],
        vec![(0, 6, "x")],
        vec![(4, 1, "x")],
    ] {
        assert!(!valid(original, &edits));
    }
    // A replacement's new byte count never changes another edit's offsets.
    assert!(valid(
        original,
        &[(0, 1, "a much longer replacement"), (4, 5, "z")]
    ));
}

#[test]
fn schema_document_is_data_and_registry_has_no_executable_binding() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for file in ["src/commands.rs", "src/cli.rs"] {
        let source = fs::read_to_string(root.join(file)).unwrap();
        for forbidden in [
            "std::fs::",
            "std::net::",
            "std::process::Command",
            "tokio::",
            "clap::",
            "fn main(",
        ] {
            assert!(
                !source.contains(forbidden),
                "runtime boundary {file}: {forbidden}"
            );
        }
    }
}
