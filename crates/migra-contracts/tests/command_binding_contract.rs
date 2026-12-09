//! Syntax destination checks against the actual request schemas. The helpers
//! inspect declarations only; there is no argv parser, file loader or resolver.
#![cfg(feature = "schema")]

#[path = "support/catalog.rs"]
mod catalog_support;

use migra_contracts::{cli::*, commands::*};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn registry() -> CommandRegistrySource {
    serde_json::from_value(
        catalog_support::toml_value(include_str!("../catalog/commands.toml")).unwrap(),
    )
    .unwrap()
}

macro_rules! request_schemas {
    ($($name:ident [$($path:literal),+] $input:ty => $data:ty;)*) => {
        fn schemas() -> BTreeMap<String, Value> {
            BTreeMap::from([$(
                ([$($path),+].join(" "), serde_json::to_value(
                    schemars::schema_for!(CliRequest<$input>)).unwrap()),
            )*])
        }
    };
}
migra_contracts::for_each_cli_command!(request_schemas);

fn alternatives<'a>(root: &'a Value, node: &'a Value, output: &mut Vec<&'a Value>) {
    output.push(node);
    if let Some(reference) = node.get("$ref").and_then(Value::as_str) {
        let local = reference.strip_prefix('#').expect("offline local schema");
        let target = root.pointer(local).expect("resolved schema definition");
        // Request schema references are acyclic along the public field paths.
        alternatives(root, target, output);
    }
    for union in ["oneOf", "anyOf", "allOf"] {
        for nested in node[union].as_array().into_iter().flatten() {
            alternatives(root, nested, output);
        }
    }
}

fn destinations<'a>(root: &'a Value, path: &str) -> Vec<&'a Value> {
    if !path.starts_with('/') || path.contains("//") {
        return Vec::new();
    }
    descend(root, root, &path[1..])
}

fn descend<'a>(root: &'a Value, node: &'a Value, path: &str) -> Vec<&'a Value> {
    let mut current = vec![node];
    for part in path.split('/') {
        let key = part.replace("~1", "/").replace("~0", "~");
        let mut next = Vec::new();
        for node in current {
            let mut variants = Vec::new();
            alternatives(root, node, &mut variants);
            for candidate in variants {
                if let Some(target) = candidate["properties"].get(&key) {
                    next.push(target);
                }
            }
        }
        current = next;
    }
    current
}

fn accepts_at(root: &Value, path: &str, value: &Value) -> bool {
    destinations(root, path)
        .iter()
        .any(|node| accepts_node(root, node, value))
}

fn accepts_node(root: &Value, node: &Value, value: &Value) -> bool {
    let mut selected = node.clone();
    selected["$defs"] = root["$defs"].clone();
    jsonschema::validator_for(&selected)
        .unwrap()
        .is_valid(value)
}

fn variant_accepts_at(
    root: &Value,
    field: &str,
    discriminator: &str,
    variant: &str,
    value: &Value,
) -> bool {
    let Some((parent, tag)) = discriminator.rsplit_once('/') else {
        return false;
    };
    let Some(relative) = field.strip_prefix(&format!("{parent}/")) else {
        return false;
    };
    destinations(root, parent).iter().any(|node| {
        let mut candidates = Vec::new();
        alternatives(root, node, &mut candidates);
        candidates.into_iter().any(|candidate| {
            candidate["properties"].get(tag).is_some_and(|tag_schema| {
                accepts_node(root, tag_schema, &json!(variant))
                    && descend(root, candidate, relative)
                        .iter()
                        .any(|target| accepts_node(root, target, value))
            })
        })
    })
}

fn default_value(value: &DefaultValue) -> Value {
    match value {
        DefaultValue::Bool(value) => json!(value),
        DefaultValue::String(value) => json!(value),
        DefaultValue::Uint32(value) => json!(value),
        DefaultValue::EmptyArray => json!([]),
        DefaultValue::EmptyObject => json!({}),
    }
}

fn scalar(parameter: &ParameterDeclaration) -> Value {
    match parameter.kind {
        ScalarKind::Bool => json!(true),
        ScalarKind::Uint32 => json!(1),
        ScalarKind::Duration => json!("1s"),
        ScalarKind::Enum => json!(parameter.enum_values.first().unwrap()),
        ScalarKind::Id | ScalarKind::Revision => json!("reference-1"),
        ScalarKind::Path => json!("input.toml"),
        ScalarKind::String if parameter.field_path == "/body/update_sha256" => {
            json!(format!("sha256:{}", "a".repeat(64)))
        }
        ScalarKind::String if parameter.field_path == "/body/intent/expected_sha256" => {
            json!("a".repeat(64))
        }
        ScalarKind::String if parameter.field_path.ends_with("/expires_at") => {
            json!("2026-12-01T00:00:00Z")
        }
        ScalarKind::String => json!("1.2.3"),
    }
}

fn validate_binding(
    schema: &Value,
    parameter: &ParameterDeclaration,
    path: &str,
    binding: Option<&ParameterBinding>,
) -> Result<(), String> {
    if destinations(schema, path).is_empty() {
        return Err(format!("dangling destination {path}"));
    }
    let mut value = scalar(parameter);
    let is_variadic = matches!(
        parameter.spelling,
        ParameterSpelling::Positional { variadic: true, .. }
    );
    if parameter.repeated || is_variadic {
        value = json!([value]);
    }
    match binding {
        Some(ParameterBinding::Constant { value: constant }) => {
            if parameter.kind != ScalarKind::Bool {
                return Err("presence constant requires a boolean flag".into());
            }
            value = default_value(constant);
        }
        Some(ParameterBinding::WithVariant {
            discriminator_path,
            variant,
        }) => {
            if !variant_accepts_at(schema, path, discriminator_path, variant, &value) {
                return Err(format!("invalid variant {discriminator_path}={variant}"));
            }
        }
        Some(ParameterBinding::RegisteredArtifact {}) => {
            if parameter.kind != ScalarKind::Id {
                return Err("registered selector requires an opaque ID".into());
            }
            value = json!({"type":"registered","id":"reference-1"});
        }
        Some(ParameterBinding::TargetsFile {
            discriminator_path,
            variant,
        }) => {
            if parameter.kind != ScalarKind::Path || variant != "targets" {
                return Err("invalid explicit targets document binding".into());
            }
            // Independently specified decoded targets-file payload. No file is
            // opened by the production declarations or by this schema check.
            value = json!([{"id":"entry","target":"t","scope":"s","graph":"g"}]);
            if !variant_accepts_at(schema, path, discriminator_path, variant, &value) {
                return Err("targets file is bound to a different selection variant".into());
            }
        }
        None => {}
    }
    if !accepts_at(schema, path, &value) {
        return Err(format!("scalar/binding does not fit {path}: {value}"));
    }
    Ok(())
}

fn validate_destinations(registry: &CommandRegistrySource) -> Result<usize, String> {
    let schemas = schemas();
    let mut checked = 0;
    for command in &registry.commands {
        let key = command.path.join(" ");
        let schema = &schemas[&key];
        let parameters = registry
            .common_parameters
            .iter()
            .chain(
                command
                    .parameter_sets
                    .iter()
                    .flat_map(|set| &registry.parameter_sets[set]),
            )
            .chain(&command.parameters);
        for parameter in parameters {
            if !parameter.field_path.starts_with("/body/") {
                continue; // Transport and presentation fields have their own DTO.
            }
            validate_binding(
                schema,
                parameter,
                &parameter.field_path,
                parameter.binding.as_ref(),
            )
            .map_err(|error| format!("{key}: {error}"))?;
            checked += 1;
            if let Some(path) = &parameter.semantic_path
                && destinations(schema, path).is_empty()
            {
                return Err(format!("{key}: dangling semantic destination {path}"));
            }
            for alternative in &parameter.alternatives {
                if !accepts_at(schema, &alternative.when_path, &json!(alternative.equals)) {
                    return Err(format!("{key}: dangling alternative condition"));
                }
                validate_binding(
                    schema,
                    parameter,
                    &alternative.field_path,
                    alternative.binding.as_ref(),
                )
                .map_err(|error| format!("{key}: {error}"))?;
            }
        }
        for default in &command.default_variants {
            if !accepts_at(schema, &default.discriminator_path, &json!(default.variant)) {
                return Err(format!("{key}: invalid default discriminator"));
            }
        }
        for constraint in &command.constraints {
            let paths: Vec<&str> = match constraint {
                InputConstraint::ExactlyOne { paths } | InputConstraint::AtMostOne { paths } => {
                    paths.iter().map(String::as_str).collect()
                }
                InputConstraint::Requires {
                    if_path,
                    then_paths,
                } => std::iter::once(if_path.as_str())
                    .chain(then_paths.iter().map(String::as_str))
                    .collect(),
                InputConstraint::ForbiddenWhen {
                    if_path,
                    forbidden_paths,
                } => std::iter::once(if_path.as_str())
                    .chain(forbidden_paths.iter().map(String::as_str))
                    .collect(),
                InputConstraint::SemanticCheck { .. } => Vec::new(),
            };
            for path in paths {
                if destinations(schema, path).is_empty() {
                    return Err(format!("{key}: dangling constraint {path}"));
                }
            }
        }
    }
    Ok(checked)
}

#[test]
fn every_declared_cli_destination_and_binding_fits_its_actual_request_schema() {
    assert!(validate_destinations(&registry()).unwrap() >= 200);
}

#[test]
fn dangling_paths_missing_wrappers_and_invalid_tags_are_detected() {
    let original = registry();
    for (id, field, replacement, binding) in [
        (CommandId::RunList, "/body/page/limit", "/body/limit", None),
        (
            CommandId::DocumentFormat,
            "/body/mode/type",
            "/body/mode/check",
            None,
        ),
        (
            CommandId::Apply,
            "/body/plan/plan_id",
            "/body/plan/plan_id",
            Some(ParameterBinding::WithVariant {
                discriminator_path: "/body/plan/type".into(),
                variant: "latest".into(),
            }),
        ),
        (
            CommandId::Apply,
            "/body/plan/plan_id",
            "/body/plan/plan_id",
            Some(ParameterBinding::WithVariant {
                discriminator_path: "/body/plan/type".into(),
                variant: "file".into(),
            }),
        ),
        (
            CommandId::ArtifactShow,
            "/body/artifact",
            "/body/artifact",
            None,
        ),
    ] {
        let mut mutant = original.clone();
        let command = mutant
            .commands
            .iter_mut()
            .find(|command| command.id == id)
            .unwrap();
        // Copy shared declarations locally before mutating only this command.
        let mut parameters = command
            .parameter_sets
            .iter()
            .flat_map(|set| mutant.parameter_sets[set].clone())
            .collect::<Vec<_>>();
        parameters.extend(command.parameters.clone());
        command.parameter_sets.clear();
        command.parameters = parameters;
        let parameter = command
            .parameters
            .iter_mut()
            .find(|parameter| parameter.field_path == field)
            .unwrap();
        parameter.field_path = replacement.into();
        parameter.binding = binding;
        assert!(validate_destinations(&mutant).is_err(), "accepted {id:?}");
    }
}

#[test]
fn discovery_parameter_preserves_conditional_destinations_and_semantic_duplicate_scope() {
    let value = json!({
        "field_path":"/body/selection/selection/scope",
        "semantic_path":"/body/selection/selection/scope",
        "alternatives":[{"when_path":"/body/intent/type","equals":"scope","field_path":"/body/intent/scope"}],
        "binding":{"type":"with_variant","discriminator_path":"/body/selection/type","variant":"scalar"},
        "when":"/body/selection",
        "spelling":{"type":"flag","long":"--scope"},
        "value":{"type":"scalar","scalar":{"kind":"id","enum_values":[]}},
        "required":false,"source":"semantic","secret":"forbidden"
    });
    let decoded: ParameterSpec = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    let schema = serde_json::to_value(schemars::schema_for!(ParameterSpec)).unwrap();
    assert!(jsonschema::validator_for(&schema).unwrap().is_valid(&value));
}

#[test]
fn enum_presence_flags_and_adapter_version_have_explicit_request_meaning() {
    let registry = registry();
    let find = |id| {
        registry
            .commands
            .iter()
            .find(|command| command.id == id)
            .unwrap()
    };
    for (id, flag, path, variant) in [
        (
            CommandId::AdapterInstall,
            "--locked",
            "/body/type",
            "locked",
        ),
        (
            CommandId::DocumentFormat,
            "--check",
            "/body/mode/type",
            "check",
        ),
        (
            CommandId::DocumentFormat,
            "--write",
            "/body/mode/type",
            "write",
        ),
        (CommandId::LockCheck, "--cli", "/body/selector/type", "cli"),
    ] {
        let parameter = find(id).parameters.iter().find(|parameter| matches!(&parameter.spelling, ParameterSpelling::Flag { long } if long == flag)).unwrap();
        assert_eq!(parameter.field_path, path);
        assert_eq!(
            parameter.binding,
            Some(ParameterBinding::Constant {
                value: DefaultValue::String(variant.into())
            })
        );
    }
    for (id, flag, discriminator, variant) in [
        (CommandId::EnvBind, "--target", "/body/type", "database"),
        (
            CommandId::ChangeEdit,
            "--source-file",
            "/body/edit/type",
            "file_replacement",
        ),
        (
            CommandId::ChangeEdit,
            "--editor-profile",
            "/body/edit/type",
            "editor",
        ),
        (
            CommandId::ChangeBuild,
            "--params-file",
            "/body/params/type",
            "file",
        ),
        (
            CommandId::PlanCreate,
            "--values-file",
            "/body/values/type",
            "file",
        ),
        (CommandId::Apply, "--plan", "/body/plan/type", "stored"),
        (CommandId::Apply, "--plan-file", "/body/plan/type", "file"),
        (
            CommandId::ReportCreate,
            "--plan",
            "/body/subject/type",
            "plan",
        ),
        (
            CommandId::ReportCreate,
            "--run",
            "/body/subject/type",
            "run",
        ),
    ] {
        let parameter = find(id).parameters.iter().find(|parameter| matches!(&parameter.spelling, ParameterSpelling::Flag { long } if long == flag)).unwrap();
        assert_eq!(
            parameter.binding,
            Some(ParameterBinding::WithVariant {
                discriminator_path: discriminator.into(),
                variant: variant.into()
            })
        );
    }
    let lock = find(CommandId::LockUpdate);
    assert!(lock.constraints.iter().any(|constraint| matches!(constraint, InputConstraint::SemanticCheck { code, .. } if code == "adapter_exact_version_input")));
    let schema = &schemas()["lock update"];
    assert!(!jsonschema::validator_for(schema).unwrap().is_valid(&json!({"api_version":1,"command":["lock","update"],"body":{"if_revision":"r","update":{"type":"adapter","id":"postgres"}}})));
    assert!(jsonschema::validator_for(schema).unwrap().is_valid(&json!({"api_version":1,"command":["lock","update"],"body":{"if_revision":"r","update":{"type":"adapter","id":"postgres","version":"1.2.3"}}})));
}

#[test]
fn unresolved_artifact_arguments_stay_distinct_from_exact_refs() {
    let schema = &schemas()["verify"];
    let base = json!({"api_version":1,"command":["verify"],"body":{"selection":{},"contract_ref":{"type":"registered","id":"contract-1"},"predicates":["matches"]}});
    assert!(jsonschema::validator_for(schema).unwrap().is_valid(&base));
    let mut exact = base.clone();
    exact["body"]["contract_ref"] = json!({"type":"exact","artifact":{"kind":"migra.contract","format_revision":1,"digest":format!("sha256:{}","a".repeat(64)),"byte_length":"1"}});
    assert!(jsonschema::validator_for(schema).unwrap().is_valid(&exact));
    let mut invented = base;
    invented["body"]["contract_ref"] = json!("contract-1");
    assert!(
        !jsonschema::validator_for(schema)
            .unwrap()
            .is_valid(&invented)
    );
    let wrappers = registry()
        .commands
        .iter()
        .flat_map(|command| command.parameters.iter())
        .filter(|parameter| {
            matches!(
                parameter.binding,
                Some(ParameterBinding::RegisteredArtifact {})
            )
        })
        .count();
    assert!(wrappers >= 5);
}
