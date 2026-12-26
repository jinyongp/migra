//! Pure binding of arguments after an exact command path has been selected.
//! File/stdin bytes are supplied by the invocation reader; no I/O occurs here.
use migra_contracts::{cli::InvocationOptions, codec::CodecFailure, commands::*};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
};

pub struct BoundArguments {
    pub request: Value,
    pub options: InvocationOptions,
    pub services: Vec<ServiceKind>,
    pub input: Option<String>,
    /// Semantic checks belong to the selected application service, never a
    /// generic parser guessing project state, profile support or live authority.
    pub semantic_checks: Vec<String>,
}
#[derive(Clone, Debug)]
pub struct ArgumentFailure {
    pub cause: CodecFailure,
}
fn failure(spec: &CommandSpec, code: CodecErrorCode, field: Option<&str>) -> ArgumentFailure {
    ArgumentFailure {
        cause: CodecFailure {
            code,
            field: field.map(String::from),
            schema: Some(Box::new(spec.input.clone())),
            line: 0,
            column: 0,
        },
    }
}
fn default(value: &DefaultValue) -> Value {
    match value {
        DefaultValue::Bool(v) => json!(v),
        DefaultValue::String(v) => json!(v),
        DefaultValue::Uint32(v) => json!(v),
        DefaultValue::EmptyArray => json!([]),
        DefaultValue::EmptyObject => json!({}),
    }
}
fn present(value: Option<&Value>) -> bool {
    !matches!(value, None | Some(Value::Null) | Some(Value::Bool(false)))
}
fn write(root: &mut Value, path: &str, value: Value) -> Result<(), ()> {
    let mut parts = path
        .strip_prefix('/')
        .ok_or(())?
        .split('/')
        .map(|part| part.replace("~1", "/").replace("~0", "~"))
        .peekable();
    let mut target = root;
    while let Some(part) = parts.next() {
        let fields = target.as_object_mut().ok_or(())?;
        if parts.peek().is_none() {
            fields.insert(part, value);
            return Ok(());
        }
        target = fields.entry(part).or_insert_with(|| json!({}));
    }
    Err(())
}
fn scalar(
    spec: &CommandSpec,
    parameter: &ParameterSpec,
    raw: &str,
) -> Result<Value, ArgumentFailure> {
    let ty = match &parameter.value {
        ParameterValue::Scalar { scalar } => scalar,
        ParameterValue::Repeated { item } => item,
        ParameterValue::JsonOnly { .. } => {
            return Err(failure(
                spec,
                CodecErrorCode::InvalidType,
                Some(&parameter.field_path),
            ));
        }
    };
    let bad = || {
        failure(
            spec,
            CodecErrorCode::InvalidValue,
            Some(&parameter.field_path),
        )
    };
    if raw.contains('\0') {
        return Err(bad());
    }
    Ok(match ty.kind {
        ScalarKind::Bool => match raw {
            "true" => json!(true),
            "false" => json!(false),
            _ => return Err(bad()),
        },
        ScalarKind::Uint32 => {
            if raw.is_empty()
                || !raw.bytes().all(|b| b.is_ascii_digit())
                || (raw.len() > 1 && raw.starts_with('0'))
            {
                return Err(bad());
            }
            json!(raw.parse::<u32>().map_err(|_| bad())?)
        }
        ScalarKind::Enum => {
            if !ty.enum_values.iter().any(|value| value == raw) {
                return Err(bad());
            }
            json!(raw)
        }
        ScalarKind::Id | ScalarKind::Revision => {
            if raw.is_empty() || raw.chars().any(char::is_control) {
                return Err(bad());
            }
            json!(raw)
        }
        ScalarKind::Path | ScalarKind::Duration => {
            if raw.is_empty() {
                return Err(bad());
            }
            json!(raw)
        }
        ScalarKind::String => json!(raw),
    })
}
fn destination<'a>(
    parameter: &'a ParameterSpec,
    root: &Value,
) -> (&'a str, Option<&'a ParameterBinding>) {
    if let Some(alternative) = parameter.alternatives.iter().find(|alternative| {
        root.pointer(&alternative.when_path).and_then(Value::as_str)
            == Some(alternative.equals.as_str())
    }) {
        (&alternative.field_path, alternative.binding.as_ref())
    } else {
        (&parameter.field_path, parameter.binding.as_ref())
    }
}
fn tag(
    spec: &CommandSpec,
    root: &mut Value,
    path: &str,
    value: &str,
) -> Result<(), ArgumentFailure> {
    if root.pointer(path).is_some_and(|previous| previous != value) {
        return Err(failure(spec, CodecErrorCode::InvalidValue, Some(path)));
    }
    write(root, path, json!(value))
        .map_err(|_| failure(spec, CodecErrorCode::InvalidType, Some(path)))
}
/// Lex once without reading inputs or requiring fields that a document may fill.
pub(crate) fn scan(
    spec: &CommandSpec,
    arguments: &[OsString],
) -> Result<Vec<(usize, Value)>, ArgumentFailure> {
    if arguments.len() > 4096 {
        return Err(failure(spec, CodecErrorCode::ResourceLimit, None));
    }
    let arguments = arguments
        .iter()
        .map(|value| {
            value
                .to_str()
                .ok_or_else(|| failure(spec, CodecErrorCode::InvalidUtf8, None))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if arguments.iter().map(|v| v.len()).sum::<usize>() > 1_048_576 {
        return Err(failure(spec, CodecErrorCode::ResourceLimit, None));
    }
    let command = crate::clap_backend::selected(spec);
    let matches = command
        .try_get_matches_from(std::iter::once("migra").chain(arguments.iter().copied()))
        .map_err(|error| failure(spec, crate::clap_backend::error(error), None))?;
    let mut supplied = vec![];
    for (index, parameter) in spec.parameters.iter().enumerate() {
        if matches!(parameter.spelling, ParameterSpelling::StructuredOnly) {
            continue;
        }
        let id = format!("p{index}");
        if matches.value_source(&id) != Some(clap::parser::ValueSource::CommandLine) {
            continue;
        }
        if let (Some(values), Some(indices)) =
            (matches.get_many::<String>(&id), matches.indices_of(&id))
        {
            for (raw, order) in values.zip(indices) {
                supplied.push((order, index, scalar(spec, parameter, raw)?));
            }
        }
    }
    supplied.sort_by_key(|(order, _, _)| *order);
    Ok(supplied
        .into_iter()
        .map(|(_, index, value)| (index, value))
        .collect())
}
/// `structured` is one strict-decoded request document, and `targets` contains
/// only explicit already-admitted targets-file arrays named by supplied flags.
pub fn bind(
    spec: &CommandSpec,
    arguments: &[OsString],
    structured: Option<Value>,
    targets: &BTreeMap<String, Value>,
) -> Result<BoundArguments, ArgumentFailure> {
    let supplied = scan(spec, arguments)?;
    let original = structured.clone();
    let mut root =
        structured.unwrap_or_else(|| json!({"api_version":1,"command":spec.key.path,"body":{}}));
    if !root.is_object()
        || root
            .get("command")
            .is_some_and(|path| path != &json!(spec.key.path))
    {
        return Err(failure(
            spec,
            CodecErrorCode::InvalidValue,
            Some("/command"),
        ));
    }
    if root.get("command").is_none() {
        write(&mut root, "/command", json!(spec.key.path))
            .map_err(|_| failure(spec, CodecErrorCode::InvalidType, Some("/command")))?;
    }
    if root.get("body").is_none() {
        root["body"] = json!({});
    }
    // Explicit discriminator constants precede alternate-destination resolution;
    // flag order cannot select a different interpretation of --scope/--squash.
    for (index, value) in &supplied {
        let parameter = &spec.parameters[*index];
        if let Some(ParameterBinding::Constant { value: constant }) = &parameter.binding {
            if value != &Value::Bool(true) {
                return Err(failure(
                    spec,
                    CodecErrorCode::InvalidValue,
                    Some(&parameter.field_path),
                ));
            }
            let expected = default(constant);
            if root
                .pointer(&parameter.field_path)
                .is_some_and(|previous| previous != &expected)
            {
                return Err(failure(
                    spec,
                    CodecErrorCode::InvalidValue,
                    Some(&parameter.field_path),
                ));
            }
            write(&mut root, &parameter.field_path, expected).map_err(|_| {
                failure(
                    spec,
                    CodecErrorCode::InvalidType,
                    Some(&parameter.field_path),
                )
            })?;
        } else if parameter.field_path.ends_with("/type")
            && parameter.alternatives.is_empty()
            && parameter.binding.is_none()
        {
            write(&mut root, &parameter.field_path, value.clone()).map_err(|_| {
                failure(
                    spec,
                    CodecErrorCode::InvalidType,
                    Some(&parameter.field_path),
                )
            })?;
        }
    }
    // A flag nested under an object switch needs that switch (or the object
    // in structured input); alone it would turn the input on implicitly.
    for (index, _) in &supplied {
        let parameter = &spec.parameters[*index];
        for switch in &spec.parameters {
            if matches!(
                &switch.binding,
                Some(ParameterBinding::Constant {
                    value: DefaultValue::EmptyObject
                })
            ) && parameter
                .field_path
                .strip_prefix(switch.field_path.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
                && !supplied
                    .iter()
                    .any(|(other, _)| std::ptr::eq(&spec.parameters[*other], switch))
                && original
                    .as_ref()
                    .and_then(|original| original.pointer(&switch.field_path))
                    .is_none()
            {
                return Err(failure(
                    spec,
                    CodecErrorCode::MissingField,
                    Some(&switch.field_path),
                ));
            }
        }
    }
    let mut assigned = BTreeSet::new();
    for (index, value) in supplied {
        let parameter = &spec.parameters[index];
        let (path, binding) = destination(parameter, &root);
        let semantic = parameter.semantic_path.as_deref().unwrap_or(path);
        if original
            .as_ref()
            .and_then(|original| original.pointer(semantic))
            .is_some()
        {
            return Err(failure(spec, CodecErrorCode::DuplicateKey, Some(path)));
        }
        let repeated = matches!(parameter.value, ParameterValue::Repeated { .. })
            || matches!(
                parameter.spelling,
                ParameterSpelling::Positional { variadic: true, .. }
            );
        if !repeated && !assigned.insert(path.to_string()) {
            return Err(failure(spec, CodecErrorCode::DuplicateKey, Some(path)));
        }
        let value = match binding {
            // The switch already wrote its object; nested flags fill it.
            Some(ParameterBinding::Constant {
                value: DefaultValue::EmptyObject,
            }) if root.pointer(path).is_some_and(Value::is_object) => continue,
            Some(ParameterBinding::Constant { value: constant }) => default(constant),
            Some(ParameterBinding::RegisteredArtifact {}) => {
                json!({"type":"registered","id":value})
            }
            Some(ParameterBinding::WithVariant {
                discriminator_path,
                variant,
            }) => {
                tag(spec, &mut root, discriminator_path, variant)?;
                value
            }
            Some(ParameterBinding::TargetsFile {
                discriminator_path,
                variant,
            }) => {
                tag(spec, &mut root, discriminator_path, variant)?;
                let file = value
                    .as_str()
                    .ok_or_else(|| failure(spec, CodecErrorCode::InvalidType, Some(path)))?;
                let value = targets
                    .get(file)
                    .filter(|value| value.is_array())
                    .ok_or_else(|| failure(spec, CodecErrorCode::InvalidValue, Some(path)))?;
                value.clone()
            }
            None => value,
        };
        let value = if repeated {
            let mut values = root
                .pointer(path)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            values.push(value);
            Value::Array(values)
        } else {
            value
        };
        write(&mut root, path, value)
            .map_err(|_| failure(spec, CodecErrorCode::InvalidType, Some(path)))?;
    }
    for parameter in &spec.parameters {
        let (path, _) = destination(parameter, &root);
        if root.pointer(path).is_none()
            && let Some(value) = &parameter.default
        {
            write(&mut root, path, default(value))
                .map_err(|_| failure(spec, CodecErrorCode::InvalidType, Some(path)))?;
        }
    }
    for variant in &spec.default_variants {
        if root.pointer(&variant.discriminator_path).is_none() {
            write(
                &mut root,
                &variant.discriminator_path,
                json!(variant.variant),
            )
            .map_err(|_| {
                failure(
                    spec,
                    CodecErrorCode::InvalidType,
                    Some(&variant.discriminator_path),
                )
            })?;
        }
    }
    for parameter in &spec.parameters {
        let (path, _) = destination(parameter, &root);
        if parameter.required && root.pointer(path).is_none() {
            return Err(failure(spec, CodecErrorCode::MissingField, Some(path)));
        }
    }
    for constraint in &spec.constraints {
        let valid = match constraint {
            InputConstraint::ExactlyOne { paths } => {
                paths
                    .iter()
                    .filter(|path| present(root.pointer(path)))
                    .count()
                    == 1
            }
            InputConstraint::AtMostOne { paths } => {
                paths
                    .iter()
                    .filter(|path| present(root.pointer(path)))
                    .count()
                    <= 1
            }
            InputConstraint::Requires {
                if_path,
                then_paths,
            } => {
                !present(root.pointer(if_path))
                    || then_paths.iter().all(|path| present(root.pointer(path)))
            }
            InputConstraint::ForbiddenWhen {
                if_path,
                forbidden_paths,
            } => {
                !present(root.pointer(if_path))
                    || forbidden_paths
                        .iter()
                        .all(|path| !present(root.pointer(path)))
            }
            InputConstraint::SemanticCheck { .. } => true,
        };
        if !valid {
            return Err(failure(spec, CodecErrorCode::InvalidValue, None));
        }
    }
    let input = root
        .pointer("/transport/input")
        .and_then(Value::as_str)
        .map(String::from);
    if input.as_deref() == Some("-") {
        if root.pointer("/options/interactive") == Some(&Value::Bool(true)) {
            return Err(failure(
                spec,
                CodecErrorCode::InvalidValue,
                Some("/options/interactive"),
            ));
        }
        write(&mut root, "/options/no_input", json!(true))
            .map_err(|_| failure(spec, CodecErrorCode::InvalidType, Some("/options/no_input")))?;
    }
    let options = serde_json::from_value(root.get("options").cloned().unwrap_or_else(|| json!({})))
        .map_err(|_| failure(spec, CodecErrorCode::InvalidValue, Some("/options")))?;
    let services = spec
        .services
        .iter()
        .filter(|requirement| {
            requirement
                .when
                .as_ref()
                .is_none_or(|path| present(root.pointer(path)))
        })
        .map(|requirement| requirement.service)
        .fold(Vec::new(), |mut services, service| {
            if !services.contains(&service) {
                services.push(service);
            }
            services
        });
    let fields = root
        .as_object_mut()
        .ok_or_else(|| failure(spec, CodecErrorCode::InvalidType, None))?;
    fields.remove("options");
    fields.remove("transport");
    let semantic_checks = spec
        .constraints
        .iter()
        .filter_map(|constraint| {
            if let InputConstraint::SemanticCheck { code, .. } = constraint {
                Some(code.clone())
            } else {
                None
            }
        })
        .collect();
    Ok(BoundArguments {
        request: root,
        options,
        services,
        input,
        semantic_checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{cli::CommandInput, protocol::ProtocolCodec, registry::BuiltinRegistry};

    fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
        BuiltinRegistry::load(|cause| CodecError {
            code: cause.code,
            diagnostics: vec![],
        })
        .unwrap()
    }
    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }
    fn spec<'a>(registry: &'a impl CommandRegistry, path: &[&str]) -> &'a CommandSpec {
        registry
            .lookup(
                &CommandKey {
                    executable: migra_contracts::Program::Migra,
                    path: path.iter().map(|v| (*v).into()).collect(),
                },
                1,
            )
            .unwrap()
    }
    fn code(result: Result<BoundArguments, ArgumentFailure>) -> CodecErrorCode {
        match result {
            Err(error) => error.cause.code,
            Ok(_) => panic!("expected rejection"),
        }
    }
    #[test]
    fn arbitrary_environment_and_transport_decode_to_real_command() {
        let registry = registry();
        let spec = spec(&registry, &["env", "create"]);
        let bound = bind(
            spec,
            &args(&["preview/team-한글", "--request-id=req-a", "--output=json"]),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(bound.options.output, migra_contracts::OutputMode::Json);
        assert!(bound.request.get("options").is_none());
        let bytes = serde_json::to_vec(&bound.request).unwrap();
        let decoded = ProtocolCodec::new(&registry)
            .decode_request(DecodeRequest {
                contract: ContractId {
                    kind: spec.input.id.clone(),
                    revision: spec.input.revision,
                },
                bytes: &bytes,
                limits: CodecLimits {
                    max_bytes: migra_contracts::UInt64Decimal("1048576".into()),
                    max_depth: 64,
                    max_items: migra_contracts::UInt64Decimal("65536".into()),
                },
            })
            .unwrap();
        let CommandInput::EnvCreate(value) = decoded.value else {
            panic!("wrong command")
        };
        assert_eq!(value.body.name, "preview/team-한글");
        assert_eq!(value.request_id.unwrap().0, "req-a");
    }
    #[test]
    fn repeated_scalars_and_structured_overlap_never_silently_override() {
        let registry = registry();
        let spec = spec(&registry, &["env", "create"]);
        assert_eq!(
            code(bind(
                spec,
                &args(&["a", "--output=json", "--output=json"]),
                None,
                &BTreeMap::new()
            )),
            CodecErrorCode::DuplicateKey
        );
        assert_eq!(
            code(bind(
                spec,
                &args(&["same"]),
                Some(json!({"body":{"name":"same"}})),
                &BTreeMap::new()
            )),
            CodecErrorCode::DuplicateKey
        );
        let bound = bind(
            spec,
            &args(&["--output=json"]),
            Some(json!({"body":{"name":"other"}})),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(bound.request["body"]["name"], "other");
    }
    #[test]
    fn constant_modes_reject_false_and_conflicting_discriminators() {
        let registry = registry();
        let spec = spec(&registry, &["document", "format"]);
        assert_eq!(
            code(bind(
                spec,
                &args(&["--check=false"]),
                None,
                &BTreeMap::new()
            )),
            CodecErrorCode::InvalidValue
        );
        assert_eq!(
            code(bind(
                spec,
                &args(&["--check", "--write"]),
                None,
                &BTreeMap::new()
            )),
            CodecErrorCode::InvalidValue
        );
        let bound = bind(
            spec,
            &args(&["--source-file=change.toml", "--check"]),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            bound.request.pointer("/body/mode/type"),
            Some(&json!("check"))
        );
    }
    #[test]
    fn alternate_destinations_are_independent_of_flag_order() {
        let registry = registry();
        let spec = spec(&registry, &["plan", "create"]);
        for values in [
            ["--scope", "scope-a", "--intent", "scope"],
            ["--intent", "scope", "--scope", "scope-a"],
        ] {
            let bound = bind(spec, &args(&values), None, &BTreeMap::new()).unwrap();
            assert_eq!(
                bound.request.pointer("/body/intent/scope"),
                Some(&json!("scope-a"))
            );
            assert!(bound.request.pointer("/body/selection").is_none());
        }
        let bound = bind(
            spec,
            &args(&["--squash=s-a", "--intent=prune"]),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            bound.request.pointer("/body/intent/scope"),
            Some(&json!({"type":"squash_hot_copies","squash_id":"s-a"}))
        );
    }
    #[test]
    fn adopt_existing_is_one_intent_and_never_combines_with_another() {
        let registry = registry();
        let spec = spec(&registry, &["plan", "create"]);
        for values in [
            &["--adopt-existing", "--target=t", "--scope=s", "--graph=g"][..],
            &[
                "--intent=adopt_existing",
                "--target=t",
                "--scope=s",
                "--graph=g",
            ][..],
        ] {
            let bound = bind(spec, &args(values), None, &BTreeMap::new()).unwrap();
            assert_eq!(
                bound.request.pointer("/body/intent"),
                Some(&json!({"type":"adopt_existing"}))
            );
            assert_eq!(
                bound.request.pointer("/body/selection"),
                Some(&json!({"type":"scalar","selection":{"target":"t","scope":"s","graph":"g"}}))
            );
        }
        for values in [
            &["--adopt-existing", "--intent=forward"][..],
            &["--intent=baseline", "--adopt-existing"][..],
            &["--adopt-existing", "--intent=adopt_existing"][..],
        ] {
            assert!(
                bind(spec, &args(values), None, &BTreeMap::new()).is_err(),
                "{values:?}"
            );
        }
        let bound = bind(
            spec,
            &args(&[
                "--adopt-existing",
                "--history-manifest=a.json",
                "--history-table-map=m.json",
                "--history-manifest=b.json",
            ]),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            bound.request.pointer("/body/intent"),
            Some(
                &json!({"type":"adopt_existing","history_manifests":["a.json","b.json"],
                "history_table_maps":["m.json"]})
            )
        );
        let bound = bind(
            spec,
            &args(&[
                "--adopt-existing",
                "--sqlx-migrations-dir=migrations",
                "--sqlx-history",
                "--sqlx-schema=app",
            ]),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            bound.request.pointer("/body/intent"),
            Some(&json!({"type":"adopt_existing",
                "sqlx":{"schema":"app","migrations_dir":"migrations"}}))
        );
        let bound = bind(
            spec,
            &args(&["--adopt-existing", "--sqlx-history"]),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(bound.request.pointer("/body/intent/sqlx"), Some(&json!({})));
        let bound = bind(
            spec,
            &args(&[
                "--adopt-existing",
                "--wrangler-config=app/wrangler.toml",
                "--wrangler-binding=DB",
                "--wrangler-env=staging",
                "--wrangler-applied-manifest=deploy.json",
            ]),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            bound.request.pointer("/body/intent/wrangler"),
            Some(&json!({"config_path":"app/wrangler.toml","binding":"DB",
                "env":"staging","applied_manifest_path":"deploy.json"}))
        );
        // The nested flags only refine --sqlx-history.
        for values in [
            &["--adopt-existing", "--sqlx-schema=app"][..],
            &["--adopt-existing", "--sqlx-migrations-dir=m"][..],
        ] {
            assert_eq!(
                code(bind(spec, &args(values), None, &BTreeMap::new())),
                CodecErrorCode::MissingField,
                "{values:?}"
            );
        }
        let structured = json!({"api_version":1,"command":["plan","create"],
            "body":{"intent":{"type":"forward"},"selection":{"type":"scalar","selection":{}}}});
        assert_eq!(
            code(bind(
                spec,
                &args(&["--adopt-existing"]),
                Some(structured),
                &BTreeMap::new()
            )),
            CodecErrorCode::InvalidValue
        );
    }
    #[test]
    fn wrangler_next_selects_the_forward_file_intent() {
        let registry = registry();
        let spec = spec(&registry, &["plan", "create"]);
        let bound = bind(
            spec,
            &args(&[
                "--wrangler-next=0002_b.sql",
                "--wrangler-expected-sha256=ab",
                "--wrangler-mode=maintenance",
                "--wrangler-applied-manifest=deploy.json",
                "--wrangler-allow-cascade=child",
                "--wrangler-allow-cascade=other",
                "--target=t",
            ]),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            bound.request.pointer("/body/intent"),
            Some(&json!({"type":"wrangler_forward","name":"0002_b.sql",
                "expected_sha256":"ab","mode":"maintenance",
                "applied_manifest_path":"deploy.json","allow_cascade":["child","other"]}))
        );
        let bound = bind(
            spec,
            &args(&["--wrangler-next=0002_b.sql"]),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            bound.request.pointer("/body/intent"),
            Some(&json!({"type":"wrangler_forward","name":"0002_b.sql"}))
        );
        for (values, intent) in [
            (
                &["--wrangler-through=0009_z.sql"][..],
                json!({"type":"wrangler_forward","through":"0009_z.sql"}),
            ),
            (
                &[
                    "--wrangler-next=0002_b.sql",
                    "--wrangler-through=0009_z.sql",
                ][..],
                json!({"type":"wrangler_forward","name":"0002_b.sql","through":"0009_z.sql"}),
            ),
        ] {
            let bound = bind(spec, &args(values), None, &BTreeMap::new()).unwrap();
            assert_eq!(bound.request.pointer("/body/intent"), Some(&intent));
        }
        for values in [
            &["--wrangler-through=a.sql", "--sql-source=sql.json"][..],
            &["--wrangler-through=a.sql", "--sql-through=b.sql"][..],
            &["--wrangler-next=a.sql", "--adopt-existing"][..],
            &["--wrangler-next=a.sql", "--intent=forward"][..],
            &["--wrangler-mode=online", "--intent=forward"][..],
        ] {
            assert!(
                bind(spec, &args(values), None, &BTreeMap::new()).is_err(),
                "{values:?}"
            );
        }
    }
    #[test]
    fn sql_flags_select_the_files_intent() {
        let registry = registry();
        let spec = spec(&registry, &["plan", "create"]);
        let bound = |values: &[&str]| bind(spec, &args(values), None, &BTreeMap::new());
        assert_eq!(
            bound(&[
                "--sql-source=sql.json",
                "--sql-next=007_labels.sql",
                "--sql-through=009_later.sql",
                "--sql-timeout-seconds=60",
                "--target=t",
            ])
            .unwrap()
            .request
            .pointer("/body/intent"),
            Some(&json!({"type":"sql_files","source_path":"sql.json",
                "file_name":"007_labels.sql","through_name":"009_later.sql",
                "timeout_seconds":60}))
        );
        assert_eq!(
            bound(&["--sql-source=sql.json", "--sql-through=009_later.sql"])
                .unwrap()
                .request
                .pointer("/body/intent"),
            Some(&json!({"type":"sql_files","source_path":"sql.json",
                "through_name":"009_later.sql"}))
        );
        assert_eq!(
            bound(&["--sql-source=sql.json", "--sql-down-to=0"])
                .unwrap()
                .request
                .pointer("/body/intent"),
            Some(&json!({"type":"sql_files","source_path":"sql.json","down_to":0}))
        );
        for values in [
            &["--sql-source=sql.json", "--sql-down-to=-1"][..],
            &["--sql-next=a.sql", "--adopt-existing"][..],
            &["--sql-through=a.sql", "--intent=forward"][..],
            &["--sql-source=sql.json", "--wrangler-next=a.sql"][..],
            &["--sql-timeout-seconds=60", "--intent=forward"][..],
        ] {
            assert!(bound(values).is_err(), "{values:?}");
        }
    }
    #[test]
    fn stdin_has_one_consumer_and_terminator_preserves_literal_values() {
        let registry = registry();
        let spec = spec(&registry, &["env", "create"]);
        let bound = bind(
            spec,
            &args(&["--input=-", "--", "--literal-name"]),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(bound.options.no_input);
        assert_eq!(bound.input.as_deref(), Some("-"));
        assert_eq!(bound.request["body"]["name"], "--literal-name");
        assert_eq!(
            code(bind(
                spec,
                &args(&["a", "--input=-", "--interactive"]),
                None,
                &BTreeMap::new()
            )),
            CodecErrorCode::InvalidValue
        );
    }
    #[test]
    fn unknown_input_is_not_echoed_into_failure_fields() {
        let registry = registry();
        let spec = spec(&registry, &["version"]);
        let error = match bind(spec, &args(&["--password=private"]), None, &BTreeMap::new()) {
            Err(error) => error,
            Ok(_) => panic!("expected rejection"),
        };
        assert_eq!(error.cause.code, CodecErrorCode::UnknownField);
        assert!(error.cause.field.is_none());
    }
}
