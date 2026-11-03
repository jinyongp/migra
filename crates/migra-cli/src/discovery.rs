//! Builtin static query handlers. No runtime provider or project discovery.
use crate::parse::ParseFailure;
use migra_contracts::{
    Nullable, Program, cli::*, codec::CodecFailure, commands::*, registry::BuiltinRegistry,
};
use std::collections::BTreeSet;

fn rejected(code: CodecErrorCode) -> ParseFailure {
    CodecFailure::from(code).into()
}
fn key(path: &[String]) -> CommandKey {
    CommandKey {
        executable: Program::Migra,
        path: path.to_vec(),
    }
}

fn scalar_label(value: &ScalarType) -> String {
    match value.kind {
        ScalarKind::Enum => value.enum_values.join("|"),
        ScalarKind::String => "value".into(),
        ScalarKind::Bool => "bool".into(),
        ScalarKind::Uint32 => "number".into(),
        ScalarKind::Duration => "duration".into(),
        ScalarKind::Id => "id".into(),
        ScalarKind::Revision => "revision".into(),
        ScalarKind::Path => "path".into(),
    }
}
fn parameter_label(parameter: &ParameterSpec) -> String {
    match &parameter.value {
        ParameterValue::Scalar { scalar } => scalar_label(scalar),
        ParameterValue::Repeated { item } => scalar_label(item),
        ParameterValue::JsonOnly { .. } => "JSON input".into(),
    }
}
pub fn help(registry: &impl CommandRegistry, path: &[String]) -> Result<HelpData, ParseFailure> {
    let specs: Vec<_> = registry
        .index()
        .iter()
        .filter(|spec| spec.key.path.starts_with(path))
        .cloned()
        .collect();
    if specs.is_empty() {
        return Err(rejected(CodecErrorCode::UnsupportedContract));
    }
    let exact = specs.iter().find(|spec| spec.key.path == path);
    let mut lines = vec![if path.is_empty() {
        "migra — migration planning and execution".into()
    } else {
        format!("migra {}", path.join(" "))
    }];
    if let Some(spec) = exact {
        lines.push(spec.summary.clone());
        let positionals: Vec<_> = spec
            .parameters
            .iter()
            .filter_map(|parameter| {
                if let ParameterSpelling::Positional { index, variadic } = parameter.spelling {
                    Some((index, parameter, variadic))
                } else {
                    None
                }
            })
            .collect();
        let mut positionals = positionals;
        positionals.sort_by_key(|(index, _, _)| *index);
        let mut usage = format!("Usage: migra {}", path.join(" "));
        for (_, parameter, variadic) in positionals {
            let label = parameter.field_path.rsplit('/').next().unwrap_or("value");
            let label = format!("{label}{}", if variadic { "..." } else { "" });
            usage.push_str(&if parameter.required {
                format!(" <{label}>")
            } else {
                format!(" [{label}]")
            });
        }
        usage.push_str(" [options]");
        lines.extend([String::new(), usage, String::new(), "Options".into()]);
        for parameter in &spec.parameters {
            if let ParameterSpelling::Flag { long } = &parameter.spelling {
                let boolean = matches!(&parameter.value, ParameterValue::Scalar { scalar } if scalar.kind == ScalarKind::Bool);
                let label = if parameter.field_path == "/options/output" {
                    let modes: Vec<_> = spec
                        .output_modes
                        .iter()
                        .map(|mode| match mode {
                            migra_contracts::OutputMode::Text => "text",
                            migra_contracts::OutputMode::Json => "json",
                            migra_contracts::OutputMode::Jsonl => "jsonl",
                        })
                        .collect();
                    format!("{long} <{}>", modes.join("|"))
                } else if boolean {
                    long.clone()
                } else {
                    format!("{long} <{}>", parameter_label(parameter))
                };
                lines.push(format!(
                    "  {label}{}",
                    if parameter.required {
                        " (required)"
                    } else {
                        ""
                    }
                ));
            }
        }
        lines.push("  --help".into());
    } else {
        lines.extend([String::new(), "Commands".into()]);
        let groups: BTreeSet<_> = specs
            .iter()
            .map(|spec| spec.key.path[path.len()].clone())
            .collect();
        for group in groups {
            let child_path: Vec<_> = path.iter().cloned().chain([group.clone()]).collect();
            let summary = specs
                .iter()
                .find(|spec| spec.key.path == child_path)
                .map(|spec| spec.summary.as_str());
            lines.push(match summary {
                Some(summary) => format!("  {group}  {summary}"),
                None => format!("  {group}  Browse commands"),
            });
        }
        let command = if path.is_empty() {
            "migra <command> --help".into()
        } else {
            format!("migra {} <command> --help", path.join(" "))
        };
        lines.extend([String::new(), format!("Run {command} for details.")]);
    }
    Ok(HelpData {
        path: path.to_vec(),
        text: lines.join("\n") + "\n",
        specs,
    })
}

pub fn schema<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    selection: &SchemaInput,
) -> Result<Option<SchemaData>, ParseFailure> {
    let mut command_spec = Nullable::Null;
    let selected_refs = match selection {
        SchemaInput::Index => None,
        SchemaInput::Command { path } => {
            let spec = registry.lookup(&key(path), 1)?;
            let mut refs = vec![spec.input.clone(), spec.output.clone()];
            if let Some(event) = &spec.event {
                refs.push(event.clone());
            }
            command_spec = Nullable::Value(spec.clone());
            Some(refs)
        }
        SchemaInput::Document {
            kind,
            document_version,
        } => {
            if document_version.is_some_and(|version| version.0 != 1) {
                return Err(rejected(CodecErrorCode::UnsupportedContract));
            }
            let id = match kind {
                DocumentKind::Project => "migra.project",
                DocumentKind::Fragment => "migra.fragment",
                DocumentKind::Change => "migra.change",
                DocumentKind::TestSuite => "migra.test_suite",
                DocumentKind::Values => "migra.values",
                DocumentKind::Targets => "migra.targets",
                DocumentKind::Ir => "migra.ir",
                DocumentKind::Candidate => "migra.candidate",
                DocumentKind::Plan => "migra.plan",
                DocumentKind::Lock => "migra.lock",
                DocumentKind::Adapter => "migra.adapter",
            };
            Some(vec![
                registry
                    .contract(&ContractId {
                        kind: id.into(),
                        revision: 1,
                    })
                    .map_err(|error| ParseFailure::from(CodecFailure::from(error)))?
                    .clone(),
            ])
        }
        // Operation payload schemas belong to the exact fixed manifest. Static
        // discovery must not initialize adapters or guess a project selection.
        SchemaInput::Operation { .. } => return Ok(None),
    };
    let entries = match selected_refs {
        Some(refs) => refs
            .iter()
            .map(|reference| {
                registry
                    .schema_document(reference)
                    .map_err(|error| ParseFailure::from(CodecFailure::from(error)))
            })
            .collect::<Result<Vec<_>, _>>()?,
        None => registry.schemas()?,
    };
    if entries.is_empty() {
        return Err(rejected(CodecErrorCode::UnresolvedSchema));
    }
    Ok(Some(SchemaData {
        selection: selection.clone(),
        entries,
        command_spec,
        source_profile: Nullable::Null,
        locked: false,
        origin: if matches!(
            selection,
            SchemaInput::Document {
                document_version: Some(_),
                ..
            }
        ) {
            SchemaOrigin::ExplicitVersion
        } else {
            SchemaOrigin::Builtin
        },
    }))
}

/// `None` delegates to the application's live/manifest-bound service. A static
/// handler never claims a specified capability has been implemented or verified.
pub fn dispatch<E: Fn(CodecFailure) -> CodecError>(
    request: &CommandInput,
    registry: &BuiltinRegistry<E>,
    version: impl FnOnce() -> Result<VersionData, CodecError>,
) -> Result<Option<CommandData>, ParseFailure> {
    Ok(match request {
        CommandInput::Help(request) => Some(CommandData::Help(Box::new(help(
            registry,
            &request.body.path,
        )?))),
        CommandInput::Version(_) => Some(CommandData::Version(Box::new(version()?))),
        CommandInput::Schema(request) => {
            schema(registry, &request.body)?.map(|data| CommandData::Schema(Box::new(data)))
        }
        CommandInput::Capabilities(request) if !request.body.live => {
            let capabilities = registry
                .index()
                .iter()
                .map(|spec| StaticCapabilityView {
                    id: format!("command:{}", spec.key.path.join("/")),
                    revision: PositiveLimit(spec.api_version),
                    support: spec.support.clone(),
                    limitations: spec
                        .required_capabilities
                        .iter()
                        .map(|capability| capability.id.clone())
                        .collect(),
                })
                .collect();
            Some(CommandData::Capabilities(Box::new(CapabilityData {
                r#static: capabilities,
                live: Nullable::Null,
            })))
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{codec::CodecFailure, registry::BuiltinRegistry};
    fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
        BuiltinRegistry::load(|cause| CodecError {
            code: cause.code,
            diagnostics: vec![],
        })
        .unwrap()
    }
    #[test]
    fn help_groups_and_exact_commands_use_only_registered_metadata() {
        let registry = registry();
        let root = help(&registry, &[]).unwrap();
        assert!(root.text.contains("Commands\n"));
        let group = help(&registry, &["env".into()]).unwrap();
        assert!(group.text.contains("create"));
        let leaf = help(&registry, &["env".into(), "create".into()]).unwrap();
        assert!(
            leaf.text
                .contains("Usage: migra env create <name> [options]")
        );
        assert!(leaf.text.contains("--output <text|json>"));
        assert!(help(&registry, &["typo".into()]).is_err());
    }
    #[test]
    fn command_and_document_schema_queries_select_exact_embedded_definitions() {
        let registry = registry();
        let value = schema(
            &registry,
            &SchemaInput::Command {
                path: vec!["run".into(), "events".into()],
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(value.entries.len(), 3);
        assert!(matches!(value.command_spec, Nullable::Value(_)));
        for kind in [
            DocumentKind::Project,
            DocumentKind::Fragment,
            DocumentKind::Change,
            DocumentKind::TestSuite,
            DocumentKind::Values,
            DocumentKind::Targets,
            DocumentKind::Ir,
            DocumentKind::Candidate,
            DocumentKind::Plan,
            DocumentKind::Lock,
            DocumentKind::Adapter,
        ] {
            let data = schema(
                &registry,
                &SchemaInput::Document {
                    kind,
                    document_version: None,
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(data.entries.len(), 1);
            assert!(!data.locked);
        }
        assert!(
            schema(
                &registry,
                &SchemaInput::Document {
                    kind: DocumentKind::Project,
                    document_version: Some(PositiveLimit(2))
                }
            )
            .is_err()
        );
    }
    #[test]
    fn static_dispatch_never_reads_executable_or_initializes_live_capabilities() {
        let registry = registry();
        let request = |live| {
            CommandInput::Capabilities(Box::new(CliRequest {
                api_version: 1,
                command: vec!["capabilities".into()],
                request_id: None,
                body: CapabilityInput {
                    live,
                    selection: SelectionInput::default(),
                },
            }))
        };
        let result = dispatch(&request(false), &registry, || {
            panic!("version I/O not requested")
        })
        .unwrap()
        .unwrap();
        let CommandData::Capabilities(data) = result else {
            panic!("wrong data")
        };
        assert_eq!(data.r#static.len(), registry.index().len());
        assert!(
            data.r#static
                .iter()
                .all(|capability| capability.support == CommandSupport::Specified)
        );
        assert!(
            dispatch(&request(true), &registry, || panic!("no version"))
                .unwrap()
                .is_none()
        );
    }
}
