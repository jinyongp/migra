//! Builtin static query handlers. No runtime provider or project discovery.
use crate::{help, parse::ParseFailure, text};
use migra_contracts::{
    Nullable, Program, cli::*, codec::CodecFailure, commands::*, registry::BuiltinRegistry,
};

fn rejected(code: CodecErrorCode) -> ParseFailure {
    CodecFailure::from(code).into()
}
fn key(path: &[String]) -> CommandKey {
    CommandKey {
        executable: Program::Migra,
        path: path.to_vec(),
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
    let document = help::document(path, &specs);
    Ok(HelpData {
        path: path.to_vec(),
        text: text::help(
            &document,
            ColorMode::Never,
            &migra_contracts::text::TextPresentationContext {
                stdout_is_terminal: false,
                stderr_is_terminal: false,
                stdout_columns: None,
                stderr_columns: None,
                no_color: true,
            },
        ),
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

pub(crate) fn declared_capabilities<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
) -> Vec<StaticCapabilityView> {
    registry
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
        .collect()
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
        CommandInput::Completion(request) => Some(CommandData::Completion(Box::new(
            crate::completion::generate(registry, request.body.shell)?,
        ))),
        CommandInput::Schema(request) => {
            schema(registry, &request.body)?.map(|data| CommandData::Schema(Box::new(data)))
        }
        CommandInput::Capabilities(request) if !request.body.live => {
            Some(CommandData::Capabilities(Box::new(CapabilityData {
                r#static: declared_capabilities(registry),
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
        assert!(root.text.contains("\nUsage\n  migra <command> [options]\n"));
        assert!(root.text.contains("\nStart here\n  init"));
        assert!(root.text.contains("\nMigration workflow\n  change"));
        assert!(
            root.text
                .contains("\nMore help\n  migra <command> --help\n")
        );
        let group = help(&registry, &["env".into()]).unwrap();
        assert!(group.text.contains("\nEnvironments\n  list"));
        assert!(group.text.contains("\nResource bindings\n  bind"));
        let leaf = help(&registry, &["env".into(), "create".into()]).unwrap();
        assert!(
            leaf.text
                .contains("\nUsage\n  migra env create [OPTIONS] <name>\n"),
            "{}",
            leaf.text
        );
        assert!(leaf.text.contains("--output <text|json>"));
        assert!(help(&registry, &["typo".into()]).is_err());
    }
    #[test]
    fn help_assigns_every_registered_command_to_a_task_section() {
        let registry = registry();
        for path in std::iter::once(vec![]).chain(
            registry
                .index()
                .iter()
                .filter(|spec| spec.key.path.len() > 1)
                .map(|spec| vec![spec.key.path[0].clone()])
                .collect::<std::collections::BTreeSet<_>>(),
        ) {
            let data = help(&registry, &path).unwrap();
            assert!(
                data.text.lines().all(|line| !line.starts_with("    ")),
                "command index descriptions should fit one line at the default width: {path:?}"
            );
            let expected: std::collections::BTreeSet<_> = data
                .specs
                .iter()
                .map(|spec| spec.key.path[path.len()].as_str())
                .filter(|name| *name != "--help")
                .collect();
            let document = help::document(&path, &data.specs);
            assert!(
                document
                    .sections
                    .iter()
                    .all(|section| section.title != "Other commands"),
                "{path:?}"
            );
            let actual: Vec<_> = document
                .sections
                .iter()
                .flat_map(|section| section.rows.iter().map(|row| row.name.as_str()))
                .collect();
            assert_eq!(actual.len(), expected.len(), "{path:?}");
            assert_eq!(
                actual
                    .into_iter()
                    .collect::<std::collections::BTreeSet<_>>(),
                expected,
                "{path:?}"
            );
        }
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
