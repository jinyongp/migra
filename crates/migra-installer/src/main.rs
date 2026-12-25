#![forbid(unsafe_code)]

mod arguments;
#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows),
    feature = "native-install"
))]
mod native;

use arguments::Invocation;
use migra_contracts::{
    catalog::ContextSlot,
    cli::{ColorMode, InvocationOptions},
    codec::CodecFailure,
    commands::{CodecError, ContractCodec, ContractId, TypedDocument},
    diagnostics::{DiagnosticCatalog, DiagnosticEmission, ObservationContext},
    installer::{ActivationStatus, InstallationStatus, InstallerData, InstallerRequest},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    text::{TextPresentationContext, TextProfile},
    *,
};
use migra_presentation::{self as text, Action, Detail, Help, HelpSection, Row, Summary};
use std::{
    collections::BTreeMap,
    io::{self, IsTerminal, Write},
    process::ExitCode,
};

struct Failure {
    code: &'static str,
    parameter: Option<(&'static str, &'static str)>,
    phase: Phase,
    retry: Retry,
    exit: u8,
    effect: EffectStatus,
}

impl Failure {
    fn invalid(field: &'static str) -> Self {
        Self {
            code: "migra.input.invalid_argument",
            parameter: Some(("field", field)),
            phase: Phase::BeforeDispatch,
            retry: Retry::AfterInput,
            exit: 2,
            effect: EffectStatus::None,
        }
    }

    fn unavailable(dependency: &'static str) -> Self {
        Self {
            code: "migra.dependency.unavailable",
            parameter: Some(("dependency", dependency)),
            phase: Phase::BeforeDispatch,
            retry: Retry::AfterDependency,
            exit: 8,
            effect: EffectStatus::None,
        }
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "macos", windows),
        feature = "native-install"
    ))]
    fn phase(code: &'static str, retry: Retry, exit: u8, effect: EffectStatus) -> Self {
        Self {
            code,
            retry,
            exit,
            effect,
            phase: Phase::Materialization,
            parameter: None,
        }
    }
}

type CommandResult = Result<(InstallerData, EffectStatus), (Failure, Option<Box<InstallerData>>)>;

fn main() -> ExitCode {
    let message = match migra_platform::startup::contain_panics(run) {
        Some(Ok(code)) => return ExitCode::from(code),
        Some(Err(())) => "could not publish a command result.",
        None => {
            "an internal error stopped the command. Its result is unknown; \
             run migra-install list before you run it again."
        }
    };
    let _ = writeln!(io::stderr().lock(), "migra-install: {message}");
    ExitCode::from(1)
}

fn help_document() -> Help {
    let section = |title, entries: &[(&str, &str)]| HelpSection {
        title,
        rows: entries
            .iter()
            .map(|&(name, detail)| Row {
                name: name.into(),
                detail: detail.into(),
            })
            .collect(),
    };
    Help {
        title: "migra-install".into(),
        summary: Some("Install and select Migra versions.".into()),
        usage: "migra-install <command> [options]".into(),
        sections: vec![
            section(
                "Commands",
                &[
                    ("install", "Install a release by version or bundle."),
                    ("list", "List installed versions and the current selection."),
                    ("activate", "Select a previously installed version."),
                ],
            ),
            section(
                "Install",
                &[
                    (
                        "--version <version>",
                        "Install an exact version. Choose one source.",
                    ),
                    (
                        "--bundle <file>",
                        "Install a local bundle. Choose one source.",
                    ),
                    (
                        "--bundle-sha256 <digest>",
                        "Use the published sha256: digest for a first offline install.",
                    ),
                    ("--activate", "Select the version after installation."),
                ],
            ),
            section(
                "Activate",
                &[
                    ("--installation <id>", "Required. Select this installation."),
                    (
                        "--if-revision <revision>",
                        "Required. Match the current selection revision.",
                    ),
                ],
            ),
            section(
                "Output and automation",
                &[
                    ("--output <text|json>", ""),
                    ("--color <auto|always|never>", ""),
                    ("--no-input", ""),
                    ("--api-version 1", ""),
                ],
            ),
        ],
        next: None,
    }
}

fn run() -> Result<u8, ()> {
    let argv = std::env::args_os().skip(1).collect::<Vec<_>>();
    let presentation = TextPresentationContext {
        stdout_is_terminal: io::stdout().is_terminal(),
        stderr_is_terminal: io::stderr().is_terminal(),
        stdout_columns: migra_platform::startup::terminal_columns(io::stdout()),
        stderr_columns: migra_platform::startup::terminal_columns(io::stderr()),
        no_color: text::suppress_auto_color(
            std::env::var_os("NO_COLOR").as_deref(),
            std::env::var_os("TERM").as_deref(),
        ),
    };
    if argv.is_empty() || argv == ["--help"] || argv == ["-h"] {
        let help = text::help(&help_document(), ColorMode::Auto, &presentation);
        io::stdout()
            .lock()
            .write_all(help.as_bytes())
            .map_err(|_| ())?;
        return Ok(0);
    }
    if argv == ["--version"] {
        writeln!(
            io::stdout().lock(),
            "migra-install {}",
            env!("CARGO_PKG_VERSION")
        )
        .map_err(|_| ())?;
        return Ok(0);
    }
    let invocation = Invocation::read(&argv);
    let registry = BuiltinRegistry::load(|cause: CodecFailure| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .map_err(|_| ())?;
    let codec = ProtocolCodec::new(&registry);
    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ())?;
    let id = OpaqueId(format!(
        "installer-{}-{}",
        std::process::id(),
        clock.as_nanos()
    ));
    let contract = ContractId {
        kind: "migra.installer.request".into(),
        revision: 1,
    };
    let admitted = invocation.request.and_then(|request| {
        codec
            .canonicalize(
                &contract,
                &TypedDocument::InstallerRequest(Box::new(request.clone())),
            )
            .map(|_| request)
            .map_err(|_| Failure::invalid("/body"))
    });
    let request_id = admitted
        .as_ref()
        .ok()
        .and_then(|request| request.request_id.clone());
    let result = admitted
        .map_err(|error| (error, None))
        .and_then(|request| execute(request, &id));
    let mut out = ResultEnvelope {
        api_version: 1,
        command: invocation.command,
        invocation_id: id,
        request_id: request_id.map_or(Nullable::Null, Nullable::Value),
        outcome: CommandOutcome::Succeeded,
        effect_status: EffectStatus::None,
        condition_status: ConditionStatus::NotChecked,
        data: Nullable::Null,
        diagnostics: vec![],
        next_actions: vec![],
    };
    let exit = match result {
        Ok((data, effect)) => {
            out.data = Nullable::Value(data);
            out.effect_status = effect;
            0
        }
        Err((failure, data)) => {
            out.outcome = if failure.effect == EffectStatus::Unknown {
                CommandOutcome::Incomplete
            } else if failure.effect == EffectStatus::Partial {
                CommandOutcome::Failed
            } else {
                CommandOutcome::Rejected
            };
            out.effect_status = failure.effect;
            out.data = data.map_or(Nullable::Null, |data| Nullable::Value(*data));
            let catalog = DiagnosticCatalog::builtin().map_err(|_| ())?;
            let mut facts = catalog.input_facts(
                out.invocation_id.clone(),
                Program::MigraInstall,
                out.command.clone(),
            );
            facts.origin = DiagnosticOrigin::Builtin {
                component: "migra-installer".into(),
            };
            if failure.effect == EffectStatus::Unknown {
                facts.effect = EffectKnowledge::Unknown {
                    evidence_refs: vec![],
                };
                facts.missing_facts.push(MissingFact {
                    kind: MissingFactKind::OriginalRequestMapping,
                    scope: facts.responsibility.clone(),
                });
            }
            facts.context_slots.insert(
                ContextSlot::Phase,
                ContextSlotValue::Observed {
                    value: Box::new(ContextObservedValue::Phase {
                        value: failure.phase,
                    }),
                },
            );
            if let Nullable::Value(id) = &out.request_id {
                facts.context_slots.insert(
                    ContextSlot::Request,
                    ContextSlotValue::Observed {
                        value: Box::new(ContextObservedValue::Identity {
                            namespace: ContextSlot::Request,
                            value: id.clone(),
                        }),
                    },
                );
            }
            let parameters = failure
                .parameter
                .into_iter()
                .map(|(name, value)| {
                    (
                        name.into(),
                        DiagnosticParameterValue::TextSafe {
                            value: value.into(),
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>();
            let diagnostic = catalog
                .issue(DiagnosticEmission {
                    code: DiagnosticCode(failure.code.into()),
                    parameters,
                    severity: Severity::Error,
                    phase: failure.phase,
                    retry: failure.retry,
                    facts,
                    path: Location::None,
                    related: vec![],
                    observation: ObservationContext::OwnedContract,
                })
                .map_err(|_| ())?;
            out.diagnostics.push(diagnostic);
            failure.exit
        }
    };
    if invocation.json {
        let mut bytes = codec.encode_installer(&out).map_err(|_| ())?;
        bytes.push(b'\n');
        io::stdout().lock().write_all(&bytes).map_err(|_| ())?;
    } else {
        let color = if argv.len() <= 4096 {
            text::color_selection(&argv)
        } else {
            ColorMode::Never
        };
        let options = InvocationOptions {
            output: OutputMode::Text,
            color,
            no_input: true,
            interactive: false,
            quiet: false,
            wait_timeout: None,
            project: None,
            config: None,
        };
        let screen = show(&out, exit, &options, &presentation);
        io::stdout()
            .lock()
            .write_all(screen.stdout.as_bytes())
            .map_err(|_| ())?;
        io::stderr()
            .lock()
            .write_all(screen.stderr.as_bytes())
            .map_err(|_| ())?;
    }
    Ok(exit)
}

fn show(
    out: &ResultEnvelope<InstallerData>,
    exit: u8,
    options: &InvocationOptions,
    context: &TextPresentationContext,
) -> text::Transcript {
    let mut details = Vec::new();
    let mut profile = TextProfile::Summary;
    let headline = match &out.data {
        Nullable::Value(InstallerData::Install(value)) => {
            if let Nullable::Value(version) = &value.version {
                details.push(Detail::exact("Version", version.0.clone()));
            }
            if let Nullable::Value(path) = &value.executable_path {
                details.push(Detail::exact("Executable", path.0.clone()));
            }
            if let Nullable::Value(id) = &value.installation_id {
                details.push(Detail::exact("Installation", id.0.clone()));
            }
            match value.activation_status {
                ActivationStatus::Activated | ActivationStatus::AlreadySelected => {
                    details.push(Detail::Required("Selected as the default version.".into()));
                }
                ActivationStatus::Rejected => details.push(Detail::Required(
                    "The binary is installed. Default selection was rejected.".into(),
                )),
                _ => {}
            }
            if let Nullable::Value(recovery) = &value.recovery {
                details.push(Detail::exact(
                    "Recovery key",
                    recovery.reconcile_key.clone(),
                ));
            }
            if exit == 0 && value.installation_status == InstallationStatus::Installed {
                "Installed Migra"
            } else if out.effect_status == EffectStatus::Unknown {
                "Installation outcome unknown"
            } else {
                "Installation partially completed"
            }
        }
        Nullable::Value(InstallerData::List(value)) => {
            profile = TextProfile::List;
            details.push(Detail::Rows {
                rows: value.installations.iter().map(|installed| Row {
                    name: installed.installation_id.0.clone(),
                    detail: format!("{} {}", installed.version.0, if matches!(&value.selection, Nullable::Value(current) if current.installation_id == installed.installation_id) {
                        "(selected)"
                    } else {
                        "(available)"
                    }),
                }).collect(),
                has_next: false,
            });
            if let Nullable::Value(selection) = &value.selection {
                details.push(Detail::exact(
                    "Selection revision",
                    selection.revision.0.clone(),
                ));
            }
            "Installed versions"
        }
        Nullable::Value(InstallerData::Activate(value)) => {
            details.push(Detail::exact(
                "Installation",
                value.installation_id.0.clone(),
            ));
            if let Nullable::Value(selection) = &value.selection {
                details.push(Detail::exact("Entry", selection.entry_path.0.clone()));
            }
            if let Nullable::Value(recovery) = &value.recovery {
                details.push(Detail::exact(
                    "Recovery key",
                    recovery.reconcile_key.clone(),
                ));
            }
            if exit == 0 {
                "Selected default version"
            } else if out.effect_status == EffectStatus::Unknown {
                "Default selection outcome unknown"
            } else {
                "Default selection rejected"
            }
        }
        _ if exit == 2 => "Installer request rejected",
        _ => "Installer operation failed",
    };
    let unsupported_catalog = DiagnosticParameterValue::TextSafe {
        value: "compatible-installation-catalog".into(),
    };
    if out
        .diagnostics
        .iter()
        .any(|issue| issue.parameters.get("dependency") == Some(&unsupported_catalog))
    {
        details.push(Detail::Required(
            "This release cannot open the existing ~/.migra state. See \
             https://github.com/jinyongp/migra/blob/main/docs/updating.md"
                .into(),
        ));
    }
    let diagnostics = text::diagnostic_messages(&out.diagnostics);
    let action = if exit == 2 {
        Some(Action {
            message: "Check the installer commands and required arguments.".into(),
            argv: vec!["migra-install".into(), "--help".into()],
            original_reference: None,
        })
    } else if out.effect_status == EffectStatus::Partial
        || out.effect_status == EffectStatus::Unknown
    {
        Some(Action {
            message: "Inspect installed versions and the current selection before retrying.".into(),
            argv: vec!["migra-install".into(), "list".into()],
            original_reference: None,
        })
    } else {
        None
    };
    text::summary(
        &Summary {
            profile,
            status: text::status(out.outcome, out.effect_status),
            headline,
            context: None,
            consequences: &details,
            diagnostics: &diagnostics,
            action: action.as_ref(),
        },
        options,
        context,
    )
}

fn execute(request: InstallerRequest, id: &OpaqueId) -> CommandResult {
    #[cfg(all(
        any(target_os = "linux", target_os = "macos", windows),
        feature = "native-install"
    ))]
    return native::execute(request, id);
    #[cfg(not(all(
        any(target_os = "linux", target_os = "macos", windows),
        feature = "native-install"
    )))]
    {
        let _ = (request, id);
        Err((Failure::unavailable("native-installer"), None))
    }
}
