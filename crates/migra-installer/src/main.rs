#![forbid(unsafe_code)]

mod arguments;
#[cfg(all(target_os = "linux", feature = "native-install"))]
mod native;

use arguments::Invocation;
use migra_contracts::{
    catalog::ContextSlot,
    codec::CodecFailure,
    commands::{CodecError, ContractCodec, ContractId, TypedDocument},
    diagnostics::{DiagnosticCatalog, DiagnosticEmission, ObservationContext},
    installer::{InstallerData, InstallerRequest},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    *,
};
use std::{
    collections::BTreeMap,
    io::{self, Write},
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

    #[cfg(all(target_os = "linux", feature = "native-install"))]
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
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(()) => {
            let _ = writeln!(
                io::stderr().lock(),
                "migra-install: could not publish a command result."
            );
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<u8, ()> {
    let argv = std::env::args_os().skip(1).collect::<Vec<_>>();
    if argv.is_empty() || argv == ["--help"] || argv == ["-h"] {
        writeln!(io::stdout().lock(), "migra-install\n\n  install (--version VERSION | --bundle FILE) [--activate]\n  list\n  activate --installation ID --if-revision REVISION\n\n  --output text|json  --no-input  --api-version 1").map_err(|_| ())?;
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
        if let Nullable::Value(data) = &out.data {
            show(&mut io::stdout().lock(), data).map_err(|_| ())?;
        }
        for error in &out.diagnostics {
            writeln!(io::stderr().lock(), "migra-install  {}", error.message).map_err(|_| ())?;
        }
    }
    Ok(exit)
}

fn show(output: &mut impl Write, data: &InstallerData) -> io::Result<()> {
    use migra_contracts::installer::InstallationStatus;
    match data {
        InstallerData::Install(value)
            if value.installation_status == InstallationStatus::Installed =>
        {
            if let (Nullable::Value(version), Nullable::Value(path)) =
                (&value.version, &value.executable_path)
            {
                writeln!(output, "Installed  {}\n  {}", version.0, path.0)?;
            }
            if let Nullable::Value(revision) = &value.selection_revision {
                writeln!(output, "Selected   {}", revision.0)?;
            }
        }
        InstallerData::Install(_) => {}
        InstallerData::List(value) => {
            writeln!(output, "Installed versions  {}", value.installations.len())?;
            for installed in &value.installations {
                let selected = matches!(&value.selection, Nullable::Value(current) if current.installation_id == installed.installation_id);
                writeln!(
                    output,
                    "  {}{}\n    {}",
                    installed.version.0,
                    if selected { "  selected" } else { "" },
                    installed.installation_id.0
                )?;
            }
        }
        InstallerData::Activate(value) => {
            if let Nullable::Value(selection) = &value.selection {
                writeln!(
                    output,
                    "Selected  {}\n  {}",
                    selection.installation_id.0, selection.entry_path.0
                )?;
            }
        }
    }
    Ok(())
}

fn execute(request: InstallerRequest, id: &OpaqueId) -> CommandResult {
    #[cfg(all(target_os = "linux", feature = "native-install"))]
    return native::execute(request, id);
    #[cfg(not(all(target_os = "linux", feature = "native-install")))]
    {
        let _ = (request, id);
        Err((Failure::unavailable("native-installer"), None))
    }
}
