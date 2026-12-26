#![forbid(unsafe_code)]

use std::{
    io::{self, Write},
    process::ExitCode,
};

fn main() -> ExitCode {
    // Before a valid invocation/catalog exists, and after a panic, there is no
    // valid JSON envelope. Never synthesize correlation or echo panic text.
    let message: &[u8] = match migra_platform::startup::contain_panics(start) {
        Some(Ok(code)) => return ExitCode::from(code),
        Some(Err(())) => b"migra: command could not start.\n",
        None => {
            b"migra: an internal error stopped the command. Its result is unknown; \
              check the current state before you run it again.\n"
        }
    };
    let _ = io::stderr().lock().write_all(message);
    ExitCode::from(1)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn start() -> Result<u8, ()> {
    Err(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn start() -> Result<u8, ()> {
    use migra_cli::{
        diagnostics::InvocationDiagnostics,
        inputs::NativeInputs,
        session::{self, RuntimeFailure},
    };
    use migra_contracts::{
        codec::CodecFailure, commands::*, diagnostics::DiagnosticCatalog, protocol::ProtocolCodec,
        registry::BuiltinRegistry, text::TextPresentationContext, *,
    };
    use migra_platform::{NativeOperationId, PlatformContext, startup};
    use std::{io::IsTerminal, sync::Arc};

    let context = |label: &'static [u8], max_read_bytes, duration| PlatformContext {
        operation_id: NativeOperationId(label.to_vec()),
        deadline_monotonic_ns: Some(startup::monotonic_ns().saturating_add(duration)),
        max_read_bytes,
        max_write_bytes: 0,
        max_entries: 0,
        max_processes: 0,
    };
    let invocation = migra_host::identities::allocate_invocation(&context(
        b"initialize-invocation",
        32,
        2_000_000_000,
    ))
    .map_err(|_| ())?;
    let invocation = OpaqueId(invocation.as_str().into());
    let registry = BuiltinRegistry::load(|cause: CodecFailure| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .map_err(|_| ())?;
    let catalog = Arc::new(DiagnosticCatalog::builtin().map_err(|_| ())?);
    let codec = ProtocolCodec::new(&registry);
    let inputs = NativeInputs {
        native: migra_platform::input::ExplicitInputs::captured(
            std::env::current_dir(),
            io::stdin(),
        ),
        diagnostics: |_: &str, _: &migra_cli::inputs::InputIssue| vec![],
    };
    let presentation = TextPresentationContext {
        stdout_is_terminal: io::stdout().is_terminal(),
        stderr_is_terminal: io::stderr().is_terminal(),
        stdout_columns: startup::terminal_columns(io::stdout()),
        stderr_columns: startup::terminal_columns(io::stderr()),
        no_color: migra_cli::text::suppress_auto_color(
            std::env::var_os("NO_COLOR").as_deref(),
            std::env::var_os("TERM").as_deref(),
        ),
    };
    let version = || {
        let publish = || -> Result<CodecError, CodecError> {
            let spec = registry.lookup(
                &CommandKey {
                    executable: Program::Migra,
                    path: vec!["version".into()],
                },
                1,
            )?;
            let publisher =
                InvocationDiagnostics::new(Arc::clone(&catalog), invocation.clone(), Some(spec))
                    .map_err(|_| registry.rejection(CodecErrorCode::UnresolvedSchema))?;
            let diagnostic = publisher
                .dependency("local.executable.identity")
                .map_err(|_| registry.rejection(CodecErrorCode::UnresolvedSchema))?;
            Ok(CodecError {
                code: CodecErrorCode::UnresolvedSchema,
                diagnostics: vec![diagnostic],
            })
        };
        let error = || publish().unwrap_or_else(|cause| cause);
        // Debug images are substantially larger and run unoptimized hashing.
        // Allow native debug verification the same byte limit with more time.
        let image_budget_ns = if cfg!(debug_assertions) {
            20_000_000_000
        } else {
            5_000_000_000
        };
        let digest = startup::local_image_digest(&context(
            b"observe-running-image",
            512 * 1024 * 1024,
            image_budget_ns,
        ))
        .map_err(|_| error())?;
        migra_cli::version::build_identity(digest).map_err(|_| error())
    };
    let registry_ref = &registry;
    let catalog_ref = &catalog;
    let codec_ref = &codec;
    let inputs_ref = &inputs.native;
    let presentation_ref = &presentation;
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = {
        let mut pending = std::pin::pin!(session::execute_live(
            &registry,
            &codec,
            &inputs,
            session::Invocation {
                arguments: &arguments,
                invocation_id: invocation.clone(),
                limits: CodecLimits {
                    max_bytes: UInt64Decimal("1048576".into()),
                    max_depth: 64,
                    max_items: UInt64Decimal("65536".into()),
                },
                presentation: &presentation,
            },
            version,
            |input, id, _stdout, _stderr| {
                #[cfg(migra_native_local)]
                if matches!(input.request, migra_contracts::cli::CommandInput::Update(_)) {
                    return std::future::ready(
                        migra_cli::update_command::execute(
                            registry_ref,
                            codec_ref,
                            input,
                            id,
                            Arc::clone(catalog_ref),
                            presentation_ref,
                        )
                        .map(session::RuntimeOutput::from),
                    );
                }
                match migra_cli::documents::execute(
                    registry_ref,
                    codec_ref,
                    inputs_ref,
                    &input,
                    id.clone(),
                    Arc::clone(catalog_ref),
                    presentation_ref,
                ) {
                    Ok(Some(result)) => return std::future::ready(Ok(result.into())),
                    Ok(None) => {}
                    Err(migra_cli::documents::DocumentFailure::Admission(failure)) => {
                        return std::future::ready(Err(RuntimeFailure::Admission {
                            invocation: Box::new(input),
                            failure: Box::new(failure),
                        }));
                    }
                    Err(migra_cli::documents::DocumentFailure::Reporting(failure)) => {
                        return std::future::ready(Err(RuntimeFailure::Reporting(failure)));
                    }
                }
                #[cfg(migra_native_local)]
                if matches!(
                    input.request,
                    migra_contracts::cli::CommandInput::Init(_)
                        | migra_contracts::cli::CommandInput::Capabilities(_)
                        | migra_contracts::cli::CommandInput::Doctor(_)
                        | migra_contracts::cli::CommandInput::RequestShow(_)
                        | migra_contracts::cli::CommandInput::EnvList(_)
                        | migra_contracts::cli::CommandInput::EnvShow(_)
                        | migra_contracts::cli::CommandInput::EnvCreate(_)
                        | migra_contracts::cli::CommandInput::EnvUpdate(_)
                        | migra_contracts::cli::CommandInput::EnvRemove(_)
                        | migra_contracts::cli::CommandInput::EnvBind(_)
                        | migra_contracts::cli::CommandInput::EnvUnbind(_)
                        | migra_contracts::cli::CommandInput::TargetList(_)
                        | migra_contracts::cli::CommandInput::TargetShow(_)
                        | migra_contracts::cli::CommandInput::TargetRegister(_)
                        | migra_contracts::cli::CommandInput::TargetUpdate(_)
                        | migra_contracts::cli::CommandInput::TargetRemove(_)
                        | migra_contracts::cli::CommandInput::TargetAuthorize(_)
                        | migra_contracts::cli::CommandInput::AdapterList(_)
                        | migra_contracts::cli::CommandInput::AdapterShow(_)
                        | migra_contracts::cli::CommandInput::AdapterCheck(_)
                        | migra_contracts::cli::CommandInput::AdapterInstall(_)
                        | migra_contracts::cli::CommandInput::ContextShow(_)
                        | migra_contracts::cli::CommandInput::ContextSet(_)
                        | migra_contracts::cli::CommandInput::ContextClear(_)
                        | migra_contracts::cli::CommandInput::WorktreeLink(_)
                        | migra_contracts::cli::CommandInput::WorktreeUnlink(_)
                        | migra_contracts::cli::CommandInput::WorktreeList(_)
                        | migra_contracts::cli::CommandInput::ChangeNew(_)
                        | migra_contracts::cli::CommandInput::ChangeEdit(_)
                        | migra_contracts::cli::CommandInput::ChangeRebase(_)
                        | migra_contracts::cli::CommandInput::ChangeSplit(_)
                        | migra_contracts::cli::CommandInput::ChangeShow(_)
                        | migra_contracts::cli::CommandInput::ChangeRemove(_)
                        | migra_contracts::cli::CommandInput::ChangeBuild(_)
                        | migra_contracts::cli::CommandInput::SourceCompose(_)
                        | migra_contracts::cli::CommandInput::SourceCheck(_)
                        | migra_contracts::cli::CommandInput::SourceShow(_)
                        | migra_contracts::cli::CommandInput::LockCheck(_)
                        | migra_contracts::cli::CommandInput::LockUpdate(_)
                        | migra_contracts::cli::CommandInput::PlanShow(_)
                        | migra_contracts::cli::CommandInput::PlanList(_)
                        | migra_contracts::cli::CommandInput::PlanExport(_)
                        | migra_contracts::cli::CommandInput::PlanCreate(_)
                        | migra_contracts::cli::CommandInput::PolicyShow(_)
                        | migra_contracts::cli::CommandInput::PolicyCheck(_)
                        | migra_contracts::cli::CommandInput::WaiverRequest(_)
                        | migra_contracts::cli::CommandInput::WaiverIssue(_)
                        | migra_contracts::cli::CommandInput::WaiverRevoke(_)
                        | migra_contracts::cli::CommandInput::WaiverShow(_)
                        | migra_contracts::cli::CommandInput::WaiverList(_)
                        | migra_contracts::cli::CommandInput::ReportCreate(_)
                        | migra_contracts::cli::CommandInput::ArtifactShow(_)
                        | migra_contracts::cli::CommandInput::ArtifactList(_)
                        | migra_contracts::cli::CommandInput::ArtifactExport(_)
                        | migra_contracts::cli::CommandInput::ArtifactImport(_)
                        | migra_contracts::cli::CommandInput::ArtifactPublish(_)
                        | migra_contracts::cli::CommandInput::SquashCreate(_)
                        | migra_contracts::cli::CommandInput::SquashCheck(_)
                        | migra_contracts::cli::CommandInput::SquashShow(_)
                        | migra_contracts::cli::CommandInput::SquashPublish(_)
                        | migra_contracts::cli::CommandInput::SquashRetire(_)
                        | migra_contracts::cli::CommandInput::SquashExplain(_)
                        | migra_contracts::cli::CommandInput::SquashRestoreSource(_)
                        | migra_contracts::cli::CommandInput::Inspect(_)
                        | migra_contracts::cli::CommandInput::Diff(_)
                        | migra_contracts::cli::CommandInput::Verify(_)
                        | migra_contracts::cli::CommandInput::TestList(_)
                        | migra_contracts::cli::CommandInput::TestShow(_)
                        | migra_contracts::cli::CommandInput::TestRun(_)
                        | migra_contracts::cli::CommandInput::Apply(_)
                        | migra_contracts::cli::CommandInput::RunShow(_)
                        | migra_contracts::cli::CommandInput::RunList(_)
                        | migra_contracts::cli::CommandInput::Status(_)
                        | migra_contracts::cli::CommandInput::RunReconcile(_)
                        | migra_contracts::cli::CommandInput::RunResume(_)
                        | migra_contracts::cli::CommandInput::RunWait(_)
                        | migra_contracts::cli::CommandInput::RunCancel(_)
                        | migra_contracts::cli::CommandInput::RunEvents(_)
                        | migra_contracts::cli::CommandInput::WorkerServe(_)
                        | migra_contracts::cli::CommandInput::WorkerShow(_)
                        | migra_contracts::cli::CommandInput::DocumentFormat(_)
                        | migra_contracts::cli::CommandInput::DocumentUpgrade(_)
                ) {
                    let executor = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(executor) => executor,
                        Err(_) => {
                            return std::future::ready(Err(runtime_unavailable(
                                registry_ref,
                                catalog_ref,
                                input,
                                id,
                                "local.async-runtime",
                            )));
                        }
                    };
                    if matches!(
                        input.request,
                        migra_contracts::cli::CommandInput::RequestShow(_)
                    ) {
                        return std::future::ready(
                            executor
                                .block_on(migra_cli::request_command::execute(
                                    registry_ref,
                                    codec_ref,
                                    inputs_ref,
                                    input,
                                    id,
                                    Arc::clone(catalog_ref),
                                    presentation_ref,
                                ))
                                .map(session::RuntimeOutput::from),
                        );
                    }
                    if matches!(input.request, migra_contracts::cli::CommandInput::Init(_)) {
                        return std::future::ready(
                            executor
                                .block_on(migra_cli::initialization_command::execute(
                                    registry_ref,
                                    codec_ref,
                                    inputs_ref,
                                    input,
                                    id,
                                    Arc::clone(catalog_ref),
                                    presentation_ref,
                                ))
                                .map(session::RuntimeOutput::from),
                        );
                    }
                    return std::future::ready(executor.block_on(
                        migra_cli::environment_command::execute_live(
                            registry_ref,
                            codec_ref,
                            inputs_ref,
                            input,
                            Arc::clone(catalog_ref),
                            migra_cli::pipeline::Presentation {
                                invocation_id: id,
                                context: presentation_ref,
                            },
                            (_stdout, _stderr),
                        ),
                    ));
                }
                // Other runtime commands remain unavailable until their provider graph
                // is installed; metadata support is not promoted to conformance.
                std::future::ready(Err(runtime_unavailable(
                    registry_ref,
                    catalog_ref,
                    input,
                    id,
                    "application.runtime",
                )))
            },
            (&mut stdout, &mut stderr),
        ));
        // Admission/discovery are synchronous, and this host supplies a Ready
        // callback. Async native journeys run inside that callback's own executor;
        // static queries and standalone documents allocate no Tokio runtime.
        use std::{
            future::Future,
            task::{Context, Poll, Waker},
        };
        match pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(result) => result,
            Poll::Pending => return Err(()),
        }
    };
    match result {
        Ok(delivery) => Ok(match delivery.directive.exit {
            OutputExitExpectation::Assessed { code } => code,
            OutputExitExpectation::HostDefined => 1,
        }),
        Err(session::SessionFailure::Runtime(failure)) => Ok(failure.exit_code()),
        Err(_) => Err(()),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn runtime_unavailable<
    E: Fn(migra_contracts::codec::CodecFailure) -> migra_contracts::commands::CodecError,
>(
    registry: &migra_contracts::registry::BuiltinRegistry<E>,
    catalog: &std::sync::Arc<migra_contracts::diagnostics::DiagnosticCatalog>,
    input: migra_cli::ParsedInvocation,
    invocation: migra_contracts::OpaqueId,
    dependency: &'static str,
) -> migra_cli::session::RuntimeFailure {
    use migra_contracts::{Program, commands::*};
    let issue = || -> Result<CodecError, CodecError> {
        let spec = registry.lookup(
            &CommandKey {
                executable: Program::Migra,
                path: input.request.header().command.to_vec(),
            },
            1,
        )?;
        let publisher = migra_cli::diagnostics::InvocationDiagnostics::new(
            catalog.clone(),
            invocation,
            Some(spec),
        )
        .map_err(|_| registry.rejection(CodecErrorCode::UnresolvedSchema))?;
        let diagnostic = publisher
            .dependency(dependency)
            .map_err(|_| registry.rejection(CodecErrorCode::UnresolvedSchema))?;
        Ok(CodecError {
            code: CodecErrorCode::UnresolvedSchema,
            diagnostics: vec![diagnostic],
        })
    };
    let failure = issue().unwrap_or_else(|cause| cause);
    migra_cli::session::RuntimeFailure::Admission {
        invocation: Box::new(input),
        failure: Box::new(failure.into()),
    }
}
