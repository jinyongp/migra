#![forbid(unsafe_code)]

use std::{
    io::{self, Write},
    process::ExitCode,
};

fn main() -> ExitCode {
    match start() {
        Ok(code) => ExitCode::from(code),
        Err(()) => {
            // Before a valid invocation/catalog exists there is no valid JSON
            // envelope. Never synthesize correlation or echo native panic text.
            let _ = io::stderr()
                .lock()
                .write_all(b"migra: command could not start.\n");
            ExitCode::from(1)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn start() -> Result<u8, ()> {
    Err(())
}

#[cfg(target_os = "linux")]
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
    use migra_platform::{NativeOperationId, PlatformContext};
    use std::{io::IsTerminal, sync::Arc};

    let context = |label: &'static [u8], max_read_bytes, duration| PlatformContext {
        operation_id: NativeOperationId(label.to_vec()),
        deadline_monotonic_ns: Some(migra_platform::unix::monotonic_ns().saturating_add(duration)),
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
        stdout_columns: None,
        stderr_columns: None,
        no_color: std::env::var_os("NO_COLOR").is_some(),
    };
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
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
        let digest = migra_platform::unix::executable::running_image_digest(&context(
            b"observe-running-image",
            512 * 1024 * 1024,
            5_000_000_000,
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
    let result = executor.block_on(session::execute(
        &registry,
        &codec,
        &inputs,
        &std::env::args_os().skip(1).collect::<Vec<_>>(),
        invocation.clone(),
        CodecLimits {
            max_bytes: UInt64Decimal("1048576".into()),
            max_depth: 64,
            max_items: UInt64Decimal("65536".into()),
        },
        &presentation,
        version,
        |input, id| async move {
            match migra_cli::documents::execute(
                registry_ref,
                codec_ref,
                inputs_ref,
                &input,
                id.clone(),
                Arc::clone(catalog_ref),
                presentation_ref,
            ) {
                Ok(Some(result)) => return Ok(result),
                Ok(None) => {}
                Err(migra_cli::documents::DocumentFailure::Admission(failure)) => {
                    return Err(RuntimeFailure::Admission {
                        invocation: Box::new(input),
                        failure: Box::new(failure),
                    });
                }
                Err(migra_cli::documents::DocumentFailure::Reporting(failure)) => {
                    return Err(RuntimeFailure::Reporting(failure));
                }
            }
            #[cfg(feature = "native-local")]
            if matches!(input.request, migra_contracts::cli::CommandInput::Init(_)) {
                return migra_cli::initialization_command::execute(
                    registry_ref,
                    codec_ref,
                    inputs_ref,
                    input,
                    id,
                    Arc::clone(catalog_ref),
                    presentation_ref,
                )
                .await;
            }
            let key = CommandKey {
                executable: Program::Migra,
                path: input.request.header().command.to_vec(),
            };
            let issue = || -> Result<CodecError, CodecError> {
                let spec = registry_ref.lookup(&key, 1)?;
                let publisher = InvocationDiagnostics::new(Arc::clone(catalog_ref), id, Some(spec))
                    .map_err(|_| registry_ref.rejection(CodecErrorCode::UnresolvedSchema))?;
                let diagnostic = publisher
                    .dependency("application.runtime")
                    .map_err(|_| registry_ref.rejection(CodecErrorCode::UnresolvedSchema))?;
                Ok(CodecError {
                    code: CodecErrorCode::UnresolvedSchema,
                    diagnostics: vec![diagnostic],
                })
            };
            // Other runtime commands remain unavailable until their provider graph
            // is installed; metadata support is not promoted to conformance.
            let cause = issue().unwrap_or_else(|cause| cause);
            Err(RuntimeFailure::Admission {
                invocation: Box::new(input),
                failure: Box::new(cause.into()),
            })
        },
        &mut stdout,
        &mut stderr,
    ));
    match result {
        Ok(delivery) => Ok(match delivery.directive.exit {
            OutputExitExpectation::Assessed { code } => code,
            OutputExitExpectation::HostDefined => 1,
        }),
        Err(session::SessionFailure::Runtime(failure)) => Ok(failure.exit_code()),
        Err(_) => Err(()),
    }
}
