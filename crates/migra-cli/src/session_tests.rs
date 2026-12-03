use super::*;
use migra_contracts::{UInt64Decimal, protocol::ProtocolCodec};
use std::{
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

struct NoInputs;
impl parse::InvocationInputs for NoInputs {
    fn request(&self, _: &str, _: &CodecLimits) -> Result<Vec<u8>, parse::ParseFailure> {
        panic!("unexpected request read")
    }
    fn targets(&self, _: &str, _: &CodecLimits) -> Result<serde_json::Value, parse::ParseFailure> {
        panic!("unexpected targets read")
    }
}
struct NoWake;
impl Wake for NoWake {
    fn wake(self: Arc<Self>) {
        panic!("static invocation unexpectedly scheduled work")
    }
}
fn context() -> TextPresentationContext {
    TextPresentationContext {
        stdout_is_terminal: false,
        stderr_is_terminal: false,
        stdout_columns: None,
        stderr_columns: None,
        no_color: true,
    }
}
fn ready<T>(future: impl Future<Output = T>) -> T {
    let waker = Waker::from(Arc::new(NoWake));
    match pin!(future).as_mut().poll(&mut Context::from_waker(&waker)) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("static invocation initialized asynchronous work"),
    }
}
fn limits() -> CodecLimits {
    CodecLimits {
        max_bytes: UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: UInt64Decimal("65536".into()),
    }
}
fn no_version() -> Result<VersionData, CodecError> {
    panic!("unrelated command read executable metadata")
}
async fn no_runtime(
    _: ParsedInvocation,
    _: OpaqueId,
) -> Result<pipeline::StaticResult, RuntimeFailure> {
    panic!("static or rejected invocation initialized providers")
}
#[test]
fn real_admission_and_delivery_preserve_invocation_and_selected_format() {
    let registry = BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap();
    let codec = ProtocolCodec::new(&registry);
    for (args, successful) in [
        (vec!["--help", "--output", "json"], true),
        (vec!["unknown-command", "--output", "json"], false),
        (vec!["help", "--invalid", "--output", "json"], false),
    ] {
        let mut stdout = vec![];
        let mut stderr = vec![];
        let result = ready(execute(
            &registry,
            &codec,
            &NoInputs,
            Invocation {
                arguments: &args.iter().map(OsString::from).collect::<Vec<_>>(),
                invocation_id: OpaqueId("inv-original".into()),
                limits: limits(),
                presentation: &context(),
            },
            no_version,
            no_runtime,
            (&mut stdout, &mut stderr),
        ));
        assert!(result.is_ok());
        let value: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(value["invocation_id"], "inv-original");
        assert_eq!(
            value["outcome"],
            if successful { "succeeded" } else { "rejected" }
        );
        assert!(stderr.is_empty());
    }
}

#[test]
fn broken_stdout_finishes_without_provider_construction_or_second_write() {
    struct Broken(usize);
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            self.0 += 1;
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let registry = BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap();
    let codec = ProtocolCodec::new(&registry);
    let mut stdout = Broken(0);
    let mut stderr = vec![];
    let result = ready(execute(
        &registry,
        &codec,
        &NoInputs,
        Invocation {
            arguments: &["--help".into()],
            invocation_id: OpaqueId("inv-pipe".into()),
            limits: limits(),
            presentation: &context(),
        },
        no_version,
        no_runtime,
        (&mut stdout, &mut stderr),
    ));
    assert!(result.is_ok());
    assert_eq!(stdout.0, 1);
}

#[test]
fn suspended_runtime_receives_original_input_once_and_emits_no_early_result() {
    let registry = BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap();
    let codec = ProtocolCodec::new(&registry);
    let calls = std::cell::Cell::new(0);
    let mut stdout = vec![];
    let mut stderr = vec![];
    let arguments = [
        "env".into(),
        "list".into(),
        "--output".into(),
        "json".into(),
    ];
    let presentation = context();
    let future = execute(
        &registry,
        &codec,
        &NoInputs,
        Invocation {
            arguments: &arguments,
            invocation_id: OpaqueId("inv-runtime".into()),
            limits: limits(),
            presentation: &presentation,
        },
        no_version,
        |invocation, id| {
            calls.set(calls.get() + 1);
            assert_eq!(id.0, "inv-runtime");
            assert_eq!(invocation.request.header().command, ["env", "list"]);
            assert_eq!(invocation.options.output, migra_contracts::OutputMode::Json);
            std::future::pending()
        },
        (&mut stdout, &mut stderr),
    );
    {
        let mut future = pin!(future);
        let waker = Waker::from(Arc::new(NoWake));
        let mut context = Context::from_waker(&waker);
        assert!(future.as_mut().poll(&mut context).is_pending());
        assert!(future.as_mut().poll(&mut context).is_pending());
    }
    assert_eq!(calls.get(), 1);
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());
}

#[test]
fn runtime_service_admission_preserves_request_identity_and_never_forges_events() {
    use crate::diagnostics::InvocationDiagnostics;
    use migra_contracts::{commands::CommandRegistry, diagnostics::DiagnosticCatalog};
    let registry = BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap();
    let codec = ProtocolCodec::new(&registry);
    let catalog = Arc::new(DiagnosticCatalog::builtin().unwrap());
    for arguments in [
        vec![
            "env",
            "create",
            "Preview/team-42",
            "--request-id",
            "req-original",
            "--output",
            "json",
        ],
        vec!["run", "events", "run-original", "--output", "jsonl"],
    ] {
        let mut stdout = vec![];
        let mut stderr = vec![];
        let result = ready(execute(
            &registry,
            &codec,
            &NoInputs,
            Invocation {
                arguments: &arguments.iter().map(OsString::from).collect::<Vec<_>>(),
                invocation_id: OpaqueId("inv-service".into()),
                limits: limits(),
                presentation: &context(),
            },
            no_version,
            |input, id| {
                let key = CommandKey {
                    executable: migra_contracts::Program::Migra,
                    path: input.request.header().command.to_vec(),
                };
                let publisher = InvocationDiagnostics::new(
                    Arc::clone(&catalog),
                    id,
                    Some(registry.lookup(&key, 1).unwrap()),
                )
                .unwrap();
                let diagnostic = publisher.dependency("application.runtime").unwrap();
                std::future::ready(Err(RuntimeFailure::Admission {
                    invocation: Box::new(input),
                    failure: Box::new(
                        CodecError {
                            code: migra_contracts::commands::CodecErrorCode::UnresolvedSchema,
                            diagnostics: vec![diagnostic],
                        }
                        .into(),
                    ),
                }))
            },
            (&mut stdout, &mut stderr),
        ));
        let delivery = result.unwrap_or_else(|_| panic!("service admission report failed"));
        assert_eq!(
            delivery.directive.exit,
            migra_contracts::OutputExitExpectation::Assessed { code: 8 }
        );
        if arguments.last() == Some(&"json") {
            let value: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(value["request_id"], "req-original");
            assert_eq!(value["invocation_id"], "inv-service");
            assert_eq!(value["effect_status"], "none");
            assert_eq!(
                value["diagnostics"][0]["code"],
                "migra.dependency.unavailable"
            );
            assert!(stderr.is_empty());
        } else {
            assert!(stdout.is_empty());
            assert!(!stderr.is_empty());
        }
    }
}
