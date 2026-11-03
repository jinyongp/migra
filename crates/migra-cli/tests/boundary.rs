use migra_cli::{CliFrontend, ExplicitServiceSet, ParsedInvocation};
use migra_contracts::{
    OpaqueId, OutputMode,
    cli::{CliRequest, ColorMode, CommandInput, EnvCreateInput, InvocationOptions},
};
use std::{fs, path::Path};

#[test]
fn identical_command_bodies_keep_distinct_transport_request_identities() {
    fn invocation(request_id: &str) -> ParsedInvocation {
        ParsedInvocation {
            request: CommandInput::EnvCreate(Box::new(CliRequest {
                api_version: 1,
                command: vec!["env".into(), "create".into()],
                request_id: Some(OpaqueId(request_id.into())),
                body: EnvCreateInput {
                    name: "preview/agent-a".into(),
                },
            })),
            options: InvocationOptions {
                output: OutputMode::Json,
                color: ColorMode::Never,
                no_input: true,
                interactive: false,
                quiet: false,
                wait_timeout: None,
                project: None,
                config: None,
            },
            services: Vec::new(),
        }
    }
    let CommandInput::EnvCreate(first) = invocation("request-a").request else {
        unreachable!()
    };
    let CommandInput::EnvCreate(second) = invocation("request-b").request else {
        unreachable!()
    };
    assert_eq!(first.body, second.body);
    assert_ne!(first.request_id, second.request_id);
    let CommandInput::EnvCreate(replay) = invocation("request-a").request else {
        unreachable!()
    };
    assert_eq!(first.request_id, replay.request_id);
}

#[test]
fn dispatch_consumers_receive_the_complete_parsed_transport_and_body() {
    #[expect(
        dead_code,
        reason = "type-check a caller without inventing a frontend implementation"
    )]
    fn consumer<F: CliFrontend>(
        frontend: &F,
        invocation: ParsedInvocation,
        services: ExplicitServiceSet<'_, F::AppServices, F::ReleaseService, F::Registry, F::Codec>,
    ) {
        std::mem::drop(frontend.dispatch(invocation.request, invocation.options, services));
    }
}

#[test]
fn frontend_is_an_abstract_boundary_without_a_product_entry_or_provider() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(!root.join("src/main.rs").exists());
    assert!(!root.join("src/bin").exists());
    let source = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    for required in [
        "pub trait CliFrontend",
        "pub struct ExplicitServiceSet",
        "pub struct OutputSink",
        "pub struct CliInputError",
        "pub struct RenderError",
    ] {
        assert!(source.contains(required), "missing boundary {required}");
    }
    for forbidden in [
        "std::fs",
        "std::net",
        "std::process::Command",
        "tokio::",
        "clap::",
        "impl CliFrontend for",
        "fn main(",
    ] {
        assert!(
            !source.contains(forbidden),
            "runtime implementation added: {forbidden}"
        );
    }
}
