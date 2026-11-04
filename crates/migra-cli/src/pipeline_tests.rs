//! In-process pure pipeline fixtures, no CLI process/native/database execution.
use super::*;
use crate::parse::{self, InvocationInputs};
use migra_contracts::{
    commands::{CodecLimits, ContractId, DecodeRequest, TypedDocument},
    protocol::ProtocolCodec,
};
use std::ffi::OsString;
struct NoInputs;
impl InvocationInputs for NoInputs {
    fn request(&self, _: &str, _: &CodecLimits) -> Result<Vec<u8>, ParseFailure> {
        panic!("static command read an input file")
    }
    fn targets(&self, _: &str, _: &CodecLimits) -> Result<serde_json::Value, ParseFailure> {
        panic!("static command read targets")
    }
}
fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
    BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap()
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
fn parsed(
    registry: &impl CommandRegistry,
    codec: &impl ContractCodec,
    arguments: &[&str],
) -> ParsedInvocation {
    parse::parse(
        registry,
        codec,
        &NoInputs,
        &arguments.iter().map(OsString::from).collect::<Vec<_>>(),
        CodecLimits {
            max_bytes: UInt64Decimal("1048576".into()),
            max_depth: 64,
            max_items: UInt64Decimal("65536".into()),
        },
    )
    .unwrap()
}
fn no_version() -> Result<VersionData, CodecError> {
    panic!("an unrelated command initialized version/runtime services")
}
fn with_request_identity(
    mut invocation: ParsedInvocation,
    registry: &impl CommandRegistry,
    codec: &impl ContractCodec,
) -> ParsedInvocation {
    // Query --request-id flags are intentionally absent from the registered CLI;
    // their optional wire transport identity is supplied through structured input.
    let spec = registry
        .lookup(
            &CommandKey {
                executable: Program::Migra,
                path: invocation.request.header().command.to_vec(),
            },
            1,
        )
        .unwrap();
    let contract = ContractId {
        kind: spec.input.id.clone(),
        revision: spec.input.revision,
    };
    let original = codec
        .canonicalize(
            &contract,
            &TypedDocument::CliRequest(Box::new(invocation.request)),
        )
        .unwrap();
    let mut document: serde_json::Value = serde_json::from_slice(&original.bytes).unwrap();
    document["request_id"] = serde_json::json!("request-original");
    invocation.request = codec
        .decode_request(DecodeRequest {
            contract,
            bytes: &serde_json::to_vec(&document).unwrap(),
            limits: CodecLimits {
                max_bytes: UInt64Decimal("1048576".into()),
                max_depth: 64,
                max_items: UInt64Decimal("65536".into()),
            },
        })
        .unwrap()
        .value;
    invocation
}
#[test]
fn admitted_static_commands_reach_real_views_and_wire_validation_with_original_request_identity() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    for (words, json) in [
        (vec!["env", "create", "--help"], false),
        (vec!["schema", "--document=project", "--output=json"], true),
        (vec!["capabilities", "--output=json", "--quiet"], true),
        (vec!["completion", "bash"], false),
    ] {
        let invocation =
            with_request_identity(parsed(&registry, &codec, &words), &registry, &codec);
        let StaticDispatch::Handled(result) = execute_static(
            &registry,
            &codec,
            invocation,
            OpaqueId("invocation-original".into()),
            &context(),
            no_version,
        )
        .unwrap() else {
            panic!("static query delegated")
        };
        assert_eq!(result.result.invocation_id.0, "invocation-original");
        assert_eq!(
            result.result.request_id,
            Nullable::Value(OpaqueId("request-original".into()))
        );
        assert_eq!(result.result.outcome, CommandOutcome::Succeeded);
        assert_eq!(result.result.effect_status, EffectStatus::None);
        assert_eq!(result.exit.code, 0);
        assert_eq!(
            result.directive.exit,
            OutputExitExpectation::Assessed { code: 0 }
        );
        assert_eq!(result.directive.effect_status, EffectStatus::None);
        assert_eq!(
            result.directive.final_envelope,
            if json {
                EnvelopeDisposition::ExactlyOneIfWriteSucceeds
            } else {
                EnvelopeDisposition::Never
            }
        );
        assert!(result.output.stderr.is_empty());
        assert!(!result.output.stdout.is_empty());
        if json {
            let value: serde_json::Value = serde_json::from_slice(&result.output.stdout).unwrap();
            assert_eq!(value["request_id"], "request-original");
            assert_eq!(result.output.stdout.last(), Some(&b'\n'));
        } else {
            assert_ne!(result.output.stdout[0], b'{');
        }
    }
}
#[test]
fn live_and_manifest_bound_requests_delegate_the_exact_parsed_body_options_services_and_ids() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    for words in [
        vec!["capabilities", "--live", "--output=json"],
        vec![
            "schema",
            "--operation=postgresql.sql",
            "--operation-version=1",
        ],
    ] {
        let invocation =
            with_request_identity(parsed(&registry, &codec, &words), &registry, &codec);
        let expected_request = invocation.request.clone();
        let expected_options = invocation.options.clone();
        let expected_services = invocation.services.clone();
        let StaticDispatch::Runtime {
            invocation,
            invocation_id,
        } = execute_static(
            &registry,
            &codec,
            invocation,
            OpaqueId("invocation-original".into()),
            &context(),
            no_version,
        )
        .unwrap()
        else {
            panic!("runtime request fabricated a static result")
        };
        assert_eq!(invocation_id.0, "invocation-original");
        assert_eq!(invocation.request, expected_request);
        assert_eq!(invocation.options, expected_options);
        assert_eq!(invocation.services, expected_services);
    }
}
#[test]
fn mismatched_raw_headers_reject_before_query_or_version_initialization() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let mut invocation = parsed(&registry, &codec, &["version"]);
    let cli::CommandInput::Version(request) = &mut invocation.request else {
        panic!("wrong request")
    };
    request.command = vec!["env".into(), "create".into()];
    let error = match execute_static(
        &registry,
        &codec,
        invocation,
        OpaqueId("invocation-original".into()),
        &context(),
        no_version,
    ) {
        Err(error) => error,
        Ok(_) => panic!("mismatched header accepted"),
    };
    assert_eq!(
        error.cause.codec().unwrap().code,
        CodecErrorCode::InvalidValue
    );
}

#[test]
fn unsupported_api_and_output_modes_reject_with_distinct_causes_before_version_loading() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let mut invocation = parsed(&registry, &codec, &["version"]);
    let cli::CommandInput::Version(request) = &mut invocation.request else {
        panic!("wrong request")
    };
    request.api_version = 2;
    let error = match execute_static(
        &registry,
        &codec,
        invocation,
        OpaqueId("invocation-original".into()),
        &context(),
        no_version,
    ) {
        Err(error) => error,
        Ok(_) => panic!("unsupported API accepted"),
    };
    assert_eq!(
        error.cause.codec().unwrap().code,
        CodecErrorCode::UnsupportedContract
    );
    let mut invocation = parsed(&registry, &codec, &["version"]);
    invocation.options.output = OutputMode::Jsonl;
    let error = match execute_static(
        &registry,
        &codec,
        invocation,
        OpaqueId("invocation-original".into()),
        &context(),
        no_version,
    ) {
        Err(error) => error,
        Ok(_) => panic!("unsupported output mode accepted"),
    };
    assert_eq!(
        error.cause.codec().unwrap().code,
        CodecErrorCode::InvalidValue
    );
}
