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
fn application_facts(unknown: bool) -> TypedFailureFacts {
    TypedFailureFacts {
        contract: CompletionContract::Mutation,
        completion: if unknown {
            CompletionFact::Unknown
        } else {
            CompletionFact::Met
        },
        dispatch: if unknown {
            DispatchStage::MayHaveSent
        } else {
            DispatchStage::Sent
        },
        effect: if unknown {
            EffectStatus::Unknown
        } else {
            EffectStatus::Complete
        },
        effect_resolution: if unknown {
            EffectResolution::Unresolved
        } else {
            EffectResolution::Confirmed
        },
        condition: ConditionStatus::NotChecked,
        output: if unknown {
            OutputKnowledge::Unknown
        } else {
            OutputKnowledge::Available
        },
        required_effect: true,
        required_condition: false,
        required_completion: false,
        same_request_verified: false,
        reporting_failed: false,
        failures: vec![],
        queried_subject_effect: None,
    }
}
fn application_invocation(
    registry: &impl CommandRegistry,
    codec: &impl ContractCodec,
    mode: OutputMode,
) -> ParsedInvocation {
    let mut invocation = parsed(
        registry,
        codec,
        &["capabilities", "--live", "--output=json"],
    );
    invocation.request = cli::CommandInput::EnvCreate(Box::new(cli::CliRequest {
        api_version: 1,
        command: vec!["env".into(), "create".into()],
        request_id: Some(OpaqueId("request-original".into())),
        body: cli::EnvCreateInput {
            name: "preview/任意 🌍".into(),
        },
    }));
    invocation.options.output = mode;
    invocation
}
#[test]
fn application_unknown_effect_reaches_wire_and_failed_delivery_without_reclassification() {
    let registry =
        BuiltinRegistry::load(|cause| panic!("unexpected codec failure: {cause:?}")).unwrap();
    let codec = ProtocolCodec::new(&registry);
    let engine = classifier::AssessmentEngine::builtin().unwrap();
    let invocation = application_invocation(&registry, &codec, OutputMode::Json);
    let catalog = diagnostics::DiagnosticCatalog::builtin().unwrap();
    let mut facts = catalog.input_facts(
        OpaqueId("invocation-original".into()),
        Program::Migra,
        vec!["env".into(), "create".into()],
    );
    facts.origin = DiagnosticOrigin::Builtin {
        component: "migra-app".into(),
    };
    facts.dispatch = DispatchKnowledge::MayHaveSent {
        evidence_refs: vec![],
    };
    facts.effect = EffectKnowledge::Unknown {
        evidence_refs: vec![],
    };
    facts.request = Some(RequestLink {
        request_id: OpaqueId("request-original".into()),
        operation_id: None,
        run_id: None,
        effect_ids: vec![],
        attempt_id: None,
        session_generation: None,
        expected_revision: None,
        observed_revision: None,
    });
    facts.context_slots.insert(
        catalog::ContextSlot::Request,
        ContextSlotValue::Observed {
            value: Box::new(ContextObservedValue::Identity {
                namespace: catalog::ContextSlot::Request,
                value: OpaqueId("request-original".into()),
            }),
        },
    );
    facts.context_slots.insert(
        catalog::ContextSlot::Phase,
        ContextSlotValue::Observed {
            value: Box::new(ContextObservedValue::Phase {
                value: Phase::Materialization,
            }),
        },
    );
    facts.missing_facts.push(MissingFact {
        kind: MissingFactKind::EffectOutcome,
        scope: DiagnosticScope::Invocation,
    });
    let diagnostic = catalog
        .issue(diagnostics::DiagnosticEmission {
            code: DiagnosticCode("migra.execution.outcome_unknown".into()),
            parameters: Default::default(),
            severity: Severity::Error,
            phase: Phase::Materialization,
            retry: Retry::ReconcileFirst,
            facts,
            path: Location::None,
            related: vec![],
            observation: diagnostics::ObservationContext::OwnedContract,
        })
        .unwrap();
    let outcome = migra_app::foundation::UseCaseResult::assess(
        &engine,
        application_facts(true),
        None,
        vec![diagnostic],
        vec![],
    )
    .unwrap();
    let prepared = match prepare_application(
        &registry,
        &codec,
        &invocation,
        outcome,
        ApplicationPresentation {
            transcript: None,
            result_receipt: None,
        },
        Presentation {
            invocation_id: OpaqueId("invocation-original".into()),
            context: &context(),
        },
        &engine,
    ) {
        Ok(prepared) => prepared,
        Err(failure) => panic!("valid original outcome must encode: {:?}", failure.cause),
    };
    assert_eq!(prepared.exit.code, 6);
    let wire: serde_json::Value = serde_json::from_slice(&prepared.output.stdout).unwrap();
    assert_eq!(wire["request_id"], "request-original");
    assert_eq!(wire["effect_status"], "unknown");
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let delivery = prepared.deliver(&mut Broken, &mut Vec::new()).unwrap();
    assert_eq!(
        delivery.directive.exit,
        OutputExitExpectation::Assessed { code: 6 }
    );
}
#[test]
fn application_encoding_or_projection_failure_retains_the_original_outcome_and_receipt() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let engine = classifier::AssessmentEngine::builtin().unwrap();
    let invocation = application_invocation(&registry, &codec, OutputMode::Text);
    let receipt = ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: codec::sha256(b"original-receipt"),
        byte_length: UInt64Decimal("16".into()),
    };
    for unknown in [false, true] {
        let facts = application_facts(unknown);
        let outcome = migra_app::foundation::UseCaseResult::assess(
            &engine,
            facts.clone(),
            None,
            vec![],
            vec![],
        )
        .unwrap();
        let failure = match prepare_application(
            &registry,
            &codec,
            &invocation,
            outcome,
            ApplicationPresentation {
                transcript: None,
                result_receipt: Some(receipt.clone()),
            },
            Presentation {
                invocation_id: OpaqueId("invocation-original".into()),
                context: &context(),
            },
            &engine,
        ) {
            Err(failure) => failure,
            Ok(_) => panic!("text requires the use-case owner's projection"),
        };
        assert_eq!(failure.original.facts(), &facts);
        assert_eq!(failure.result_receipt, Some(receipt.clone()));
        assert_eq!(failure.exit_code(), if unknown { 6 } else { 1 });
        assert_eq!(
            failure.reporting.as_ref().unwrap().effect_status,
            facts.effect
        );
    }
}
#[test]
fn actual_admission_failure_reaches_its_selected_or_ambiguous_format_without_another_input_read() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    for (words, mode) in [
        (vec!["unknown", "--output=json"], OutputMode::Json),
        (
            vec!["schema", "--input=-", "--output=json", "--output=json"],
            OutputMode::Text,
        ),
        (
            vec!["schema", "--input=-", "--output=jsonl"],
            OutputMode::Jsonl,
        ),
    ] {
        let failure = parse::admit(
            &registry,
            &codec,
            &NoInputs,
            &words.iter().map(OsString::from).collect::<Vec<_>>(),
            CodecLimits {
                max_bytes: UInt64Decimal("4096".into()),
                max_depth: 32,
                max_items: UInt64Decimal("256".into()),
            },
        )
        .err()
        .unwrap();
        let rejected = reject_admission(
            &registry,
            &codec,
            OpaqueId("invocation-original".into()),
            &failure,
            &context(),
        )
        .unwrap();
        assert_eq!(rejected.directive.mode, mode);
        assert_eq!(rejected.exit.code, 2);
        if mode == OutputMode::Jsonl {
            assert!(rejected.output.stdout.is_empty());
        } else if mode == OutputMode::Json {
            let value: serde_json::Value = serde_json::from_slice(&rejected.output.stdout).unwrap();
            assert_eq!(value["command"], serde_json::json!([]));
        } else {
            assert_eq!(
                rejected.directive.final_envelope,
                EnvelopeDisposition::Never
            );
            assert!(!rejected.output.stdout.starts_with(b"{"));
        }
    }
}
#[test]
fn unknown_command_selection_uses_the_common_error_envelope_and_no_raw_argument_identity() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    let failure = parse::select(
        &registry,
        &[OsString::from("credential-like-unrecognized-value")],
    )
    .err()
    .unwrap();
    for output in [OutputMode::Json, OutputMode::Text, OutputMode::Jsonl] {
        let options = cli::InvocationOptions {
            output,
            color: cli::ColorMode::Never,
            no_input: true,
            interactive: false,
            quiet: true,
            wait_timeout: None,
            project: None,
            config: None,
        };
        let rejected = reject_unselected(
            &registry,
            &codec,
            OpaqueId("invocation-original".into()),
            &failure,
            &options,
            &context(),
        )
        .unwrap();
        assert_eq!(rejected.exit.code, 2);
        assert!(rejected.result.command.is_empty());
        assert!(matches!(rejected.result.request_id, Nullable::Null));
        for bytes in [&rejected.output.stdout, &rejected.output.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains("credential-like-unrecognized-value"));
        }
        match output {
            OutputMode::Json => {
                let value: serde_json::Value =
                    serde_json::from_slice(&rejected.output.stdout).unwrap();
                assert_eq!(value["command"], serde_json::json!([]));
                assert_eq!(value["invocation_id"], "invocation-original");
                assert!(rejected.output.stderr.is_empty());
                assert_eq!(
                    rejected
                        .output
                        .stdout
                        .iter()
                        .filter(|b| **b == b'\n')
                        .count(),
                    1
                );
            }
            OutputMode::Jsonl => {
                assert!(rejected.output.stdout.is_empty());
                assert!(!rejected.output.stderr.is_empty());
            }
            OutputMode::Text => assert!(!rejected.output.stderr.is_empty()),
        }
    }
}

#[test]
fn rejected_selected_requests_preserve_typed_exits_and_never_invent_requests_or_run_events() {
    let registry = registry();
    let codec = ProtocolCodec::new(&registry);
    for (words, native, expected) in [
        (
            vec!["schema", "--document=project", "--output=json"],
            migra_platform::PlatformErrorCode::PermissionDenied,
            3,
        ),
        (
            vec!["run", "events", "--run=original-run", "--output=jsonl"],
            migra_platform::PlatformErrorCode::Missing,
            8,
        ),
    ] {
        let selected = parse::select(
            &registry,
            &words.iter().map(OsString::from).collect::<Vec<_>>(),
        )
        .unwrap();
        let options = cli::InvocationOptions {
            output: if expected == 8 {
                OutputMode::Jsonl
            } else {
                OutputMode::Json
            },
            color: cli::ColorMode::Never,
            no_input: true,
            interactive: false,
            quiet: true,
            wait_timeout: None,
            project: None,
            config: None,
        };
        let failure = ParseFailure {
            cause: parse::AdmissionCause::Input(crate::inputs::InputIssue::Native(
                migra_platform::input::InputFailure {
                    code: native,
                    os_code: None,
                },
            )),
            diagnostics: vec![],
        };
        let rejected = reject_selected(
            &registry,
            &codec,
            selected.spec,
            &failure,
            crate::diagnostics::AdmissionBoundary::RequestDocument,
            &options,
            Presentation {
                invocation_id: OpaqueId("invocation-original".into()),
                context: &context(),
            },
        )
        .unwrap();
        assert_eq!(rejected.exit.code, expected);
        assert_eq!(rejected.result.effect_status, EffectStatus::None);
        assert!(matches!(rejected.result.request_id, Nullable::Null));
        assert!(matches!(rejected.result.data, Nullable::Null));
        if options.output == OutputMode::Jsonl {
            assert!(rejected.output.stdout.is_empty());
            assert!(!rejected.output.stderr.is_empty());
        } else {
            let value: serde_json::Value = serde_json::from_slice(&rejected.output.stdout).unwrap();
            assert_eq!(value["invocation_id"], "invocation-original");
            assert!(value["request_id"].is_null());
            assert!(rejected.output.stderr.is_empty());
        }
    }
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
        let expected = result.output.stdout.clone();
        let mut stdout = vec![];
        let mut stderr = vec![];
        let delivered = result.deliver(&mut stdout, &mut stderr).unwrap();
        assert_eq!(stdout, expected);
        assert!(stderr.is_empty());
        assert!(delivered.failures.is_empty());
        assert_eq!(
            delivered.directive.exit,
            OutputExitExpectation::Assessed { code: 0 }
        );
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
