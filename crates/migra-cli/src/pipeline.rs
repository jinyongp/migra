//! Static command execution through the real registry, assessor, codec and view.
//! Delegation transfers the original parsed invocation; it never reparses input,
//! allocates request IDs, initializes providers or treats an absent service as success.
use crate::{ParsedInvocation, discovery, output, parse::ParseFailure, views};
use migra_contracts::{
    cli::{CommandData, VersionData},
    codec::CodecFailure,
    commands::{CodecError, CodecErrorCode, CommandKey, CommandRegistry, ContractCodec},
    registry::BuiltinRegistry,
    text::TextPresentationContext,
    *,
};

#[cfg(test)]
#[path = "pipeline_tests.rs"]
mod tests;

pub struct StaticResult {
    pub result: ResultEnvelope<CommandData>,
    pub output: output::PreparedOutput,
    pub exit: ExitAssessment,
    pub directive: OutputDirective,
    facts: OutputFacts,
    policy: output_policy::OutputPolicyEngine,
    presentation: TextPresentationContext,
    recovery: Option<crate::text::Action>,
}
impl StaticResult {
    /// Consume this invocation's prepared output once. Write success is not
    /// receipt proof and a transport failure never reaches runtime dispatch.
    pub fn deliver(
        self,
        stdout: &mut impl std::io::Write,
        stderr: &mut impl std::io::Write,
    ) -> Result<output::Delivery, classifier::AssessmentError> {
        self.output.deliver_with_recovery(
            &self.facts,
            &self.policy,
            &self.presentation,
            stdout,
            stderr,
            self.recovery.as_ref(),
        )
    }
}
pub enum StaticDispatch {
    Handled(Box<StaticResult>),
    Runtime {
        invocation: ParsedInvocation,
        invocation_id: OpaqueId,
    },
}

/// Reporting failures retain the original app outcome, including effect and
/// dispatch knowledge. They never become a new admission rejection or replay.
pub struct ApplicationReportFailure {
    pub original: Box<migra_app::foundation::UseCaseResult<CommandData>>,
    pub cause: ParseFailure,
    pub reporting: Result<SemanticAssessment, classifier::AssessmentError>,
    pub result_receipt: Option<ArtifactRef>,
}
impl ApplicationReportFailure {
    pub fn exit_code(&self) -> u8 {
        self.reporting
            .as_ref()
            .map(|value| value.assessment.code)
            .unwrap_or_else(|_| {
                let original = self.original.assessment().assessment.code;
                if original == 0 { 1 } else { original }
            })
    }
}

pub struct Presentation<'a> {
    pub invocation_id: OpaqueId,
    pub context: &'a TextPresentationContext,
}

pub struct ApplicationPresentation {
    pub transcript: Option<crate::text::Transcript>,
    pub result_receipt: Option<ArtifactRef>,
}

/// The reason for a folder that this Migra home does not know.
pub(crate) const UNKNOWN_FOLDER: &str = "local.folder-project";

/// How to go on in a folder that this Migra home does not know.
fn folder_advice(
    invocation: &ParsedInvocation,
    diagnostics: &[CommandDiagnostic],
    context: &TextPresentationContext,
) -> Option<String> {
    let unknown = DiagnosticParameterValue::TextSafe {
        value: UNKNOWN_FOLDER.into(),
    };
    diagnostics
        .iter()
        .flat_map(|diagnostic| diagnostic.parameters.values())
        .any(|value| *value == unknown)
        .then(|| {
            let mut argv = vec!["migra".to_owned()];
            if let Some(project) = &invocation.options.project {
                argv.extend(["--project".into(), project.0.clone()]);
            }
            argv.push("init".into());
            let action = crate::text::Action {
                message: "This Migra home does not know this folder. Connect it to the \
                          project in its migra.toml, or start a new project."
                    .into(),
                argv,
                original_reference: None,
            };
            let width = crate::text::columns(context, text::TextStream::Stderr);
            crate::text::advisory(&action, width)
        })
}

/// Convert an already assessed application outcome into the same framing and
/// sink-delivery path as static queries. The use-case owner supplies its typed
/// human projection; there is no generic raw-data fallback or second dispatch.
pub fn prepare_application<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    invocation: &ParsedInvocation,
    outcome: migra_app::foundation::UseCaseResult<CommandData>,
    rendered: ApplicationPresentation,
    presentation: Presentation<'_>,
    engine: &classifier::AssessmentEngine,
) -> Result<StaticResult, Box<ApplicationReportFailure>> {
    let Presentation {
        invocation_id,
        context,
    } = presentation;
    let ApplicationPresentation {
        mut transcript,
        result_receipt,
    } = rendered;
    if let Some(text) = &mut transcript
        && let Some(advice) = folder_advice(invocation, outcome.diagnostics(), context)
    {
        text.stderr.push_str(&advice);
    }
    let prepare = || -> Result<StaticResult, ParseFailure> {
        let header = invocation.request.header();
        if header.api_version != 1
            || !header.command.iter().map(String::as_str).eq(invocation
                .request
                .declared_path()
                .iter()
                .copied())
        {
            return Err(invalid(CodecErrorCode::InvalidValue));
        }
        let key = CommandKey {
            executable: Program::Migra,
            path: header.command.to_vec(),
        };
        let spec = registry.lookup(&key, header.api_version)?;
        let assessment = outcome.assessment();
        let result = ResultEnvelope {
            api_version: 1,
            command: key.path,
            invocation_id: invocation_id.clone(),
            request_id: header
                .request_id
                .cloned()
                .map(Nullable::Value)
                .unwrap_or(Nullable::Null),
            outcome: assessment.outcome,
            effect_status: assessment.effect_status,
            condition_status: assessment.condition_status,
            data: outcome
                .data()
                .cloned()
                .map(Nullable::Value)
                .unwrap_or(Nullable::Null),
            diagnostics: outcome.diagnostics().to_vec(),
            next_actions: outcome.next_actions().to_vec(),
        };
        let policy = output_policy::OutputPolicyEngine::new(registry.output_policy().clone())?;
        let facts = OutputFacts {
            selection: selected_format(invocation.options.output),
            command: if spec.key.path == ["run", "events"] {
                OutputCommandSupport::RunEvents
            } else {
                OutputCommandSupport::Ordinary
            },
            input: OutputInputState::Parsed,
            termination: OutputTermination::Normal,
            stdout: StdoutState::Available,
            stderr_available: true,
            stderr_failed: false,
            quiet: invocation.options.quiet,
            stdout_is_terminal: context.stdout_is_terminal,
            assessed_exit: assessment.assessment.code,
            effect_status: assessment.effect_status,
            last_complete_event_cursor: match &invocation.request {
                cli::CommandInput::RunEvents(request)
                    if invocation.options.output == OutputMode::Jsonl =>
                {
                    request.body.after.clone()
                }
                _ => None,
            },
            incomplete_event_cursor: None,
        };
        let directive = policy.assess(&facts)?;
        let output = if invocation.options.output == OutputMode::Jsonl
            && spec.key.path == ["run", "events"]
        {
            let mut stdout = Vec::new();
            if let Nullable::Value(CommandData::RunEvents(data)) = &result.data {
                let codec = migra_contracts::protocol::ProtocolCodec::new(registry);
                for event in &data.events {
                    stdout.extend(output::event(&codec, event)?.stdout);
                }
            }
            output::PreparedOutput {
                stdout,
                stderr: transcript
                    .as_ref()
                    .map_or_else(Vec::new, |text| text.stderr.as_bytes().to_vec()),
                result_receipt: None,
            }
        } else {
            output::result(
                codec,
                spec,
                &result,
                &invocation.options,
                transcript.clone(),
                result_receipt.clone(),
            )?
        };
        Ok(StaticResult {
            result,
            output,
            exit: assessment.assessment.clone(),
            directive,
            facts,
            policy,
            presentation: *context,
            recovery: header.request_id.map(|id| {
                crate::views::advice(
                    &invocation.options,
                    &["request", "show"],
                    &id.0,
                    "Recover the original request result before submitting another operation.",
                )
            }),
        })
    };
    match prepare() {
        Ok(prepared) => Ok(prepared),
        Err(cause) => {
            let reporting = outcome.reporting_failure(engine);
            Err(Box::new(ApplicationReportFailure {
                original: Box::new(outcome),
                cause,
                reporting,
                result_receipt,
            }))
        }
    }
}

/// A selected command's failed admission is still its own invocation, never a
/// successful substitute query or a receipt for a prior application attempt.
pub fn reject_selected<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    spec: &commands::CommandSpec,
    failure: &ParseFailure,
    boundary: crate::diagnostics::AdmissionBoundary,
    options: &cli::InvocationOptions,
    presentation: Presentation<'_>,
) -> Result<StaticResult, ParseFailure> {
    if registry.lookup(&spec.key, 1)? != spec || !spec.output_modes.contains(&options.output) {
        return Err(invalid(CodecErrorCode::InvalidValue));
    }
    prepare_rejection(
        registry,
        codec,
        presentation,
        Rejection {
            spec: Some(spec),
            failure,
            boundary,
            options,
            selection: selected_format(options.output),
            request_id: None,
        },
    )
}
/// Failed command selection retains no unrecognized argv as a command identity.
pub fn reject_unselected<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    invocation_id: OpaqueId,
    failure: &ParseFailure,
    options: &cli::InvocationOptions,
    context: &TextPresentationContext,
) -> Result<StaticResult, ParseFailure> {
    prepare_rejection(
        registry,
        codec,
        Presentation {
            invocation_id,
            context,
        },
        Rejection {
            spec: None,
            failure,
            boundary: crate::diagnostics::AdmissionBoundary::CommandSelection,
            options,
            selection: selected_format(options.output),
            request_id: None,
        },
    )
}
fn selected_format(mode: OutputMode) -> FormatSelection {
    match mode {
        OutputMode::Text => FormatSelection::Text,
        OutputMode::Json => FormatSelection::Json,
        OutputMode::Jsonl => FormatSelection::Jsonl,
    }
}
/// Render the original admission failure without reparsing argv or rereading a
/// request. An ambiguous format gets the policy's explicit text fallback.
pub fn reject_admission<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    invocation_id: OpaqueId,
    failure: &crate::parse::AdmissionFailure<'_>,
    context: &TextPresentationContext,
) -> Result<StaticResult, ParseFailure> {
    if let Some(spec) = failure.command
        && registry.lookup(&spec.key, 1)? != spec
    {
        return Err(invalid(CodecErrorCode::InvalidValue));
    }
    let options = cli::InvocationOptions {
        output: match failure.format {
            FormatSelection::Json => OutputMode::Json,
            FormatSelection::Jsonl => OutputMode::Jsonl,
            _ => OutputMode::Text,
        },
        color: failure.color,
        no_input: true,
        interactive: false,
        quiet: false,
        wait_timeout: None,
        project: None,
        config: None,
    };
    prepare_rejection(
        registry,
        codec,
        Presentation {
            invocation_id,
            context,
        },
        Rejection {
            spec: failure.command,
            failure: &failure.error,
            boundary: failure.boundary,
            options: &options,
            selection: failure.format,
            request_id: None,
        },
    )
}
/// Host service admission after parsing, before any use-case dispatch. Keep the
/// admitted transport request ID, including failure before JSONL streaming.
/// An effect/reporting failure must use prepare_application instead.
pub fn reject_runtime_admission<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    invocation: &ParsedInvocation,
    invocation_id: OpaqueId,
    failure: &ParseFailure,
    context: &TextPresentationContext,
) -> Result<StaticResult, ParseFailure> {
    let header = invocation.request.header();
    if !header.command.iter().map(String::as_str).eq(invocation
        .request
        .declared_path()
        .iter()
        .copied())
    {
        return Err(invalid(CodecErrorCode::InvalidValue));
    }
    let key = CommandKey {
        executable: Program::Migra,
        path: header.command.to_vec(),
    };
    let spec = registry.lookup(&key, header.api_version)?;
    if !spec.output_modes.contains(&invocation.options.output) {
        return Err(invalid(CodecErrorCode::InvalidValue));
    }
    prepare_rejection(
        registry,
        codec,
        Presentation {
            invocation_id,
            context,
        },
        Rejection {
            spec: Some(spec),
            failure,
            boundary: crate::diagnostics::AdmissionBoundary::StaticQuery,
            options: &invocation.options,
            selection: selected_format(invocation.options.output),
            request_id: header.request_id.cloned(),
        },
    )
}
struct Rejection<'a> {
    spec: Option<&'a commands::CommandSpec>,
    failure: &'a ParseFailure,
    boundary: crate::diagnostics::AdmissionBoundary,
    options: &'a cli::InvocationOptions,
    selection: FormatSelection,
    request_id: Option<OpaqueId>,
}
fn prepare_rejection<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    presentation: Presentation<'_>,
    rejection: Rejection<'_>,
) -> Result<StaticResult, ParseFailure> {
    let Presentation {
        invocation_id,
        context,
    } = presentation;
    let Rejection {
        spec,
        failure,
        boundary,
        options,
        selection,
        request_id,
    } = rejection;
    let assessment = crate::admission::assess(
        &classifier::AssessmentEngine::builtin()?,
        &failure.cause,
        boundary,
    )?;
    let publisher = crate::diagnostics::InvocationDiagnostics::new(
        std::sync::Arc::new(
            diagnostics::DiagnosticCatalog::builtin()
                .map_err(|_| invalid(CodecErrorCode::UnresolvedSchema))?,
        ),
        invocation_id.clone(),
        spec,
    )
    .map_err(|_| classifier::AssessmentError::InvalidFacts("Invalid admission identity."))?;
    let diagnostics = publisher
        .failure(failure, boundary)
        .map_err(|_| classifier::AssessmentError::InvalidFacts("Invalid admission diagnostic."))?;
    let policy = output_policy::OutputPolicyEngine::new(registry.output_policy().clone())?;
    let facts = OutputFacts {
        selection,
        command: if spec.is_some_and(|spec| spec.key.path == ["run", "events"]) {
            OutputCommandSupport::RunEvents
        } else {
            OutputCommandSupport::Ordinary
        },
        input: if assessment.assessment.code == 2 {
            OutputInputState::Rejected
        } else {
            OutputInputState::Unavailable
        },
        termination: OutputTermination::Normal,
        stdout: StdoutState::Available,
        stderr_available: true,
        stderr_failed: false,
        quiet: options.quiet,
        stdout_is_terminal: context.stdout_is_terminal,
        assessed_exit: assessment.assessment.code,
        effect_status: assessment.effect_status,
        last_complete_event_cursor: None,
        incomplete_event_cursor: None,
    };
    let directive = policy.assess(&facts)?;
    let result = ResultEnvelope {
        api_version: 1,
        command: spec.map(|spec| spec.key.path.clone()).unwrap_or_default(),
        invocation_id,
        // Only a fully parsed invocation admits a transport request identity.
        request_id: request_id.map(Nullable::Value).unwrap_or(Nullable::Null),
        outcome: assessment.outcome,
        effect_status: assessment.effect_status,
        condition_status: assessment.condition_status,
        data: Nullable::Null,
        diagnostics,
        next_actions: vec![],
    };
    let messages = crate::text::diagnostic_messages(&result.diagnostics);
    let action = (assessment.assessment.code == 2).then(|| {
        let mut argv = vec!["migra".into()];
        let message = if let Some(spec) = spec {
            argv.extend(spec.key.path.iter().cloned());
            "Check the accepted arguments for this command."
        } else {
            "List the available commands."
        };
        if argv.last().is_none_or(|word| word != "--help") {
            argv.push("--help".into());
        }
        crate::text::Action {
            message: message.into(),
            argv,
            original_reference: None,
        }
    });
    let transcript = crate::text::summary(
        &crate::text::Summary {
            profile: text::TextProfile::Summary,
            status: crate::text::status(assessment.outcome, assessment.effect_status),
            headline: if spec.is_none()
                && boundary == crate::diagnostics::AdmissionBoundary::CommandSelection
            {
                "Command not recognized"
            } else {
                "Request rejected before execution"
            },
            context: None,
            consequences: &[],
            diagnostics: &messages,
            action: action.as_ref(),
        },
        options,
        context,
    );
    let unselected = if spec.is_none() {
        Some(codec.encode_unselected_result(&result)?)
    } else {
        None
    };
    let output = if options.output == OutputMode::Jsonl {
        // The failed invocation owns no run event/cursor and cannot manufacture
        // a synthetic event or put an ordinary final envelope in a JSONL stream.
        output::PreparedOutput {
            stdout: vec![],
            stderr: transcript.stderr.into_bytes(),
            result_receipt: None,
        }
    } else if let Some(spec) = spec {
        output::result(codec, spec, &result, options, Some(transcript), None)?
    } else if options.output == OutputMode::Json {
        let mut bytes = unselected.expect("unselected result validated");
        bytes.push(b'\n');
        output::PreparedOutput {
            stdout: bytes,
            stderr: vec![],
            result_receipt: None,
        }
    } else {
        output::PreparedOutput {
            stdout: transcript.stdout.into_bytes(),
            stderr: transcript.stderr.into_bytes(),
            result_receipt: None,
        }
    };
    Ok(StaticResult {
        result,
        output,
        exit: assessment.assessment,
        directive,
        facts,
        policy,
        presentation: *context,
        recovery: None,
    })
}
fn invalid(code: CodecErrorCode) -> ParseFailure {
    CodecFailure::from(code).into()
}
pub fn execute_static<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    invocation: ParsedInvocation,
    invocation_id: OpaqueId,
    context: &TextPresentationContext,
    version: impl FnOnce() -> Result<VersionData, CodecError>,
) -> Result<StaticDispatch, ParseFailure> {
    let header = invocation.request.header();
    if header.api_version != 1 {
        return Err(invalid(CodecErrorCode::UnsupportedContract));
    }
    if !header.command.iter().map(String::as_str).eq(invocation
        .request
        .declared_path()
        .iter()
        .copied())
    {
        return Err(invalid(CodecErrorCode::InvalidValue));
    }
    let key = CommandKey {
        executable: Program::Migra,
        path: header.command.to_vec(),
    };
    let spec = registry.lookup(&key, header.api_version)?;
    if !spec.output_modes.contains(&invocation.options.output) {
        return Err(invalid(CodecErrorCode::InvalidValue));
    }
    let Some(data) = discovery::dispatch(&invocation.request, registry, version)? else {
        return Ok(StaticDispatch::Runtime {
            invocation,
            invocation_id,
        });
    };
    // These handlers query only supplied/embedded metadata. Target observations
    // and live capabilities take the runtime branch rather than borrowing these facts.
    let assessment = classifier::AssessmentEngine::builtin()?.assess(&TypedFailureFacts {
        contract: CompletionContract::Query,
        completion: CompletionFact::Met,
        dispatch: DispatchStage::NotApplicable,
        effect: EffectStatus::None,
        effect_resolution: EffectResolution::NotApplicable,
        condition: ConditionStatus::NotChecked,
        output: OutputKnowledge::Available,
        required_effect: false,
        required_condition: false,
        required_completion: false,
        same_request_verified: false,
        reporting_failed: false,
        failures: vec![],
        queried_subject_effect: None,
    })?;
    let policy = output_policy::OutputPolicyEngine::new(registry.output_policy().clone())?;
    let facts = OutputFacts {
        selection: match invocation.options.output {
            OutputMode::Text => FormatSelection::Text,
            OutputMode::Json => FormatSelection::Json,
            OutputMode::Jsonl => FormatSelection::Jsonl,
        },
        command: OutputCommandSupport::Ordinary,
        input: OutputInputState::Parsed,
        termination: OutputTermination::Normal,
        stdout: StdoutState::Available,
        stderr_available: true,
        stderr_failed: false,
        quiet: invocation.options.quiet,
        stdout_is_terminal: context.stdout_is_terminal,
        assessed_exit: assessment.assessment.code,
        effect_status: assessment.effect_status,
        last_complete_event_cursor: None,
        incomplete_event_cursor: None,
    };
    let directive = policy.assess(&facts)?;
    let transcript = views::discovery(&data, &invocation.options, context);
    let result = ResultEnvelope {
        api_version: 1,
        command: key.path.clone(),
        invocation_id,
        request_id: header
            .request_id
            .cloned()
            .map(Nullable::Value)
            .unwrap_or(Nullable::Null),
        outcome: assessment.outcome,
        effect_status: assessment.effect_status,
        condition_status: assessment.condition_status,
        data: Nullable::Value(data),
        diagnostics: vec![],
        next_actions: vec![],
    };
    let output = output::result(codec, spec, &result, &invocation.options, transcript, None)?;
    Ok(StaticDispatch::Handled(Box::new(StaticResult {
        result,
        output,
        exit: assessment.assessment,
        directive,
        facts,
        policy,
        presentation: *context,
        recovery: None,
    })))
}
