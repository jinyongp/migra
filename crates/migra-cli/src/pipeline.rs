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
}
pub enum StaticDispatch {
    Handled(Box<StaticResult>),
    Runtime {
        invocation: ParsedInvocation,
        invocation_id: OpaqueId,
    },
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
    let directive = output_policy::OutputPolicyEngine::new(registry.output_policy().clone())?
        .assess(&OutputFacts {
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
            quiet: invocation.options.quiet,
            stdout_is_terminal: context.stdout_is_terminal,
            assessed_exit: assessment.assessment.code,
            effect_status: assessment.effect_status,
            last_complete_event_cursor: None,
            incomplete_event_cursor: None,
        })?;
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
    })))
}
