//! Authority-event framing only. No source polling, producer execution, target
//! cancellation, fabricated final event or consumer checkpoint inference.
use crate::{output, parse::ParseFailure};
use migra_app::foundation::UseCaseResult;
use migra_contracts::{
    classifier::AssessmentError,
    cli::{CliRequest, InvocationOptions, RunEvent, RunEventsData, RunEventsInput},
    codec::CodecFailure,
    commands::{CodecError, CodecErrorCode},
    output_policy::OutputPolicyEngine,
    protocol::ProtocolCodec,
    text::{TextPresentationContext, TextStream},
    *,
};
use std::io::Write;
#[cfg(test)]
mod tests;

pub struct EventStream<'a, E> {
    codec: &'a ProtocolCodec<'a, E>,
    policy: &'a OutputPolicyEngine,
    context: TextPresentationContext,
    run: OpaqueId,
    facts: OutputFacts,
    max_event_bytes: usize,
    sequence: Option<u64>,
    last_emitted_cursor: Option<OpaqueId>,
    emitted_any: bool,
    closed: bool,
}
fn query(outcome: &UseCaseResult<RunEventsData>) -> Result<(), AssessmentError> {
    if outcome.facts().contract != CompletionContract::Query
        || outcome.effect_status() != EffectStatus::None
    {
        return Err(AssessmentError::InvalidFacts(
            "An event query cannot claim the queried run's effects as its own.",
        ));
    }
    Ok(())
}
fn invalid(field: &'static str) -> ParseFailure {
    CodecFailure {
        code: CodecErrorCode::InvalidValue,
        field: Some(field.into()),
        schema: None,
        line: 0,
        column: 0,
    }
    .into()
}
impl<'a, E: Fn(CodecFailure) -> CodecError> EventStream<'a, E> {
    pub fn new(
        codec: &'a ProtocolCodec<'a, E>,
        policy: &'a OutputPolicyEngine,
        request: &CliRequest<RunEventsInput>,
        options: &InvocationOptions,
        outcome: &UseCaseResult<RunEventsData>,
        context: &TextPresentationContext,
        max_event_bytes: usize,
    ) -> Result<Self, AssessmentError> {
        query(outcome)?;
        let mut stream =
            Self::following(codec, policy, request, options, context, max_event_bytes)?;
        stream.facts.assessed_exit = outcome.assessment().assessment.code;
        policy.assess(&stream.facts)?;
        Ok(stream)
    }

    /// Starts framing observations delivered by the read-only run event owner.
    /// Its assessment can carry no execution effect from the observed run.
    pub fn following(
        codec: &'a ProtocolCodec<'a, E>,
        policy: &'a OutputPolicyEngine,
        request: &CliRequest<RunEventsInput>,
        options: &InvocationOptions,
        context: &TextPresentationContext,
        max_event_bytes: usize,
    ) -> Result<Self, AssessmentError> {
        let safe_id = |id: &OpaqueId| !id.0.is_empty() && !id.0.chars().any(char::is_control);
        if request.api_version != 1
            || request.command != ["run", "events"]
            || options.output != OutputMode::Jsonl
            || !safe_id(&request.body.run_id)
            || request.body.after.as_ref().is_some_and(|id| !safe_id(id))
            || max_event_bytes == 0
            || max_event_bytes > 16 * 1024 * 1024
        {
            return Err(AssessmentError::InvalidFacts(
                "An event stream requires its admitted run/events request, JSONL and explicit byte budget.",
            ));
        }
        let facts = OutputFacts {
            selection: FormatSelection::Jsonl,
            command: OutputCommandSupport::RunEvents,
            input: OutputInputState::Parsed,
            termination: OutputTermination::Normal,
            stdout: StdoutState::Available,
            stderr_available: true,
            stderr_failed: false,
            quiet: options.quiet,
            stdout_is_terminal: context.stdout_is_terminal,
            assessed_exit: 0,
            effect_status: EffectStatus::None,
            last_complete_event_cursor: request.body.after.clone(),
            incomplete_event_cursor: None,
        };
        policy.assess(&facts)?;
        Ok(Self {
            codec,
            policy,
            context: context.clone(),
            run: request.body.run_id.clone(),
            facts,
            max_event_bytes,
            sequence: None,
            last_emitted_cursor: None,
            emitted_any: false,
            closed: false,
        })
    }
    pub fn emit(
        &mut self,
        event: &RunEvent,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> Result<output::Delivery, ParseFailure> {
        if self.closed {
            return Err(AssessmentError::InvalidFacts("The event stream is closed.").into());
        }
        let prepare = || -> Result<(output::PreparedOutput, u64), ParseFailure> {
            if event.run_id != self.run {
                return Err(invalid("/run_id"));
            }
            if self.facts.last_complete_event_cursor.as_ref() == Some(&event.cursor)
                || self.last_emitted_cursor.as_ref() == Some(&event.cursor)
            {
                return Err(invalid("/cursor"));
            }
            let sequence: u64 = event.sequence.0.parse().map_err(|_| invalid("/sequence"))?;
            if self.sequence.is_some_and(|previous| sequence <= previous) {
                return Err(invalid("/sequence"));
            }
            let prepared = output::event(self.codec, event)?;
            if prepared.stdout.len() > self.max_event_bytes {
                return Err(CodecFailure::from(CodecErrorCode::ResourceLimit).into());
            }
            Ok((prepared, sequence))
        };
        let (prepared, sequence) = match prepare() {
            Ok(value) => value,
            Err(error) => {
                self.closed = true;
                return Err(error);
            }
        };
        let mut delivery =
            match prepared.deliver(&self.facts, self.policy, &self.context, stdout, stderr) {
                Ok(delivery) => delivery,
                Err(error) => {
                    self.closed = true;
                    return Err(error.into());
                }
            };
        for failure in &delivery.failures {
            match failure.stream {
                TextStream::Stdout => {
                    self.facts.stdout = if self.emitted_any || failure.accepted_bytes > 0 {
                        StdoutState::FailedAfterPrefix
                    } else {
                        StdoutState::FailedBeforeWrite
                    };
                    if failure.accepted_bytes > 0 && failure.accepted_bytes < prepared.stdout.len()
                    {
                        self.facts.incomplete_event_cursor = Some(event.cursor.clone());
                    }
                }
                TextStream::Stderr => {
                    self.facts.stderr_available = false;
                    self.facts.stderr_failed = true;
                }
            }
        }
        if delivery.failures.is_empty() {
            self.sequence = Some(sequence);
            self.last_emitted_cursor = Some(event.cursor.clone());
            self.emitted_any = true;
            // Write/flush is not a receiver acknowledgement. The recovery
            // checkpoint remains the original explicit --after cursor.
        } else {
            self.closed = true;
            delivery.directive = self.policy.assess(&self.facts)?;
        }
        Ok(delivery)
    }
    /// Consumes the stream without writing a footer/envelope. Source completion
    /// and interruption come from its actual owner, preserving observed sink
    /// failures and the original consumer checkpoint.
    pub fn finish(
        mut self,
        outcome: &UseCaseResult<RunEventsData>,
        termination: OutputTermination,
    ) -> Result<OutputDirective, AssessmentError> {
        query(outcome)?;
        self.facts.assessed_exit = outcome.assessment().assessment.code;
        self.facts.termination = termination;
        self.policy.assess(&self.facts)
    }
}
