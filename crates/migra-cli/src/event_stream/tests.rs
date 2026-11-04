use super::*;
use migra_contracts::{
    cli::{ColorMode, RunEventPayload, RunStatus, Timestamp},
    registry::BuiltinRegistry,
};
fn outcome() -> UseCaseResult<RunEventsData> {
    UseCaseResult::assess(
        &classifier::AssessmentEngine::builtin().unwrap(),
        TypedFailureFacts {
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
            queried_subject_effect: Some(EffectStatus::Unknown),
        },
        None,
        vec![],
        vec![],
    )
    .unwrap()
}
fn options() -> InvocationOptions {
    InvocationOptions {
        output: OutputMode::Jsonl,
        color: ColorMode::Never,
        no_input: true,
        interactive: false,
        quiet: true,
        wait_timeout: None,
        project: None,
        config: None,
    }
}
fn request() -> CliRequest<RunEventsInput> {
    CliRequest {
        api_version: 1,
        command: vec!["run".into(), "events".into()],
        request_id: None,
        body: RunEventsInput {
            run_id: OpaqueId("original-run".into()),
            follow: true,
            after: Some(OpaqueId("consumer-checkpoint".into())),
        },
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
fn event(sequence: u64) -> RunEvent {
    RunEvent {
        id: OpaqueId(format!("event-{sequence}")),
        run_id: OpaqueId("original-run".into()),
        sequence: UInt64Decimal(sequence.to_string()),
        cursor: OpaqueId(format!("cursor-{sequence}")),
        observed_at: Timestamp("2026-11-04T00:00:00Z".into()),
        payload: RunEventPayload::StateEvent {
            status: RunStatus::Running,
            revision: Revision(format!("revision-{sequence}")),
        },
    }
}
fn error(cause: CodecFailure) -> CodecError {
    CodecError {
        code: cause.code,
        diagnostics: vec![],
    }
}
struct Forbidden;
impl Write for Forbidden {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        panic!("empty stream must not be touched")
    }
    fn flush(&mut self) -> std::io::Result<()> {
        panic!("empty stream must not be flushed")
    }
}
struct Limited {
    bytes: Vec<u8>,
    remaining: usize,
}
impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        let count = bytes.len().min(self.remaining);
        self.remaining -= count;
        self.bytes.extend_from_slice(&bytes[..count]);
        Ok(count)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
#[test]
fn complete_records_are_plain_jsonl_without_footer_or_receiver_checkpoint_promotion() {
    let registry = BuiltinRegistry::load(error).unwrap();
    let codec = ProtocolCodec::new(&registry);
    let policy = OutputPolicyEngine::builtin().unwrap();
    let result = outcome();
    let mut stream = EventStream::new(
        &codec,
        &policy,
        &request(),
        &options(),
        &result,
        &context(),
        65536,
    )
    .unwrap();
    let mut stdout = vec![];
    stream.emit(&event(1), &mut stdout, &mut Forbidden).unwrap();
    stream.emit(&event(7), &mut stdout, &mut Forbidden).unwrap();
    assert_eq!(
        stream.facts.last_complete_event_cursor,
        request().body.after
    );
    assert_eq!(stream.last_emitted_cursor, Some(event(7).cursor));
    let before = stdout.clone();
    let directive = stream.finish(&result, OutputTermination::Normal).unwrap();
    assert_eq!(directive.final_envelope, EnvelopeDisposition::Never);
    assert_eq!(directive.effect_status, EffectStatus::None);
    assert_eq!(directive.exit, OutputExitExpectation::Assessed { code: 0 });
    assert_eq!(stdout, before);
    let lines: Vec<_> = stdout
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .collect();
    assert_eq!(lines.len(), 2);
    for (line, expected) in lines.into_iter().zip([event(1), event(7)]) {
        assert_eq!(serde_json::from_slice::<RunEvent>(line).unwrap(), expected);
    }
}
#[test]
fn broken_next_record_keeps_the_original_checkpoint_and_never_appends_after_a_failure() {
    for next_bytes in [0, 7] {
        let registry = BuiltinRegistry::load(error).unwrap();
        let codec = ProtocolCodec::new(&registry);
        let policy = OutputPolicyEngine::builtin().unwrap();
        let result = outcome();
        let mut stream = EventStream::new(
            &codec,
            &policy,
            &request(),
            &options(),
            &result,
            &context(),
            65536,
        )
        .unwrap();
        let mut stdout = Limited {
            bytes: vec![],
            remaining: 65536,
        };
        let mut stderr = vec![];
        stream.emit(&event(1), &mut stdout, &mut stderr).unwrap();
        stdout.remaining = next_bytes;
        let delivery = stream.emit(&event(2), &mut stdout, &mut stderr).unwrap();
        assert_eq!(stream.facts.stdout, StdoutState::FailedAfterPrefix);
        assert_eq!(delivery.directive.recovery_cursor, request().body.after);
        assert_eq!(
            delivery.directive.exit,
            OutputExitExpectation::Assessed { code: 1 }
        );
        assert_eq!(
            stream.facts.incomplete_event_cursor,
            if next_bytes == 0 {
                None
            } else {
                Some(event(2).cursor)
            }
        );
        let prefix = stdout.bytes.clone();
        assert!(stream.emit(&event(3), &mut stdout, &mut stderr).is_err());
        assert_eq!(stdout.bytes, prefix);
        assert_eq!(
            stream
                .finish(&result, OutputTermination::Normal)
                .unwrap()
                .recovery_cursor,
            request().body.after
        );
    }
}
#[test]
fn foreign_run_repeated_sequence_or_cursor_and_oversized_event_stop_before_writing() {
    for mutation in 0..4 {
        let registry = BuiltinRegistry::load(error).unwrap();
        let codec = ProtocolCodec::new(&registry);
        let policy = OutputPolicyEngine::builtin().unwrap();
        let result = outcome();
        let mut stream = EventStream::new(
            &codec,
            &policy,
            &request(),
            &options(),
            &result,
            &context(),
            if mutation == 3 { 1 } else { 65536 },
        )
        .unwrap();
        let mut invalid = event(2);
        let mut stdout = vec![];
        match mutation {
            0 => invalid.run_id = OpaqueId("foreign-run".into()),
            1 => {
                stream.emit(&event(2), &mut stdout, &mut Forbidden).unwrap();
            }
            2 => invalid.cursor = request().body.after.unwrap(),
            _ => {}
        }
        let prefix = stdout.clone();
        assert!(stream.emit(&invalid, &mut stdout, &mut Forbidden).is_err());
        assert!(stream.closed);
        assert_eq!(stdout, prefix);
    }
}
#[test]
fn empty_prepared_sinks_do_not_write_or_flush_either_stream() {
    output::PreparedOutput {
        stdout: vec![],
        stderr: vec![],
        result_receipt: None,
    }
    .write(&mut Forbidden, &mut Forbidden)
    .unwrap();
}
