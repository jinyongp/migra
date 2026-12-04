//! Framing and supplied sinks only. Reporting never dispatches, retries effects,
//! invents receipts, or derives completion from bytes successfully written.
use crate::{RenderErrorCode, parse::ParseFailure, text::Transcript};
use migra_contracts::{
    ArtifactRef, OutputDirective, OutputFacts, OutputMode, OutputTermination, ResultEnvelope,
    StdoutState,
    classifier::AssessmentError,
    cli::{CommandData, InvocationOptions, RunEvent},
    codec::CodecFailure,
    commands::*,
    output_policy::OutputPolicyEngine,
    protocol::ProtocolCodec,
    text::{TextPresentationContext, TextStream},
};
use std::io::{self, Write};

pub struct PreparedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub result_receipt: Option<ArtifactRef>,
}
#[derive(Debug)]
pub struct SinkFailure {
    pub code: RenderErrorCode,
    pub stream: TextStream,
    /// Bytes accepted by Write, not proof that a user received the whole result.
    pub accepted_bytes: usize,
    pub result_receipt: Option<ArtifactRef>,
}
pub struct Delivery {
    pub directive: OutputDirective,
    /// Primary sink failure, followed by at most one failed safe-stderr report.
    pub failures: Vec<SinkFailure>,
}
pub fn result(
    codec: &impl ContractCodec,
    spec: &CommandSpec,
    envelope: &ResultEnvelope<CommandData>,
    options: &InvocationOptions,
    text: Option<Transcript>,
    result_receipt: Option<ArtifactRef>,
) -> Result<PreparedOutput, ParseFailure> {
    if !spec.output_modes.contains(&options.output) || options.output == OutputMode::Jsonl {
        return Err(CodecFailure::from(CodecErrorCode::InvalidValue).into());
    }
    let (stdout, stderr) = match options.output {
        OutputMode::Json => {
            let mut encoded = codec.encode_result(&spec.key, envelope)?;
            encoded.push(b'\n');
            (encoded, vec![])
        }
        OutputMode::Text => {
            codec.validate_result(&spec.key, envelope)?;
            let text = text.ok_or_else(|| {
                ParseFailure::from(CodecFailure::from(CodecErrorCode::UnsupportedContract))
            })?;
            (text.stdout.into_bytes(), text.stderr.into_bytes())
        }
        OutputMode::Jsonl => unreachable!("checked before encoding"),
    };
    Ok(PreparedOutput {
        stdout,
        stderr,
        result_receipt,
    })
}
pub fn event<E: Fn(CodecFailure) -> CodecError>(
    codec: &ProtocolCodec<'_, E>,
    event: &RunEvent,
) -> Result<PreparedOutput, ParseFailure> {
    let mut stdout = codec.encode_run_event(event)?;
    stdout.push(b'\n');
    Ok(PreparedOutput {
        stdout,
        stderr: vec![],
        result_receipt: None,
    })
}
fn write_bytes(
    writer: &mut impl Write,
    bytes: &[u8],
    stream: TextStream,
    receipt: &Option<ArtifactRef>,
) -> Result<(), SinkFailure> {
    if bytes.is_empty() {
        return Ok(());
    }
    let mut accepted = 0;
    let failed = |error: io::Error, accepted| SinkFailure {
        code: if error.kind() == io::ErrorKind::BrokenPipe {
            RenderErrorCode::BrokenPipe
        } else {
            RenderErrorCode::WriteFailed
        },
        stream,
        accepted_bytes: accepted,
        result_receipt: receipt.clone(),
    };
    let mut interruptions = 0;
    while accepted < bytes.len() {
        match writer.write(&bytes[accepted..]) {
            Ok(0) => return Err(failed(io::Error::from(io::ErrorKind::WriteZero), accepted)),
            Ok(count) if count <= bytes.len() - accepted => accepted += count,
            Ok(_) => {
                return Err(failed(
                    io::Error::from(io::ErrorKind::InvalidData),
                    accepted,
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted && interruptions < 32 => {
                interruptions += 1;
                continue;
            }
            Err(error) => return Err(failed(error, accepted)),
        }
    }
    if !bytes.is_empty() {
        loop {
            match writer.flush() {
                Ok(()) => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted && interruptions < 32 => {
                    interruptions += 1;
                    continue;
                }
                Err(error) => return Err(failed(error, accepted)),
            }
        }
    }
    Ok(())
}
impl PreparedOutput {
    /// Apply actual sink observations to the original assessed knowledge. This
    /// boundary has no dispatcher and never advances a receiver event cursor.
    pub fn deliver(
        &self,
        facts: &OutputFacts,
        policy: &OutputPolicyEngine,
        context: &TextPresentationContext,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> Result<Delivery, AssessmentError> {
        self.deliver_with_recovery(facts, policy, context, stdout, stderr, None)
    }

    pub(crate) fn deliver_with_recovery(
        &self,
        facts: &OutputFacts,
        policy: &OutputPolicyEngine,
        context: &TextPresentationContext,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
        recovery: Option<&crate::text::Action>,
    ) -> Result<Delivery, AssessmentError> {
        if facts.termination != OutputTermination::Normal
            || facts.stdout != StdoutState::Available
            || facts.stderr_failed
            || (!facts.stderr_available && !self.stderr.is_empty())
        {
            return Err(AssessmentError::InvalidFacts(
                "Delivery requires original unwritten sink facts.",
            ));
        }
        let original = policy.assess(facts)?;
        if (original.stdout == migra_contracts::StdoutDisposition::Empty && !self.stdout.is_empty())
            || (original.stdout == migra_contracts::StdoutDisposition::JsonEnvelopeDocument
                && self.stdout.is_empty())
        {
            return Err(AssessmentError::InvalidFacts(
                "Prepared output contradicts its required framing.",
            ));
        }
        let Err(failure) = self.write(stdout, stderr) else {
            return Ok(Delivery {
                directive: original,
                failures: vec![],
            });
        };
        let mut observed = facts.clone();
        let stdout_failed = failure.stream == TextStream::Stdout;
        if stdout_failed {
            observed.stdout = if failure.accepted_bytes == 0 {
                StdoutState::FailedBeforeWrite
            } else {
                StdoutState::FailedAfterPrefix
            };
        } else {
            observed.stderr_available = false;
            observed.stderr_failed = true;
        }
        let mut failures = vec![failure];
        if stdout_failed && observed.stderr_available {
            let columns = crate::text::columns(context, TextStream::Stderr);
            let mut message =
                crate::text::wrap("Output could not be delivered completely.", columns, 0, &[]);
            if let Some(action) = recovery {
                message.push_str(&crate::text::advisory(action, columns));
            } else if let Some(cursor) = &observed.last_complete_event_cursor {
                message.push_str(&crate::text::advisory(
                    &crate::text::Action {
                        message: "Resume the same run's event stream with --after and this cursor."
                            .into(),
                        argv: vec![],
                        original_reference: Some(cursor.0.clone()),
                    },
                    columns,
                ));
            } else if matches!(
                observed.effect_status,
                migra_contracts::EffectStatus::Partial
                    | migra_contracts::EffectStatus::Unknown
                    | migra_contracts::EffectStatus::Complete
            ) {
                message.push_str(&crate::text::wrap(
                    "The operation may have changed state. Inspect the original target before submitting another operation.",
                    columns, 0, &[],
                ));
            }
            let report = write_bytes(
                stderr,
                &self.stderr,
                TextStream::Stderr,
                &self.result_receipt,
            )
            .and_then(|()| {
                write_bytes(
                    stderr,
                    message.as_bytes(),
                    TextStream::Stderr,
                    &self.result_receipt,
                )
            });
            if let Err(failure) = report {
                observed.stderr_available = false;
                observed.stderr_failed = true;
                failures.push(failure);
            }
        }
        Ok(Delivery {
            directive: policy.assess(&observed)?,
            failures,
        })
    }
    pub fn write(
        &self,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> Result<(), SinkFailure> {
        write_bytes(
            stdout,
            &self.stdout,
            TextStream::Stdout,
            &self.result_receipt,
        )?;
        write_bytes(
            stderr,
            &self.stderr,
            TextStream::Stderr,
            &self.result_receipt,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{cli::*, registry::BuiltinRegistry, *};
    fn context() -> TextPresentationContext {
        TextPresentationContext {
            stdout_is_terminal: false,
            stderr_is_terminal: false,
            stdout_columns: None,
            stderr_columns: None,
            no_color: true,
        }
    }
    fn delivery_facts() -> OutputFacts {
        let corpus: OutputCaseCorpus = serde_json::from_str(include_str!(
            "../../migra-contracts/fixtures/output-cases.json"
        ))
        .unwrap();
        corpus.profiles["json_success"].clone()
    }
    #[test]
    fn two_failed_sinks_preserve_both_observations_and_never_try_stdout_again() {
        let output = PreparedOutput {
            stdout: b"{\"ok\":true}\n".to_vec(),
            stderr: b"diagnostic\n".to_vec(),
            result_receipt: None,
        };
        let mut stdout = PrefixThenFailure { accepted: 0 };
        let mut stderr = PrefixThenFailure { accepted: 0 };
        let delivery = output
            .deliver(
                &delivery_facts(),
                &OutputPolicyEngine::builtin().unwrap(),
                &context(),
                &mut stdout,
                &mut stderr,
            )
            .unwrap();
        assert_eq!(delivery.failures.len(), 2);
        assert_eq!(stdout.accepted, 5);
        assert_eq!(stderr.accepted, 5);
        assert_eq!(delivery.failures[0].stream, TextStream::Stdout);
        assert_eq!(delivery.failures[1].stream, TextStream::Stderr);
        assert_eq!(delivery.directive.stderr, StderrDisposition::Unavailable);
        assert_eq!(delivery.directive.effect_status, EffectStatus::Complete);
        assert_eq!(
            delivery.directive.exit,
            OutputExitExpectation::Assessed { code: 1 }
        );
    }
    #[test]
    fn transport_failure_advice_respects_the_actual_narrow_stderr_width() {
        let output = PreparedOutput {
            stdout: b"{\"ok\":true}\n".to_vec(),
            stderr: vec![],
            result_receipt: None,
        };
        let mut narrow = context();
        narrow.stderr_is_terminal = true;
        narrow.stderr_columns = Some(13);
        let mut stderr = vec![];
        output
            .deliver(
                &delivery_facts(),
                &OutputPolicyEngine::builtin().unwrap(),
                &narrow,
                &mut PrefixThenFailure { accepted: 0 },
                &mut stderr,
            )
            .unwrap();
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(!stderr.is_empty());
        assert!(
            stderr
                .lines()
                .all(|line| crate::text::display_width(line) <= 12)
        );
    }
    #[test]
    fn delivery_preserves_complete_stdout_and_effects_when_required_stderr_fails() {
        let output = PreparedOutput {
            stdout: b"{\"ok\":true}\n".to_vec(),
            stderr: b"required diagnostic\n".to_vec(),
            result_receipt: None,
        };
        let mut stdout = vec![];
        let delivery = output
            .deliver(
                &delivery_facts(),
                &OutputPolicyEngine::builtin().unwrap(),
                &context(),
                &mut stdout,
                &mut PrefixThenFailure { accepted: 0 },
            )
            .unwrap();
        assert_eq!(stdout, output.stdout);
        assert_eq!(delivery.failures.len(), 1);
        assert_eq!(delivery.failures[0].stream, TextStream::Stderr);
        assert_eq!(
            delivery.directive.exit,
            OutputExitExpectation::Assessed { code: 1 }
        );
        assert_eq!(delivery.directive.effect_status, EffectStatus::Complete);
        assert_eq!(
            delivery.directive.final_envelope,
            EnvelopeDisposition::NeverAppend
        );
        assert_eq!(
            delivery.directive.dispatch,
            OutputDispatchPolicy::NoRedispatch
        );
    }
    #[test]
    fn broken_stdout_reports_safely_to_stderr_without_appending_or_redispatching() {
        let output = PreparedOutput {
            stdout: b"{\"ok\":false}\n".to_vec(),
            stderr: b"original diagnostic\n".to_vec(),
            result_receipt: None,
        };
        let mut facts = delivery_facts();
        facts.assessed_exit = 5;
        facts.effect_status = EffectStatus::Partial;
        let recovery = crate::text::Action {
            message: "Read the original request result before retrying.".into(),
            argv: vec![
                "migra".into(),
                "request".into(),
                "show".into(),
                "request_01".into(),
            ],
            original_reference: Some("request_01".into()),
        };
        let mut stderr = vec![];
        let delivery = output
            .deliver_with_recovery(
                &facts,
                &OutputPolicyEngine::builtin().unwrap(),
                &context(),
                &mut PrefixThenFailure { accepted: 0 },
                &mut stderr,
                Some(&recovery),
            )
            .unwrap();
        assert_eq!(delivery.failures.len(), 1);
        assert_eq!(delivery.failures[0].accepted_bytes, 5);
        assert!(stderr.starts_with(&output.stderr));
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains("migra request show request_01")
        );
        assert_eq!(
            delivery.directive.exit,
            OutputExitExpectation::Assessed { code: 5 }
        );
        assert_eq!(delivery.directive.effect_status, EffectStatus::Partial);
        assert_eq!(
            delivery.directive.dispatch,
            OutputDispatchPolicy::NoRedispatch
        );
    }
    #[test]
    fn endlessly_interrupted_writers_are_bounded_and_invalid_sink_facts_write_nothing() {
        struct Interrupted {
            calls: usize,
        }
        impl Write for Interrupted {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                Err(io::ErrorKind::Interrupted.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                panic!("an unwritten stream cannot flush");
            }
        }
        let output = PreparedOutput {
            stdout: b"{}\n".to_vec(),
            stderr: vec![],
            result_receipt: None,
        };
        let mut writer = Interrupted { calls: 0 };
        let delivery = output
            .deliver(
                &delivery_facts(),
                &OutputPolicyEngine::builtin().unwrap(),
                &context(),
                &mut writer,
                &mut vec![],
            )
            .unwrap();
        assert_eq!(writer.calls, 33);
        assert_eq!(delivery.failures[0].code, RenderErrorCode::WriteFailed);
        assert_eq!(delivery.failures[0].accepted_bytes, 0);
        let mut invalid = delivery_facts();
        invalid.stdout = StdoutState::FailedAfterPrefix;
        let mut untouched = vec![];
        assert!(
            output
                .deliver(
                    &invalid,
                    &OutputPolicyEngine::builtin().unwrap(),
                    &context(),
                    &mut untouched,
                    &mut vec![]
                )
                .is_err()
        );
        assert!(untouched.is_empty());
    }
    fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
        BuiltinRegistry::load(|error| CodecError {
            code: error.code,
            diagnostics: vec![],
        })
        .unwrap()
    }
    fn envelope() -> ResultEnvelope<CommandData> {
        ResultEnvelope {
            api_version: 1,
            command: vec!["--help".into()],
            invocation_id: OpaqueId("invocation-1".into()),
            request_id: Nullable::Null,
            outcome: CommandOutcome::Succeeded,
            effect_status: EffectStatus::None,
            condition_status: ConditionStatus::NotChecked,
            data: Nullable::Value(CommandData::Help(Box::new(HelpData {
                path: vec![],
                text: "Help\n".into(),
                specs: vec![],
            }))),
            diagnostics: vec![],
            next_actions: vec![],
        }
    }
    fn options(output: OutputMode) -> InvocationOptions {
        InvocationOptions {
            output,
            color: ColorMode::Always,
            quiet: true,
            no_input: true,
            interactive: false,
            project: None,
            config: None,
            wait_timeout: None,
        }
    }
    #[test]
    fn json_is_one_validated_plain_document_and_one_linefeed() {
        let registry = registry();
        let codec = ProtocolCodec::new(&registry);
        let spec = registry
            .lookup(
                &CommandKey {
                    executable: Program::Migra,
                    path: vec!["--help".into()],
                },
                1,
            )
            .unwrap();
        let output = result(
            &codec,
            spec,
            &envelope(),
            &options(OutputMode::Json),
            None,
            None,
        )
        .unwrap();
        assert_eq!(output.stdout.last(), Some(&b'\n'));
        assert_eq!(
            output.stdout.iter().filter(|byte| **byte == b'\n').count(),
            1
        );
        assert!(!output.stdout.contains(&0x1b));
        assert!(output.stderr.is_empty());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["data"]["text"], "Help\n");
        assert!(
            result(
                &codec,
                spec,
                &envelope(),
                &options(OutputMode::Jsonl),
                None,
                None
            )
            .is_err()
        );
    }
    #[test]
    fn jsonl_encodes_only_the_actual_authority_event_and_keeps_original_cursor() {
        let registry = registry();
        let codec = ProtocolCodec::new(&registry);
        let original = RunEvent {
            id: OpaqueId("event-1".into()),
            run_id: OpaqueId("run-1".into()),
            sequence: UInt64Decimal("1".into()),
            cursor: OpaqueId("cursor-1".into()),
            observed_at: Timestamp("2026-11-04T00:00:00Z".into()),
            payload: RunEventPayload::StateEvent {
                status: RunStatus::Running,
                revision: Revision("revision-1".into()),
            },
        };
        let output = event(&codec, &original).unwrap();
        let actual: RunEvent = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(actual, original);
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(value.get("outcome").is_none());
        assert!(value.get("api_version").is_none());
    }
    struct PrefixThenFailure {
        accepted: usize,
    }
    impl Write for PrefixThenFailure {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.accepted == 5 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let count = bytes.len().min(5 - self.accepted);
            self.accepted += count;
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn broken_pipe_keeps_original_receipt_and_reports_the_written_prefix() {
        let canonical =
            codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &serde_json::json!("receipt"))
                .unwrap();
        let receipt = ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: canonical.digest,
            byte_length: UInt64Decimal(canonical.bytes.len().to_string()),
        };
        let output = PreparedOutput {
            stdout: b"0123456789\n".to_vec(),
            stderr: b"not yet written\n".to_vec(),
            result_receipt: Some(receipt.clone()),
        };
        let mut stdout = PrefixThenFailure { accepted: 0 };
        let mut stderr = vec![];
        let failure = output.write(&mut stdout, &mut stderr).unwrap_err();
        assert_eq!(failure.code, RenderErrorCode::BrokenPipe);
        assert_eq!(failure.accepted_bytes, 5);
        assert_eq!(failure.result_receipt, Some(receipt));
        assert!(stderr.is_empty());
        assert_eq!(output.stdout, b"0123456789\n");
    }
    #[test]
    fn flush_failure_preserves_accepted_bytes_and_is_not_reported_as_no_write() {
        struct FlushFailure;
        impl Write for FlushFailure {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
        let output = PreparedOutput {
            stdout: b"complete bytes\n".to_vec(),
            stderr: vec![],
            result_receipt: None,
        };
        let error = output
            .write(&mut FlushFailure, &mut Vec::new())
            .unwrap_err();
        assert_eq!(error.accepted_bytes, output.stdout.len());
        assert_eq!(error.code, RenderErrorCode::BrokenPipe);
    }
}
