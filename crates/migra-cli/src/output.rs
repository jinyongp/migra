//! Framing and supplied sinks only. Reporting never dispatches, retries effects,
//! invents receipts, or derives completion from bytes successfully written.
use crate::{RenderErrorCode, parse::ParseFailure, text::Transcript};
use migra_contracts::{
    ArtifactRef, OutputMode, ResultEnvelope,
    cli::{CommandData, InvocationOptions, RunEvent},
    codec::CodecFailure,
    commands::*,
    protocol::ProtocolCodec,
    text::TextStream,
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
    let mut encoded = codec.encode_result(&spec.key, envelope)?;
    let (stdout, stderr) = match options.output {
        OutputMode::Json => {
            encoded.push(b'\n');
            (encoded, vec![])
        }
        OutputMode::Text => {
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
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(failed(error, accepted)),
        }
    }
    if !bytes.is_empty() {
        loop {
            match writer.flush() {
                Ok(()) => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(failed(error, accepted)),
            }
        }
    }
    Ok(())
}
impl PreparedOutput {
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
