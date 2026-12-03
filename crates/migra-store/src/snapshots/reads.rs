use migra_app::{
    foundation::PortError,
    storage::{ArtifactReader, ReadRange},
};

/// Consume every opened reader exactly once, including failed/malformed reads.
/// Diagnostics retain the primary cause followed by a secondary close failure.
pub(super) async fn exact(
    mut reader: Box<dyn ArtifactReader>,
    length: u64,
    invalid: impl Fn() -> PortError,
) -> Result<Vec<u8>, PortError> {
    let captured = async {
        let mut bytes = Vec::new();
        while (bytes.len() as u64) < length {
            let offset = bytes.len() as u64;
            let maximum = (length - offset).min(65536);
            let chunk = reader
                .read(ReadRange {
                    offset,
                    max_bytes: maximum,
                })
                .await?;
            if chunk.offset != offset
                || chunk.bytes.is_empty()
                || chunk.bytes.len() as u64 > maximum
                || chunk.end != (offset + chunk.bytes.len() as u64 == length)
            {
                return Err(invalid());
            }
            bytes.extend(chunk.bytes);
        }
        Ok(bytes)
    }
    .await;
    match (captured, reader.close().await) {
        (Ok(bytes), Ok(())) => Ok(bytes),
        (Err(mut primary), Err(secondary)) => {
            primary.diagnostics.extend(secondary.diagnostics);
            if secondary.retry == migra_core::Retry::ReconcileFirst {
                primary.retry = secondary.retry;
            }
            Err(primary)
        }
        (Err(primary), Ok(())) => Err(primary),
        (Ok(_), Err(secondary)) => Err(secondary),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_app::{foundation::PortFuture, storage::ReadChunk};
    use migra_core::{
        Diagnostic, ErrorCode, Location, Phase, Retry, ScalarSemantics, Severity, StandardScalars,
    };
    use std::{
        future::Future,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll, Waker},
    };
    fn error(code: ErrorCode) -> PortError {
        let reason = match code {
            ErrorCode::Unavailable => "fixture.close",
            ErrorCode::Denied => "fixture.read",
            _ => "fixture.invalid",
        };
        PortError {
            code,
            diagnostics: vec![Diagnostic {
                code: StandardScalars.name(reason.into()).unwrap(),
                severity: Severity::Error,
                message: reason.into(),
                path: Location::None,
                related: vec![],
                redacted_details: Default::default(),
            }],
            retry: if code == ErrorCode::Unavailable {
                Retry::ReconcileFirst
            } else {
                Retry::Never
            },
            phase: Phase::Observation,
        }
    }
    struct Reader {
        malformed: bool,
        read_error: bool,
        close_error: bool,
        closed: Arc<AtomicUsize>,
    }
    impl ArtifactReader for Reader {
        fn read(&mut self, _: ReadRange) -> PortFuture<'_, Result<ReadChunk, PortError>> {
            Box::pin(std::future::ready(if self.read_error {
                Err(error(ErrorCode::Denied))
            } else {
                Ok(ReadChunk {
                    offset: u64::from(self.malformed),
                    bytes: vec![42],
                    end: true,
                })
            }))
        }
        fn close(self: Box<Self>) -> PortFuture<'static, Result<(), PortError>> {
            self.closed.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::ready(if self.close_error {
                Err(error(ErrorCode::Unavailable))
            } else {
                Ok(())
            }))
        }
    }
    #[test]
    fn every_read_exit_closes_once_and_preserves_the_primary_failure() {
        for (malformed, read_error, close_error, expected) in [
            (false, false, false, None),
            (true, false, false, Some(ErrorCode::IntegrityFailed)),
            (false, true, false, Some(ErrorCode::Denied)),
            (false, false, true, Some(ErrorCode::Unavailable)),
            (true, false, true, Some(ErrorCode::IntegrityFailed)),
            (false, true, true, Some(ErrorCode::Denied)),
        ] {
            let closed = Arc::new(AtomicUsize::new(0));
            let future = exact(
                Box::new(Reader {
                    malformed,
                    read_error,
                    close_error,
                    closed: closed.clone(),
                }),
                1,
                || error(ErrorCode::IntegrityFailed),
            );
            let Poll::Ready(result) = std::pin::pin!(future)
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("pure fixture suspended")
            };
            assert_eq!(result.as_ref().err().map(|error| error.code), expected);
            assert_eq!(closed.load(Ordering::Relaxed), 1);
            if expected.is_none() {
                assert_eq!(result.unwrap(), vec![42]);
            } else {
                let error = result.unwrap_err();
                let codes: Vec<_> = error
                    .diagnostics
                    .iter()
                    .map(|diagnostic| diagnostic.code.as_str())
                    .collect();
                let mut expected_codes = Vec::new();
                if read_error {
                    expected_codes.push("fixture.read");
                } else if malformed {
                    expected_codes.push("fixture.invalid");
                }
                if close_error {
                    expected_codes.push("fixture.close");
                }
                assert_eq!(codes, expected_codes);
                assert_eq!(
                    error.retry,
                    if close_error {
                        Retry::ReconcileFirst
                    } else {
                        Retry::Never
                    }
                );
            }
        }
    }
}
