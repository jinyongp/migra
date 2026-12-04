//! One admitted invocation, one dispatch, one delivery. Runtime construction is
//! deferred until static discovery has explicitly delegated the original input.
use crate::{ParsedInvocation, output::Delivery, parse, pipeline};
use migra_contracts::{
    OpaqueId,
    classifier::AssessmentError,
    cli::VersionData,
    codec::CodecFailure,
    commands::{CodecError, CodecLimits, CommandKey, CommandRegistry, ContractCodec},
    registry::BuiltinRegistry,
    text::TextPresentationContext,
};
use std::{ffi::OsString, future::Future, io::Write};

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;

pub enum SessionFailure {
    /// Neither original failure nor a reporting failure authorizes redispatch.
    Reporting {
        original: Box<parse::ParseFailure>,
        reporting: Box<parse::ParseFailure>,
    },
    Runtime(Box<pipeline::ApplicationReportFailure>),
    Delivery(AssessmentError),
}

pub enum RuntimeFailure {
    /// Host service construction only, before dispatch. Return the original
    /// parsed input. Never use this for a submitted/unknown application effect.
    Admission {
        invocation: Box<ParsedInvocation>,
        failure: Box<parse::ParseFailure>,
    },
    Reporting(Box<pipeline::ApplicationReportFailure>),
    Delivery(AssessmentError),
}

pub enum RuntimeOutput {
    Prepared(Box<pipeline::StaticResult>),
    StreamEnded(Delivery),
}

impl From<pipeline::StaticResult> for RuntimeOutput {
    fn from(value: pipeline::StaticResult) -> Self {
        Self::Prepared(Box::new(value))
    }
}

/// `invocation_id` is allocated by the invocation host before admission, never
/// derived from an argv value, request identity, time or a target identity.
pub struct Invocation<'a> {
    pub arguments: &'a [OsString],
    pub invocation_id: OpaqueId,
    pub limits: CodecLimits,
    pub presentation: &'a TextPresentationContext,
}

pub async fn execute<E, I, V, R, F>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    inputs: &I,
    invocation: Invocation<'_>,
    version: V,
    runtime: R,
    streams: (&mut impl Write, &mut impl Write),
) -> Result<Delivery, SessionFailure>
where
    E: Fn(CodecFailure) -> CodecError,
    I: parse::InvocationInputs,
    V: FnOnce() -> Result<VersionData, CodecError>,
    R: FnOnce(ParsedInvocation, OpaqueId) -> F,
    F: Future<Output = Result<pipeline::StaticResult, RuntimeFailure>>,
{
    execute_live(registry, codec, inputs, invocation, version,
        |invocation, id, _, _| async move { runtime(invocation, id).await.map(RuntimeOutput::from) },
        streams,
    ).await
}

pub async fn execute_live<E, I, V, R, F, O, S>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    inputs: &I,
    invocation: Invocation<'_>,
    version: V,
    runtime: R,
    streams: (&mut O, &mut S),
) -> Result<Delivery, SessionFailure>
where
    E: Fn(CodecFailure) -> CodecError,
    I: parse::InvocationInputs,
    V: FnOnce() -> Result<VersionData, CodecError>,
    R: FnOnce(ParsedInvocation, OpaqueId, &mut O, &mut S) -> F,
    F: Future<Output = Result<RuntimeOutput, RuntimeFailure>>,
    O: Write,
    S: Write,
{
    let Invocation {
        arguments,
        invocation_id,
        limits,
        presentation,
    } = invocation;
    let (stdout, stderr) = streams;
    let invocation = match parse::admit(registry, codec, inputs, arguments, limits) {
        Ok(invocation) => invocation,
        Err(failure) => {
            let prepared =
                pipeline::reject_admission(registry, codec, invocation_id, &failure, presentation);
            return match prepared {
                Ok(result) => result
                    .deliver(stdout, stderr)
                    .map_err(SessionFailure::Delivery),
                Err(reporting) => Err(SessionFailure::Reporting {
                    original: failure.error,
                    reporting: Box::new(reporting),
                }),
            };
        }
    };
    // Retain only admission metadata for a static failure. The runtime owns the
    // original invocation and is never retried if its output cannot be reported.
    let options = invocation.options.clone();
    let request_id = invocation.request.header().request_id.cloned();
    let key = CommandKey {
        executable: migra_contracts::Program::Migra,
        path: invocation.request.header().command.to_vec(),
    };
    let result = match pipeline::execute_static(
        registry,
        codec,
        invocation,
        invocation_id.clone(),
        presentation,
        version,
    ) {
        Ok(pipeline::StaticDispatch::Handled(result)) => *result,
        Ok(pipeline::StaticDispatch::Runtime {
            invocation,
            invocation_id,
        }) => match runtime(invocation, invocation_id.clone(), stdout, stderr).await {
            Ok(RuntimeOutput::Prepared(result)) => *result,
            Ok(RuntimeOutput::StreamEnded(delivery)) => return Ok(delivery),
            Err(RuntimeFailure::Delivery(cause)) => return Err(SessionFailure::Delivery(cause)),
            Err(RuntimeFailure::Reporting(failure)) => {
                return Err(SessionFailure::Runtime(failure));
            }
            Err(RuntimeFailure::Admission {
                invocation,
                failure,
            }) => {
                if invocation.options != options
                    || invocation.request.header().command != key.path
                    || invocation.request.header().request_id.cloned() != request_id
                {
                    return Err(SessionFailure::Reporting {
                        original: failure,
                        reporting: Box::new(
                            migra_contracts::codec::CodecFailure::from(
                                migra_contracts::commands::CodecErrorCode::InvalidValue,
                            )
                            .into(),
                        ),
                    });
                }
                pipeline::reject_runtime_admission(
                    registry,
                    codec,
                    &invocation,
                    invocation_id,
                    &failure,
                    presentation,
                )
                .map_err(|reporting| SessionFailure::Reporting {
                    original: failure,
                    reporting: Box::new(reporting),
                })?
            }
        },
        Err(original) => {
            let prepared = match registry.lookup(&key, 1) {
                Ok(spec) => pipeline::reject_selected(
                    registry,
                    codec,
                    spec,
                    &original,
                    crate::diagnostics::AdmissionBoundary::StaticQuery,
                    &options,
                    pipeline::Presentation {
                        invocation_id,
                        context: presentation,
                    },
                ),
                Err(reporting) => Err(reporting.into()),
            };
            prepared.map_err(|reporting| SessionFailure::Reporting {
                original: Box::new(original),
                reporting: Box::new(reporting),
            })?
        }
    };
    result
        .deliver(stdout, stderr)
        .map_err(SessionFailure::Delivery)
}
