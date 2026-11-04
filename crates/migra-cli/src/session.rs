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

/// `invocation_id` is allocated by the invocation host before admission, never
/// derived from an argv value, request identity, time or a target identity.
pub async fn execute<E, I, V, R, F>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    inputs: &I,
    arguments: &[OsString],
    invocation_id: OpaqueId,
    limits: CodecLimits,
    presentation: &TextPresentationContext,
    version: V,
    runtime: R,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<Delivery, SessionFailure>
where
    E: Fn(CodecFailure) -> CodecError,
    I: parse::InvocationInputs,
    V: FnOnce() -> Result<VersionData, CodecError>,
    R: FnOnce(ParsedInvocation, OpaqueId) -> F,
    F: Future<Output = Result<pipeline::StaticResult, Box<pipeline::ApplicationReportFailure>>>,
{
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
                    original: Box::new(failure.error),
                    reporting: Box::new(reporting),
                }),
            };
        }
    };
    // Retain only admission metadata for a static failure. The runtime owns the
    // original invocation and is never retried if its output cannot be reported.
    let options = invocation.options.clone();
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
        }) => runtime(invocation, invocation_id)
            .await
            .map_err(SessionFailure::Runtime)?,
        Err(original) => {
            let prepared = match registry.lookup(&key, 1) {
                Ok(spec) => pipeline::reject_selected(
                    registry,
                    codec,
                    spec,
                    invocation_id,
                    &original,
                    crate::diagnostics::AdmissionBoundary::StaticQuery,
                    &options,
                    presentation,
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
