//! Typed dispatch after strict protocol admission. Transport identity binding
//! is not authorization or durable reservation; protected use cases own both.
use crate::{foundation::*, management::CommandUseCase};
use migra_contracts::{
    cli::CliRequest,
    codec::CodecFailure,
    commands::{CodecErrorCode, CommandContract},
};

pub async fn execute_registered<C, H, E>(
    handler: &H,
    context: CommandEntryContext,
    request: CliRequest<C::Input>,
    errors: &E,
) -> Result<UseCaseResult<C::Data>, PortError>
where
    C: CommandContract,
    H: CommandUseCase<C> + ?Sized,
    E: Fn(CodecFailure, &CommandEntryContext) -> PortError + Sync,
{
    let fail = |code, field: &str| {
        errors(
            CodecFailure {
                code,
                field: Some(field.into()),
                schema: None,
                line: 0,
                column: 0,
            },
            &context,
        )
    };
    if request.api_version != 1 {
        return Err(fail(CodecErrorCode::UnsupportedContract, "/api_version"));
    }
    if !request
        .command
        .iter()
        .map(String::as_str)
        .eq(C::PATH.iter().copied())
    {
        return Err(fail(CodecErrorCode::InvalidValue, "/command"));
    }
    match (&context.request_id, &request.request_id) {
        (None, None) => {}
        (Some(expected), Some(actual)) if expected.as_str() == actual.0 => {}
        (Some(_), None) => return Err(fail(CodecErrorCode::MissingField, "/request_id")),
        _ => return Err(fail(CodecErrorCode::InvalidValue, "/request_id")),
    }
    // Preserve the original context/body and the handler's assessed outcome. No
    // envelope conversion, catch-and-retry, new ID or missing-handler fallback.
    Ok(handler.execute(context, request.body).await)
}

#[cfg(test)]
#[path = "commands/tests.rs"]
mod tests;
