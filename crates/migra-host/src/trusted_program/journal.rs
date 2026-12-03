//! Original-only launch intent kept in a private native directory.
use super::*;
use migra_platform::{FsMutation, NativeDurability, StageEntry, StageKind};
use std::sync::Arc;

pub struct LocalProgramJournal<E> {
    state: Arc<ManagedDirectory>,
    errors: E,
}

impl<E> LocalProgramJournal<E> {
    pub fn new(state: Arc<ManagedDirectory>, errors: E) -> Self {
        Self { state, errors }
    }
}

impl<E: Fn(ErrorCode, &CallContext) -> PortError + Send + Sync> ProgramJournal
    for LocalProgramJournal<E>
{
    fn claim<'a>(
        &'a self,
        operation: &'a OperationId,
        program: &'a TrustedProgram,
        input: &'a wire::Digest,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<LaunchClaim, PortError>> {
        Box::pin(async move {
            let fail = |code| (self.errors)(code, call);
            let canonical = |kind: &str, value: &serde_json::Value| {
                wire::codec::canonical_json(kind, value)
                    .map_err(|_| fail(ErrorCode::IntegrityFailed))
            };
            let key = canonical(
                "migra/program-attempt-path/1/jcs-rfc8785-v1",
                &serde_json::json!(operation.as_str()),
            )?;
            let program_policy = wire::semantic_json::artifact_ref(&program.policy)
                .map_err(|_| fail(ErrorCode::IntegrityFailed))?;
            let intent = canonical(
                "migra/program-attempt/1/jcs-rfc8785-v1",
                &serde_json::json!({
                    "operation_id": operation.as_str(), "policy": program_policy, "input": input,
                }),
            )?;
            let ctx = || context(call, operation.as_str(), MAX_POLICY_BYTES, MAX_POLICY_BYTES);
            let root = self
                .state
                .open_private_child("program-attempts", RootMode::CreatePrivateIfAbsent, &ctx())
                .map_err(|native| fail(platform(native)))?;
            let name = &key.digest.0[7..];
            let existing =
                || match root.open_private_child(name, RootMode::ExistingReadOnly, &ctx()) {
                    Ok(directory) => {
                        if read_private(&directory, "intent.json", ctx()).map_err(fail)?
                            != intent.bytes
                        {
                            return Err(fail(ErrorCode::Conflict));
                        }
                        Ok(Some(LaunchClaim::Original))
                    }
                    Err(error) if error.code == PlatformErrorCode::Missing => Ok(None),
                    Err(error) => Err(fail(platform(error))),
                };
            if let Some(claim) = existing()? {
                return Ok(claim);
            }
            let mut stage = root
                .stage_directory(ctx())
                .map_err(|native| fail(platform(native)))?;
            stage
                .create_entry(StageEntry {
                    relative: relative("intent.json"),
                    kind: StageKind::RegularFile,
                    private_executable: false,
                })
                .map_err(|native| fail(platform(native)))?;
            let length = stage
                .append(&relative("intent.json"), 0, &intent.bytes)
                .map_err(|native| fail(platform(native)))?;
            if length != intent.bytes.len() as u64 {
                return Err(fail(ErrorCode::IntegrityFailed));
            }
            if !matches!(
                stage.sync().map_err(|native| fail(platform(native)))?,
                NativeDurability::Confirmed { .. }
            ) {
                return Err(fail(ErrorCode::Unavailable));
            }
            match root.publish_directory(stage, relative(name)) {
                FsMutation::Applied {
                    durability: NativeDurability::Confirmed { .. },
                    ..
                } => Ok(LaunchClaim::First),
                FsMutation::Rejected { error }
                    if error.code == PlatformErrorCode::AlreadyExists =>
                {
                    existing()?.ok_or_else(|| fail(ErrorCode::Conflict))
                }
                FsMutation::Rejected { error } => Err(fail(platform(error))),
                _ => {
                    let mut error = fail(ErrorCode::Unavailable);
                    error.retry = migra_core::Retry::ReconcileFirst;
                    Err(error)
                }
            }
        })
    }
}
