//! Adapt the project's call budget to the isolated release trust provider.
use migra_app::foundation::CallContext;
use migra_contracts::release::{ExactVersion, NativeTarget};
use migra_platform::{local::catalog::ManagedDirectory, read_only::ReadOnlyTypes};
use migra_release::{ReleaseContext, VerifiedReleaseToken};

pub use migra_release::CachedReleaseError;

pub fn verify_cached_release(
    state: &ManagedDirectory,
    version: &ExactVersion,
    target: NativeTarget,
    call: &CallContext,
) -> Result<VerifiedReleaseToken<ReadOnlyTypes>, CachedReleaseError> {
    migra_release::verify_cached_release(
        state,
        version,
        target,
        &ReleaseContext {
            correlation_id: call.correlation_id.clone(),
            deadline: call.deadline,
            budget: call.budget.clone(),
        },
    )
}
