//! Closed projection of actual local faults. Public labels and classification
//! never depend on native paths, OS text or substring matching.
use migra_core::ErrorCode;
use migra_host::local_authorization::LocalAuthorizationFault;
use migra_platform::PlatformErrorCode;

pub(crate) fn native(code: &PlatformErrorCode) -> ErrorCode {
    use PlatformErrorCode as N;
    match code {
        N::InvalidPath => ErrorCode::InvalidInput,
        N::Missing => ErrorCode::NotFound,
        N::PermissionDenied => ErrorCode::Denied,
        N::AlreadyExists | N::IdentityChanged => ErrorCode::Conflict,
        N::Unsupported => ErrorCode::Unsupported,
        N::Busy | N::Deadline | N::Io => ErrorCode::Unavailable,
        N::BudgetExceeded => ErrorCode::BudgetExceeded,
        N::Corrupt => ErrorCode::IntegrityFailed,
        N::Internal => ErrorCode::Internal,
    }
}
pub(crate) fn policy(fault: &LocalAuthorizationFault) -> ErrorCode {
    match fault {
        LocalAuthorizationFault::InvalidRegistration => ErrorCode::Internal,
        LocalAuthorizationFault::UnsupportedScope => ErrorCode::Unsupported,
        LocalAuthorizationFault::ForeignInvocation | LocalAuthorizationFault::UnissuedSnapshot => {
            ErrorCode::Denied
        }
        LocalAuthorizationFault::Native(error) => native(&error.code),
        LocalAuthorizationFault::Clock(_) | LocalAuthorizationFault::Synchronization => {
            ErrorCode::Unavailable
        }
        LocalAuthorizationFault::InvalidProfile(_) => ErrorCode::IntegrityFailed,
    }
}
#[cfg(feature = "native-local")]
pub(crate) fn host(failure: &crate::local_initialization::InitializationHostFailure) -> ErrorCode {
    use crate::local_initialization::InitializationHostCause as C;
    match &failure.original {
        C::Roots(failure) => match &failure.original {
            migra_host::local_roots::LocalRootCause::Native(error) => native(&error.code),
            migra_host::local_roots::LocalRootCause::Protocol(_) => ErrorCode::Internal,
        },
        C::LocalPolicy(fault) => policy(fault),
        C::Port(error) => error.code,
        C::Denied { .. } => ErrorCode::Denied,
        C::Profile(_) | C::Scalar(_) => ErrorCode::Internal,
        C::Objects(error) => native(&error.code),
        C::Worktree(code) => *code,
        C::Catalog(original) => match original.as_ref() {
            migra_store::native_catalog::NativeCatalogOutcome::Rejected { error } => {
                catalog(&error.code)
            }
            migra_store::native_catalog::NativeCatalogOutcome::Unknown { .. } => {
                ErrorCode::Unavailable
            }
            migra_store::native_catalog::NativeCatalogOutcome::Opened(_) => ErrorCode::Internal,
        },
    }
}

#[cfg_attr(
    not(all(target_os = "linux", feature = "native-local")),
    allow(dead_code)
)]
pub(crate) fn catalog(code: &migra_contracts::storage::CatalogErrorCode) -> ErrorCode {
    use migra_contracts::storage::CatalogErrorCode as K;
    match code {
        K::Invalid => ErrorCode::InvalidInput,
        K::Missing => ErrorCode::NotFound,
        K::UnsupportedProfile => ErrorCode::Unsupported,
        K::Inaccessible => ErrorCode::Denied,
        K::Conflict | K::IdentityChanged => ErrorCode::Conflict,
        K::BudgetExceeded => ErrorCode::BudgetExceeded,
        K::Corrupt => ErrorCode::IntegrityFailed,
        K::Internal => ErrorCode::Internal,
        K::Busy | K::StorageUnavailable => ErrorCode::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_denial_conflict_missing_and_corruption_preserve_distinct_codes() {
        use migra_contracts::storage::CatalogErrorCode as K;
        for (actual, expected) in [
            (K::Inaccessible, ErrorCode::Denied),
            (K::Conflict, ErrorCode::Conflict),
            (K::IdentityChanged, ErrorCode::Conflict),
            (K::Missing, ErrorCode::NotFound),
            (K::UnsupportedProfile, ErrorCode::Unsupported),
            (K::Corrupt, ErrorCode::IntegrityFailed),
            (K::BudgetExceeded, ErrorCode::BudgetExceeded),
            (K::StorageUnavailable, ErrorCode::Unavailable),
        ] {
            assert_eq!(catalog(&actual), expected);
        }
    }
    #[test]
    fn native_permission_conflict_and_unavailability_have_distinct_codes() {
        for (actual, expected) in [
            (PlatformErrorCode::PermissionDenied, ErrorCode::Denied),
            (PlatformErrorCode::Deadline, ErrorCode::Unavailable),
            (PlatformErrorCode::Io, ErrorCode::Unavailable),
            (PlatformErrorCode::Missing, ErrorCode::NotFound),
            (PlatformErrorCode::InvalidPath, ErrorCode::InvalidInput),
            (PlatformErrorCode::IdentityChanged, ErrorCode::Conflict),
            (PlatformErrorCode::Corrupt, ErrorCode::IntegrityFailed),
            (PlatformErrorCode::Unsupported, ErrorCode::Unsupported),
            (PlatformErrorCode::BudgetExceeded, ErrorCode::BudgetExceeded),
        ] {
            assert_eq!(native(&actual), expected);
        }
    }
    #[test]
    fn broken_policy_source_is_not_automatically_authority_denial() {
        for (fault, expected) in [
            (
                LocalAuthorizationFault::Synchronization,
                ErrorCode::Unavailable,
            ),
            (
                LocalAuthorizationFault::InvalidRegistration,
                ErrorCode::Internal,
            ),
            (
                LocalAuthorizationFault::UnsupportedScope,
                ErrorCode::Unsupported,
            ),
            (
                LocalAuthorizationFault::ForeignInvocation,
                ErrorCode::Denied,
            ),
            (LocalAuthorizationFault::UnissuedSnapshot, ErrorCode::Denied),
        ] {
            assert_eq!(policy(&fault), expected);
        }
    }
}
