//! Explicit registered owner-only credential files. No project-relative secret
//! discovery, environment fallback or semantic-secret version inference.
use crate::{
    protected::ProtectedBytes,
    secrets::{SecretMaterial, SecretMaterialSource},
};
use migra_app::foundation::{CallContext, PortError, PortFuture};
use migra_core::*;
use migra_platform::{
    unix::{Directory, private_input::PrivateFileObservation},
    *,
};
use std::{collections::BTreeMap, sync::Arc, time::Instant};

pub struct CredentialFileBinding {
    pub provider: ArtifactRef,
    pub purpose: ExecutionSecretPurpose,
    pub directory: Arc<Directory>,
    pub relative: RelativePath,
}
/// Publish/retain an actual read observation. Raw file names, bytes and hashes
/// of low-entropy credential values must not enter the public evidence record.
pub trait CredentialEvidence: Send + Sync {
    fn record<'a>(
        &'a self,
        provider: &'a ArtifactRef,
        observation: PrivateFileObservation,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<ArtifactRef, PortError>>;
}
pub struct CredentialFileFault {
    pub code: ErrorCode,
    pub reason: &'static str,
    pub native: Option<PlatformError>,
}
pub struct CredentialFiles<P: ?Sized, E> {
    bindings: BTreeMap<ArtifactRef, CredentialFileBinding>,
    publisher: Arc<P>,
    errors: E,
}
fn path(value: &RelativePath) -> RelativePath {
    RelativePath {
        segments: value
            .segments
            .iter()
            .map(|value| match value {
                NativePath::Unix { bytes } => NativePath::Unix {
                    bytes: bytes.clone(),
                },
                NativePath::Windows { utf16 } => NativePath::Windows {
                    utf16: utf16.clone(),
                },
            })
            .collect(),
    }
}
fn native_code(code: &PlatformErrorCode) -> ErrorCode {
    match code {
        PlatformErrorCode::PermissionDenied => ErrorCode::Denied,
        PlatformErrorCode::Missing => ErrorCode::NotFound,
        PlatformErrorCode::InvalidPath => ErrorCode::InvalidInput,
        PlatformErrorCode::BudgetExceeded => ErrorCode::BudgetExceeded,
        PlatformErrorCode::IdentityChanged | PlatformErrorCode::Corrupt => {
            ErrorCode::IntegrityFailed
        }
        PlatformErrorCode::Unsupported => ErrorCode::Unsupported,
        PlatformErrorCode::Internal => ErrorCode::Internal,
        _ => ErrorCode::Unavailable,
    }
}
impl<P: ?Sized, E> CredentialFiles<P, E> {
    pub fn new(
        bindings: Vec<CredentialFileBinding>,
        maximum: usize,
        publisher: Arc<P>,
        errors: E,
    ) -> Result<Self, ErrorCode> {
        if maximum == 0 || bindings.len() > maximum || maximum > 4096 {
            return Err(ErrorCode::BudgetExceeded);
        }
        let mut indexed = BTreeMap::new();
        for binding in bindings {
            if !matches!(
                binding.purpose,
                ExecutionSecretPurpose::Authentication {
                    renewable: false,
                    ..
                }
            ) {
                return Err(ErrorCode::Unsupported);
            }
            if paths::validate_relative(&binding.relative, paths::Encoding::Unix).is_err() {
                return Err(ErrorCode::InvalidInput);
            }
            if indexed.insert(binding.provider.clone(), binding).is_some() {
                return Err(ErrorCode::InvalidInput);
            }
        }
        Ok(Self {
            bindings: indexed,
            publisher,
            errors,
        })
    }
}
impl<P, E> SecretMaterialSource for CredentialFiles<P, E>
where
    P: CredentialEvidence + ?Sized,
    E: Fn(CredentialFileFault, &CallContext) -> PortError + Send + Sync,
{
    fn resolve<'a>(
        &'a self,
        provider: &'a ArtifactRef,
        purpose: &'a ExecutionSecretPurpose,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<SecretMaterial, PortError>> {
        Box::pin(async move {
            let fail = |code, reason, native| {
                (self.errors)(
                    CredentialFileFault {
                        code,
                        reason,
                        native,
                    },
                    call,
                )
            };
            let limit = |key: &str| {
                call.budget
                    .limits
                    .iter()
                    .find(|(name, _)| name.as_str() == key)
                    .map(|(_, n)| *n)
                    .unwrap_or(0)
            };
            let maximum = limit("host.secret_bytes").min(1_048_576);
            let entries = limit("host.secret_path_entries").min(4096);
            if maximum == 0 || entries == 0 {
                return Err(fail(
                    ErrorCode::BudgetExceeded,
                    "Credential file access requires explicit byte and path budgets.",
                    None,
                ));
            }
            if call
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Err(fail(
                    ErrorCode::Unavailable,
                    "The credential file deadline has passed.",
                    None,
                ));
            }
            let binding = self.bindings.get(provider).ok_or_else(|| {
                fail(
                    ErrorCode::NotFound,
                    "The credential file provider is not registered with this host.",
                    None,
                )
            })?;
            if binding.purpose != *purpose {
                return Err(fail(
                    ErrorCode::Denied,
                    "The credential file is registered for a different authentication purpose.",
                    None,
                ));
            }
            let ctx = PlatformContext {
                operation_id: NativeOperationId(call.correlation_id.as_str().as_bytes().to_vec()),
                deadline_monotonic_ns: call.deadline.map(|deadline| {
                    migra_platform::unix::monotonic_ns().saturating_add(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .as_nanos()
                            .try_into()
                            .unwrap_or(u64::MAX),
                    )
                }),
                max_read_bytes: maximum,
                max_write_bytes: 0,
                max_entries: entries,
                max_processes: 0,
            };
            let native = |error: PlatformError| {
                fail(
                    native_code(&error.code),
                    "The registered credential file could not be read privately and consistently.",
                    Some(error),
                )
            };
            let mut reader = binding
                .directory
                .private_input(ReadOpen {
                    relative: path(&binding.relative),
                    expected_identity: None,
                    max_bytes: maximum,
                    ctx,
                })
                .map_err(native)?;
            let mut bytes =
                ProtectedBytes::allocate(reader.byte_length(), maximum).map_err(|code| {
                    fail(
                        code,
                        "The credential file exceeds its protected allocation budget.",
                        None,
                    )
                })?;
            let mut position = 0;
            while position < bytes.as_bytes().len() {
                position += reader
                    .read_into(&mut bytes.as_mut_bytes()[position..])
                    .map_err(native)?;
            }
            let observation = reader.finish().map_err(native)?;
            let evidence = self.publisher.record(provider, observation, call).await?;
            if call
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Err(fail(
                    ErrorCode::Unavailable,
                    "The credential observation deadline has passed.",
                    None,
                ));
            }
            Ok(SecretMaterial {
                bytes,
                metadata: SecretMetadata {
                    provider: provider.clone(),
                    purpose: purpose.clone(),
                    expires_at: None,
                    recoverable: false,
                    delegable: false,
                    evidence: vec![evidence],
                },
                expires: None,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_credential_failures_retain_distinct_native_meanings() {
        for (input, expected) in [
            (PlatformErrorCode::PermissionDenied, ErrorCode::Denied),
            (PlatformErrorCode::Missing, ErrorCode::NotFound),
            (PlatformErrorCode::Corrupt, ErrorCode::IntegrityFailed),
            (
                PlatformErrorCode::IdentityChanged,
                ErrorCode::IntegrityFailed,
            ),
            (PlatformErrorCode::BudgetExceeded, ErrorCode::BudgetExceeded),
            (PlatformErrorCode::Unsupported, ErrorCode::Unsupported),
            (PlatformErrorCode::Deadline, ErrorCode::Unavailable),
        ] {
            assert_eq!(native_code(&input), expected);
        }
    }
}
