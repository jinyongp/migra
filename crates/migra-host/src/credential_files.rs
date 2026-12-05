//! Explicit registered owner-only credential files. No project-relative secret
//! discovery, environment fallback or semantic-secret version inference.
use crate::{
    protected::ProtectedBytes,
    secrets::{SecretContinuity, SecretMaterial, SecretMaterialSource},
};
use migra_app::foundation::{CallContext, PortError, PortFuture};
use migra_core::*;
use migra_platform::{
    local::{
        Directory,
        catalog::ManagedDirectory,
        private_input::{PrivateFileObservation, PrivateFileRead, PrivateFileVersion},
    },
    *,
};
use std::{collections::BTreeMap, sync::Arc, time::Instant};

#[derive(Clone)]
pub enum CredentialDirectory {
    Native(Arc<Directory>),
    Managed(Arc<ManagedDirectory>),
}

impl CredentialDirectory {
    fn private_input(
        &self,
        request: ReadOpen<local::Identity>,
    ) -> Result<PrivateFileRead, PlatformError> {
        match self {
            Self::Native(directory) => directory.private_input(request),
            Self::Managed(directory) => directory.private_input(request),
        }
    }
}

pub struct CredentialFileBinding {
    pub provider: ArtifactRef,
    pub purpose: ExecutionSecretPurpose,
    pub directory: CredentialDirectory,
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
    errors: Arc<E>,
}

struct FileContinuity<E> {
    directory: CredentialDirectory,
    relative: RelativePath,
    version: PrivateFileVersion,
    maximum: u64,
    entries: u64,
    errors: Arc<E>,
}

impl<E: Fn(CredentialFileFault, &CallContext) -> PortError + Send + Sync> SecretContinuity
    for FileContinuity<E>
{
    fn verify<'a>(&'a self, call: &'a CallContext) -> PortFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let result = self
                .directory
                .private_input(ReadOpen {
                    relative: path(&self.relative),
                    expected_identity: None,
                    max_bytes: self.maximum,
                    ctx: native_context(call, self.maximum, self.entries),
                })
                .and_then(|reader| reader.verify_version(&self.version));
            result.map_err(|error| (self.errors)(CredentialFileFault {
                code: if error.code == PlatformErrorCode::IdentityChanged { ErrorCode::Conflict } else { native_code(&error.code) },
                reason: "The original credential file version is no longer available for delivery.",
                native: Some(error),
            }, call))
        })
    }
}

fn native_context(call: &CallContext, maximum: u64, entries: u64) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(call.correlation_id.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns: call.deadline.map(|deadline| {
            migra_platform::startup::monotonic_ns().saturating_add(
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
    }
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
            if paths::validate_relative(&binding.relative, paths::Encoding::host()).is_err() {
                return Err(ErrorCode::InvalidInput);
            }
            if indexed.insert(binding.provider.clone(), binding).is_some() {
                return Err(ErrorCode::InvalidInput);
            }
        }
        Ok(Self {
            bindings: indexed,
            publisher,
            errors: Arc::new(errors),
        })
    }
}
impl<P, E> SecretMaterialSource for CredentialFiles<P, E>
where
    P: CredentialEvidence + ?Sized,
    E: Fn(CredentialFileFault, &CallContext) -> PortError + Send + Sync + 'static,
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
            let ctx = native_context(call, maximum, entries);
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
            let (observation, version) = reader.finish_with_version().map_err(native)?;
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
                continuity: Box::new(FileContinuity {
                    directory: binding.directory.clone(),
                    relative: path(&binding.relative),
                    version,
                    maximum,
                    entries,
                    errors: Arc::clone(&self.errors),
                }),
            })
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        fs,
        future::Future,
        io::Write,
        os::unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, OpenOptionsExt},
        },
        path::PathBuf,
        task::{Context, Poll, Waker},
    };

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ready<T>(work: impl Future<Output = T>) -> T {
        let mut work = std::pin::pin!(work);
        match work.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => result,
            Poll::Pending => panic!("native fixture resolver must be ready"),
        }
    }

    struct Evidence;
    impl CredentialEvidence for Evidence {
        fn record<'a>(
            &'a self,
            provider: &'a ArtifactRef,
            _: PrivateFileObservation,
            _: &'a CallContext,
        ) -> PortFuture<'a, Result<ArtifactRef, PortError>> {
            Box::pin(async { Ok(provider.clone()) })
        }
    }

    #[test]
    fn exact_native_provider_and_scope_are_required_and_rotations_invalidate_read_bytes() {
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "migra-private-credential-{}-{}",
            std::process::id(),
            migra_platform::unix::monotonic_ns()
        )));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&fixture.0)
            .unwrap();
        let file = fixture.0.join("credential");
        let create = |path: &std::path::Path, bytes: &[u8]| {
            fs::OpenOptions::new()
                .mode(0o600)
                .create_new(true)
                .write(true)
                .open(path)
                .unwrap()
                .write_all(bytes)
                .unwrap();
        };
        create(&file, b"isolated-value");
        let name = |value: &str| StandardScalars.name(value.into()).unwrap();
        let call = CallContext {
            correlation_id: StandardScalars
                .identity("credential-version".into())
                .unwrap(),
            deadline: Some(Instant::now() + std::time::Duration::from_secs(5)),
            budget: ResourceBudget {
                limits: [
                    (name("host.secret_bytes"), 64),
                    (name("host.secret_path_entries"), 8),
                ]
                .into(),
            },
        };
        let root = Arc::new(
            Directory::open(RootOpen {
                path: NativePath::Unix {
                    bytes: fixture.0.as_os_str().as_bytes().to_vec(),
                },
                mode: RootMode::ExistingReadOnly,
                ctx: native_context(&call, 64, 8),
            })
            .unwrap_or_else(|_| panic!("private fixture root")),
        );
        let provider = ArtifactRef {
            kind: name("migra.data"),
            format_revision: StandardScalars.positive_int(1).unwrap(),
            digest: StandardScalars
                .digest(
                    name("migra/data/1/jcs-rfc8785-v1"),
                    DigestAlgorithm::Sha256,
                    [2; 32],
                )
                .unwrap(),
            byte_length: 16,
        };
        let purpose = ExecutionSecretPurpose::Authentication {
            issuer: StandardScalars
                .identity("credential-issuer".into())
                .unwrap(),
            principal: StandardScalars
                .identity("credential-principal".into())
                .unwrap(),
            audience: "credential-audience".into(),
            target: Box::new(CredentialTarget::Unresolved {
                target: InspectionTarget {
                    registered_target_id: StandardScalars
                        .identity("credential-target".into())
                        .unwrap(),
                    binding: provider.clone(),
                    binding_revision: StandardScalars
                        .revision("credential-binding".into())
                        .unwrap(),
                    profile: RuntimeProfileRef {
                        adapter_id: StandardScalars.identity("adapter".into()).unwrap(),
                        descriptor: provider.clone(),
                        profile_id: StandardScalars.identity("reader".into()).unwrap(),
                        runtime_manifest: provider.clone(),
                    },
                    expected_identity: None,
                    requested_scope: Some(provider.clone()),
                },
            }),
            allowed_actions: vec![name("observe")],
            renewable: false,
        };
        let credential = CredentialFiles::new(
            vec![CredentialFileBinding {
                provider: provider.clone(),
                purpose: purpose.clone(),
                directory: CredentialDirectory::Native(root),
                relative: RelativePath {
                    segments: vec![NativePath::Unix {
                        bytes: b"credential".to_vec(),
                    }],
                },
            }],
            1,
            Arc::new(Evidence),
            |fault: CredentialFileFault, _: &CallContext| {
                assert!(!fault.reason.contains("isolated-value"));
                PortError {
                    code: fault.code,
                    diagnostics: vec![],
                    retry: Retry::Never,
                    phase: Phase::BeforeDispatch,
                }
            },
        )
        .unwrap();
        let mut missing = provider.clone();
        missing.byte_length += 1;
        assert!(
            matches!(ready(credential.resolve(&missing, &purpose, &call)), Err(error) if error.code == ErrorCode::NotFound)
        );
        let mut foreign = purpose.clone();
        if let ExecutionSecretPurpose::Authentication { audience, .. } = &mut foreign {
            *audience = "different-audience".into();
        }
        assert!(
            matches!(ready(credential.resolve(&provider, &foreign, &call)), Err(error) if error.code == ErrorCode::Denied)
        );
        let material = ready(credential.resolve(&provider, &purpose, &call)).unwrap();
        assert_eq!(material.bytes.as_bytes(), b"isolated-value");
        ready(material.continuity.verify(&call)).unwrap();
        let replacement = fixture.0.join("new");
        create(&replacement, b"rotated-value!");
        fs::rename(replacement, file).unwrap();
        assert!(
            matches!(ready(material.continuity.verify(&call)), Err(error) if error.code == ErrorCode::Conflict)
        );
        let rotated = ready(credential.resolve(&provider, &purpose, &call)).unwrap();
        assert_eq!(rotated.bytes.as_bytes(), b"rotated-value!");
        ready(rotated.continuity.verify(&call)).unwrap();
    }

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
