//! Pin bootstrapped bundles in the owner-only release state.
use crate::{
    InstallerIdentity, OfflineBundleError, OfflineReleaseVerifier, ReleaseContext,
    VerifiedReleaseToken, native_materialization::NativeMaterializationError,
};
use migra_contracts::{
    Digest,
    codec::sha256,
    release::{ExactVersion, NativeTarget},
};
#[cfg(unix)]
use migra_platform::unix::catalog::ManagedDirectory;
#[cfg(windows)]
use migra_platform::windows::catalog::ManagedDirectory;
use migra_platform::{
    FsMutation, NativeOperationId, PlatformContext, PlatformErrorCode, ReadOpen, RelativePath,
    RootMode, StageEntry, StageKind,
    read_only::{Directory, ReadOnlyTypes},
    startup::monotonic_ns,
};
use std::time::Instant;

const PIN: &str = "bundle.sha256";
const DIGEST_BYTES: u64 = 71;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CachedReleaseError {
    Missing,
    Denied,
    InvalidPin,
    Budget,
    Changed,
    Unavailable,
    Bundle(OfflineBundleError),
}

pub struct VerifiedBootstrap {
    digest: Digest,
    release: VerifiedReleaseToken<ReadOnlyTypes>,
}

impl VerifiedBootstrap {
    #[cfg(unix)]
    pub fn into_verified_release(self) -> VerifiedReleaseToken<ReadOnlyTypes> {
        self.release
    }

    pub fn retain(
        self,
        state: &ManagedDirectory,
        ctx: &PlatformContext,
        call: &ReleaseContext,
    ) -> Result<VerifiedReleaseToken<ReadOnlyTypes>, NativeMaterializationError> {
        use NativeMaterializationError as Error;
        let root =
            state.open_private_child("release-pins", RootMode::CreatePrivateIfAbsent, ctx)?;
        let version = &self.release.summary().version.0;
        let lock = sha256(version.as_bytes());
        let _writer = root.acquire_resource_writer(&lock.0[7..], ctx)?;
        match root.open_private_child(version, RootMode::ExistingReadOnly, ctx) {
            Ok(directory) => {
                let existing = read_pin(&directory, call).map_err(|_| Error::Integrity)?;
                if existing != self.digest {
                    return Err(Error::TrustConflict);
                }
                crate::native_cache::durable(root.sync_metadata(ctx)?, version)?;
            }
            Err(error) if error.code == PlatformErrorCode::Missing => {
                let mut stage =
                    root.stage_directory(crate::native_materialization::context(ctx))?;
                let file = relative([PIN]);
                stage.create_entry(StageEntry {
                    relative: relative([PIN]),
                    kind: StageKind::RegularFile,
                    private_executable: false,
                })?;
                if stage.append(&file, 0, self.digest.0.as_bytes())? != DIGEST_BYTES {
                    return Err(Error::Integrity);
                }
                crate::native_cache::durable(stage.sync()?, version)?;
                match root.publish_directory(stage, relative([version.as_str()])) {
                    FsMutation::Applied { durability, .. } => {
                        crate::native_cache::durable(durability, version)?;
                    }
                    FsMutation::Rejected { error } => return Err(error.into()),
                    _ => {
                        return Err(Error::Unknown {
                            directory_name: version.clone(),
                        });
                    }
                }
            }
            Err(error) => return Err(error.into()),
        }
        Ok(self.release)
    }
}

pub fn verify_bootstrap_release(
    root: &Directory,
    descriptor: RelativePath,
    approved_digest: &Digest,
    target: NativeTarget,
    installer: InstallerIdentity,
    call: &ReleaseContext,
) -> Result<VerifiedBootstrap, CachedReleaseError> {
    let release = verify_bundle(
        root,
        descriptor,
        approved_digest,
        None,
        target,
        Some(installer),
        call,
    )?;
    Ok(VerifiedBootstrap {
        digest: approved_digest.clone(),
        release,
    })
}

/// Admit an offline package pinned by the package manager and bound to the
/// executing CLI. The caller can retain the result without running an installer.
#[cfg(unix)]
pub fn verify_packaged_release(
    package: &std::path::Path,
    state: &ManagedDirectory,
    version: &ExactVersion,
    target: NativeTarget,
    image: &migra_platform::unix::executable::RunningImage,
    call: &ReleaseContext,
) -> Result<VerifiedBootstrap, CachedReleaseError> {
    let root = Directory::open(migra_platform::RootOpen {
        path: migra_platform::paths::native_path(package.as_os_str()),
        mode: RootMode::ExistingReadOnly,
        ctx: context(call)?,
    })
    .map_err(|error| native_error(error.code))?;
    let bytes = crate::bundle_directory::read_metadata(&root, relative([PIN]), call, DIGEST_BYTES)
        .map_err(CachedReleaseError::Bundle)?;
    let approved_digest = decode_pin(&bytes)?;
    match release_pin(state, version, call) {
        Ok(pin) if pin != approved_digest => return Err(CachedReleaseError::InvalidPin),
        Ok(_) | Err(CachedReleaseError::Missing) => {}
        Err(error) => return Err(error),
    }
    let release = verify_bundle(
        &root,
        relative(["bundle.json"]),
        &approved_digest,
        Some(version),
        target,
        None,
        call,
    )?;
    release
        .runtime_identity(1)
        .and_then(|runtime| runtime.verify_running_image(image))
        .map_err(|_| CachedReleaseError::InvalidPin)?;
    Ok(VerifiedBootstrap {
        digest: approved_digest,
        release,
    })
}

/// Reverify an owner-pinned package without starting the installer or using the network.
pub fn verify_cached_release(
    state: &ManagedDirectory,
    version: &ExactVersion,
    target: NativeTarget,
    call: &ReleaseContext,
) -> Result<VerifiedReleaseToken<ReadOnlyTypes>, CachedReleaseError> {
    verify_local_release(
        state,
        version,
        target,
        LocalReleaseSource::Cache,
        None,
        call,
    )
}

pub enum LocalReleaseSource<'a> {
    Cache,
    Bundle {
        root: &'a Directory,
        descriptor: RelativePath,
    },
}

pub fn verify_release_for_install(
    state: &ManagedDirectory,
    version: &ExactVersion,
    target: NativeTarget,
    source: LocalReleaseSource<'_>,
    installer: InstallerIdentity,
    call: &ReleaseContext,
) -> Result<VerifiedReleaseToken<ReadOnlyTypes>, CachedReleaseError> {
    verify_local_release(state, version, target, source, Some(installer), call)
}

fn verify_local_release(
    state: &ManagedDirectory,
    version: &ExactVersion,
    target: NativeTarget,
    source: LocalReleaseSource<'_>,
    installer: Option<InstallerIdentity>,
    call: &ReleaseContext,
) -> Result<VerifiedReleaseToken<ReadOnlyTypes>, CachedReleaseError> {
    let pin = release_pin(state, version, call)?;
    let cached;
    let (root, descriptor) = match source {
        LocalReleaseSource::Cache => {
            cached = state
                .open_directory(
                    relative(["release-cache", version.0.as_str()]),
                    &context(call)?,
                )
                .map_err(|failure| native_error(failure.code))?;
            (&cached, relative(["bundle.json"]))
        }
        LocalReleaseSource::Bundle { root, descriptor } => (root, descriptor),
    };
    verify_bundle(
        root,
        descriptor,
        &pin,
        Some(version),
        target,
        installer,
        call,
    )
}

fn release_pin(
    state: &ManagedDirectory,
    version: &ExactVersion,
    call: &ReleaseContext,
) -> Result<Digest, CachedReleaseError> {
    if version.0.len() > 128 || semver::Version::parse(&version.0).is_err() {
        return Err(CachedReleaseError::InvalidPin);
    }
    let context = context(call)?;
    let pins = state
        .open_private_child("release-pins", RootMode::ExistingReadOnly, &context)
        .map_err(|failure| native_error(failure.code))?;
    let directory = pins
        .open_private_child(&version.0, RootMode::ExistingReadOnly, &context)
        .map_err(|failure| native_error(failure.code))?;
    read_pin(&directory, call)
}

fn verify_bundle(
    root: &Directory,
    descriptor: RelativePath,
    pin: &Digest,
    version: Option<&ExactVersion>,
    target: NativeTarget,
    installer: Option<InstallerIdentity>,
    call: &ReleaseContext,
) -> Result<VerifiedReleaseToken<ReadOnlyTypes>, CachedReleaseError> {
    OfflineReleaseVerifier::verify_bundle_directory(
        root,
        descriptor,
        ReleaseContext {
            correlation_id: call.correlation_id.clone(),
            deadline: call.deadline,
            budget: call.budget.clone(),
        },
        pin,
        version,
        target,
        installer,
    )
    .map_err(CachedReleaseError::Bundle)
}

fn relative<'a>(paths: impl IntoIterator<Item = &'a str>) -> RelativePath {
    RelativePath {
        segments: paths
            .into_iter()
            .map(crate::bundle_directory::native_segment)
            .collect(),
    }
}

fn read_pin(root: &ManagedDirectory, call: &ReleaseContext) -> Result<Digest, CachedReleaseError> {
    let mut file = root
        .private_input(ReadOpen {
            relative: relative([PIN]),
            expected_identity: None,
            max_bytes: DIGEST_BYTES,
            ctx: context(call)?,
        })
        .map_err(|failure| native_error(failure.code))?;
    if file.byte_length() != DIGEST_BYTES {
        return Err(CachedReleaseError::InvalidPin);
    }
    let mut bytes = [0; DIGEST_BYTES as usize];
    let mut cursor = 0;
    while cursor < bytes.len() {
        let count = file
            .read_into(&mut bytes[cursor..])
            .map_err(|failure| native_error(failure.code))?;
        if count == 0 {
            return Err(CachedReleaseError::Changed);
        }
        cursor += count;
    }
    file.finish()
        .map_err(|failure| native_error(failure.code))?;
    decode_pin(&bytes)
}

fn decode_pin(bytes: &[u8]) -> Result<Digest, CachedReleaseError> {
    let pin = std::str::from_utf8(bytes).map_err(|_| CachedReleaseError::InvalidPin)?;
    if bytes.len() as u64 != DIGEST_BYTES
        || !pin.starts_with("sha256:")
        || !bytes[7..]
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(CachedReleaseError::InvalidPin);
    }
    Ok(Digest(pin.into()))
}

fn context(call: &ReleaseContext) -> Result<PlatformContext, CachedReleaseError> {
    if call
        .deadline
        .is_some_and(|deadline| Instant::now() >= deadline)
    {
        return Err(CachedReleaseError::Budget);
    }
    Ok(PlatformContext {
        operation_id: NativeOperationId(call.correlation_id.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns: call.deadline.map(|deadline| {
            monotonic_ns().saturating_add(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64,
            )
        }),
        max_read_bytes: DIGEST_BYTES,
        max_write_bytes: 0,
        max_entries: 128,
        max_processes: 0,
    })
}

fn native_error(code: PlatformErrorCode) -> CachedReleaseError {
    use CachedReleaseError as Error;
    match code {
        PlatformErrorCode::Missing => Error::Missing,
        PlatformErrorCode::PermissionDenied => Error::Denied,
        PlatformErrorCode::Corrupt | PlatformErrorCode::InvalidPath => Error::InvalidPin,
        PlatformErrorCode::IdentityChanged => Error::Changed,
        PlatformErrorCode::BudgetExceeded | PlatformErrorCode::Deadline => Error::Budget,
        _ => Error::Unavailable,
    }
}
