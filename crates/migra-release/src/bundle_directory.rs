use std::collections::BTreeSet;
use std::time::Instant;

use migra_contracts::release::{ExactVersion, InstallBundle, NativeTarget};
use migra_contracts::{
    Digest,
    codec::{parse_json, sha256},
};
#[cfg(windows)]
use migra_platform::startup::monotonic_ns;
#[cfg(unix)]
use migra_platform::unix::monotonic_ns;
use migra_platform::{
    NativeOperationId, NativePath, NativeReadRange, PlatformContext, PlatformErrorCode, ReadHandle,
    ReadOpen, RelativePath,
    read_only::{Directory, ReadOnlyTypes},
};

use crate::release_selection::{MAX_METADATA_BYTES, metadata_limits};
use crate::{
    AssetSnapshot, FileSnapshot, InstallerIdentity, OfflineReleaseError, OfflineReleaseVerifier,
    ReleaseContext, VerifiedReleaseToken, VerifyReleaseRequest,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OfflineBundleError {
    InvalidDescriptor,
    InvalidAssetInventory,
    MissingFile,
    ChangedFile,
    DigestMismatch,
    PermissionDenied,
    UnavailableFile,
    Budget,
    IncompatibleInstaller,
    UnsupportedTarget,
    Admission(OfflineReleaseError),
}

impl OfflineReleaseVerifier {
    /// Verify a descriptor and its relative asset paths under a caller-owned
    /// directory. Asset locations and symlinks never describe input authority.
    pub fn verify_bundle_directory(
        root: &Directory,
        descriptor: RelativePath,
        context: ReleaseContext,
        pinned: &Digest,
        version: Option<&ExactVersion>,
        target: NativeTarget,
        installer: Option<InstallerIdentity>,
    ) -> Result<VerifiedReleaseToken<ReadOnlyTypes>, OfflineBundleError> {
        use OfflineBundleError as Error;
        let read_limit = budget(&context, "release.asset_bytes")?;
        let (bundle, bytes) = read_bundle(root, descriptor, &context, Some(pinned))?;
        if bundle.format_revision != 2
            || version.is_some_and(|version| bundle.release_manifest.version != *version)
            || bundle.release_manifest.version.0.len() > 128
            || !bundle.release_manifest.bootstrap.is_empty()
        {
            return Err(Error::InvalidDescriptor);
        }
        let minimum = semver::Version::parse(&bundle.minimum_installer.0)
            .map_err(|_| Error::InvalidDescriptor)?;
        let version = bundle.release_manifest.version.clone();
        let installed = semver::Version::parse(
            installer
                .as_ref()
                .map_or(&version.0, |identity| &identity.version.0),
        )
        .map_err(|_| Error::IncompatibleInstaller)?;
        if installed.cmp_precedence(&minimum).is_lt() {
            return Err(Error::IncompatibleInstaller);
        }
        let listed = bundle
            .targets
            .iter()
            .map(|t| *t as u8)
            .collect::<BTreeSet<_>>();
        if listed.len() != bundle.targets.len() || !bundle.targets.contains(&target) {
            return Err(Error::UnsupportedTarget);
        }
        if bundle.assets.len() as u64 > budget(&context, "release.asset_count")? {
            return Err(Error::Budget);
        }
        let mut paths = BTreeSet::new();
        let mut remaining = read_limit
            .checked_sub(bytes.len() as u64)
            .ok_or(Error::Budget)?;
        let mut available_assets = Vec::with_capacity(bundle.assets.len());
        for asset in &bundle.assets {
            let length = asset
                .blob
                .byte_length
                .0
                .parse::<u64>()
                .ok()
                .filter(|length| length.to_string() == asset.blob.byte_length.0)
                .ok_or(Error::InvalidAssetInventory)?;
            remaining = remaining.checked_sub(length).ok_or(Error::Budget)?;
            if asset.path.0 == "bundle.json"
                || asset.path.0.starts_with("bundle.json/")
                || !paths.insert(asset.path.0.clone())
            {
                return Err(Error::InvalidAssetInventory);
            }
            let relative = RelativePath {
                segments: asset.path.0.split('/').map(native_segment).collect(),
            };
            let read = root
                .read(ReadOpen {
                    relative,
                    expected_identity: None,
                    max_bytes: length,
                    ctx: native_context(&context, length)?,
                })
                .map_err(|cause| file_error(cause.code))?;
            available_assets.push(AssetSnapshot {
                blob: asset.blob.clone(),
                snapshot: FileSnapshot {
                    blob: asset.blob.clone(),
                    read,
                    source_display_path: None,
                },
            });
        }

        let mut verified = Self::verify_release(VerifyReleaseRequest {
            context,
            manifest: bundle.release_manifest.clone(),
            manifest_ref: bundle.manifest_ref.clone(),
            available_assets,
            requested_version: version,
            target,
            installer_identity: installer,
        })
        .map_err(Error::Admission)?;
        verified.bundle = Some((bundle, bytes));
        Ok(verified)
    }
}

/// Untrusted routing hint for locating a previously pinned digest.
pub fn bundle_version(
    root: &Directory,
    descriptor: RelativePath,
    context: &ReleaseContext,
) -> Result<ExactVersion, OfflineBundleError> {
    let (bundle, _) = read_bundle(root, descriptor, context, None)?;
    if bundle.format_revision != 2 {
        return Err(OfflineBundleError::InvalidDescriptor);
    }
    Ok(bundle.release_manifest.version)
}

fn read_bundle(
    root: &Directory,
    descriptor: RelativePath,
    context: &ReleaseContext,
    expected: Option<&Digest>,
) -> Result<(InstallBundle, Vec<u8>), OfflineBundleError> {
    use OfflineBundleError as Error;
    let limit = budget(context, "release.asset_bytes")?.min(MAX_METADATA_BYTES as u64);
    let bytes = read_metadata(root, descriptor, context, limit)?;
    if expected.is_some_and(|digest| sha256(&bytes) != *digest) {
        return Err(Error::DigestMismatch);
    }
    let value = parse_json(&bytes, &metadata_limits()).map_err(|_| Error::InvalidDescriptor)?;
    let descriptor = serde_json::from_value(value).map_err(|_| Error::InvalidDescriptor)?;
    Ok((descriptor, bytes))
}

pub(crate) fn read_metadata(
    root: &Directory,
    path: RelativePath,
    context: &ReleaseContext,
    limit: u64,
) -> Result<Vec<u8>, OfflineBundleError> {
    let mut read = root
        .read(ReadOpen {
            relative: path,
            expected_identity: None,
            max_bytes: limit,
            ctx: native_context(context, limit)?,
        })
        .map_err(|cause| file_error(cause.code))?;
    let mut bytes = Vec::new();
    loop {
        let offset = bytes.len() as u64;
        let chunk = ReadHandle::read(
            &mut read,
            NativeReadRange {
                offset,
                max_bytes: 65_536,
            },
        )
        .map_err(|cause| file_error(cause.code))?;
        if chunk.offset != offset || (!chunk.end && chunk.bytes.is_empty()) {
            return Err(OfflineBundleError::ChangedFile);
        }
        bytes.extend(chunk.bytes);
        if chunk.end {
            break;
        }
    }
    read.close().map_err(|cause| file_error(cause.code))?;
    Ok(bytes)
}

fn budget(context: &ReleaseContext, name: &str) -> Result<u64, OfflineBundleError> {
    context
        .budget
        .limits
        .iter()
        .find_map(|(key, limit)| (key.as_str() == name && *limit > 0).then_some(*limit))
        .ok_or(OfflineBundleError::Budget)
}

fn native_context(
    context: &ReleaseContext,
    max_read_bytes: u64,
) -> Result<PlatformContext, OfflineBundleError> {
    if context
        .deadline
        .is_some_and(|deadline| deadline <= Instant::now())
    {
        return Err(OfflineBundleError::Budget);
    }
    Ok(PlatformContext {
        operation_id: NativeOperationId(context.correlation_id.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns: context.deadline.map(|deadline| {
            monotonic_ns().saturating_add(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64,
            )
        }),
        max_read_bytes,
        max_write_bytes: 0,
        max_processes: 0,
        max_entries: 128,
    })
}

pub(crate) fn native_segment(name: &str) -> NativePath {
    #[cfg(unix)]
    {
        NativePath::Unix {
            bytes: name.as_bytes().to_vec(),
        }
    }
    #[cfg(windows)]
    {
        NativePath::Windows {
            utf16: name.encode_utf16().collect(),
        }
    }
}

fn file_error(code: PlatformErrorCode) -> OfflineBundleError {
    use OfflineBundleError as Error;
    match code {
        PlatformErrorCode::InvalidPath => Error::InvalidAssetInventory,
        PlatformErrorCode::Missing => Error::MissingFile,
        PlatformErrorCode::PermissionDenied => Error::PermissionDenied,
        PlatformErrorCode::IdentityChanged | PlatformErrorCode::Corrupt => Error::ChangedFile,
        PlatformErrorCode::Deadline | PlatformErrorCode::BudgetExceeded => Error::Budget,
        _ => Error::UnavailableFile,
    }
}
