//! Load a retained release through the current host's owner-only trust files.
use std::time::Instant;

use crate::{
    InstallerIdentity, NativeReleaseTrust, OfflineBundleError, OfflineReleaseError,
    OfflineReleaseVerifier, OfflineSigningTrust, ReleaseContext, SignedReleaseError,
    SlsaBuildExpectation, VerifiedReleaseToken, offline_verifier_profile,
};
use migra_contracts::{
    ArtifactRef, Digest, UInt64Decimal,
    codec::parse_json,
    commands::CodecLimits,
    release::{ExactVersion, NativeTarget, TrustSnapshot},
};
use migra_platform::{
    NativeOperationId, NativePath, PlatformContext, PlatformErrorCode, ReadOpen, RelativePath,
    RootMode,
    unix::{Directory, catalog::ManagedDirectory, read_only::ReadOnlyTypes},
};
use serde::Deserialize;
use serde_json::Value;

const MAX_POLICY_FILE: u64 = 1_048_576;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CachedReleaseError {
    Missing,
    Denied,
    InvalidPolicy,
    Budget,
    Changed,
    Unavailable,
    Signing(SignedReleaseError),
    Revocation(OfflineReleaseError),
    Bundle(OfflineBundleError),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedReleasePolicy {
    trust: TrustSnapshot,
    target: NativeTarget,
    support_policy: ArtifactRef,
    native_results: Vec<ArtifactRef>,
    installer_digest: Digest,
    builder: String,
    build_type: String,
    external_parameters: Value,
}

/// Reverify a prepared local package without touching an installation, running
/// the package, making a network request or changing the host's trust files.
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
    use CachedReleaseError as Error;
    if version.0.is_empty()
        || version.0.len() > 128
        || !version
            .0
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
    {
        return Err(Error::InvalidPolicy);
    }
    let context = context(call, MAX_POLICY_FILE)?;
    let trust_root = state
        .open_private_child("release-trust", RootMode::ExistingReadOnly, &context)
        .map_err(|failure| native_error(failure.code))?;
    let version_trust = trust_root
        .open_private_child(&version.0, RootMode::ExistingReadOnly, &context)
        .map_err(|failure| native_error(failure.code))?;
    let bytes = read_private(&version_trust, "policy.json", call)?;
    let policy: RetainedReleasePolicy = serde_json::from_value(
        parse_json(
            &bytes,
            &CodecLimits {
                max_bytes: UInt64Decimal(MAX_POLICY_FILE.to_string()),
                max_depth: 40,
                max_items: UInt64Decimal("4096".into()),
            },
        )
        .map_err(|_| Error::InvalidPolicy)?,
    )
    .map_err(|_| Error::InvalidPolicy)?;
    if policy.target != target || policy.trust.roots.len() > 8 {
        return Err(Error::InvalidPolicy);
    }
    let installer = match installer {
        Some(installer) if installer.executable_digest == policy.installer_digest => installer,
        Some(_) => return Err(Error::Denied),
        None => InstallerIdentity {
            version: version.clone(),
            executable_digest: policy.installer_digest,
        },
    };
    let mut roots = Vec::new();
    for reference in &policy.trust.roots {
        let key = reference
            .digest
            .0
            .strip_prefix("sha256:")
            .filter(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or(Error::InvalidPolicy)?;
        roots.push(read_private(&trust_root, &format!("{key}.json"), call)?);
    }
    let root_bytes = roots.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let signing = OfflineSigningTrust::load(&offline_verifier_profile(), policy.trust, &root_bytes)
        .map_err(Error::Signing)?;
    let native = NativeReleaseTrust {
        target,
        installer_api: 1,
        support_policy: policy.support_policy,
        approved_results: policy.native_results,
    };
    let build = SlsaBuildExpectation {
        builder: policy.builder,
        build_type: policy.build_type,
        external_parameters: policy.external_parameters,
    };
    let revocation = read_private(&version_trust, "revocation.json", call)?;
    let verifier = OfflineReleaseVerifier::load(&signing, &build, &native, &revocation)
        .map_err(Error::Revocation)?;
    let cached;
    let (root, descriptor) = match source {
        LocalReleaseSource::Cache => {
            cached = state
                .open_directory(relative(["release-cache", version.0.as_str()]), &context)
                .map_err(|failure| native_error(failure.code))?;
            (&cached, relative(["bundle.json"]))
        }
        LocalReleaseSource::Bundle { root, descriptor } => (root, descriptor),
    };
    verifier
        .verify_bundle_directory(
            root,
            descriptor,
            ReleaseContext {
                correlation_id: call.correlation_id.clone(),
                deadline: call.deadline,
                budget: call.budget.clone(),
            },
            version.clone(),
            target,
            installer,
        )
        .map_err(Error::Bundle)
}

fn relative<'a>(paths: impl IntoIterator<Item = &'a str>) -> RelativePath {
    RelativePath {
        segments: paths
            .into_iter()
            .map(|path| NativePath::Unix {
                bytes: path.as_bytes().to_vec(),
            })
            .collect(),
    }
}

fn read_private(
    root: &ManagedDirectory,
    name: &str,
    call: &ReleaseContext,
) -> Result<Vec<u8>, CachedReleaseError> {
    let mut file = root
        .private_input(ReadOpen {
            relative: relative([name]),
            expected_identity: None,
            max_bytes: MAX_POLICY_FILE,
            ctx: context(call, MAX_POLICY_FILE)?,
        })
        .map_err(|failure| native_error(failure.code))?;
    let mut bytes = vec![0; file.byte_length() as usize];
    let mut cursor = 0;
    while cursor < bytes.len() {
        cursor += file
            .read_into(&mut bytes[cursor..])
            .map_err(|failure| native_error(failure.code))?;
    }
    file.finish()
        .map_err(|failure| native_error(failure.code))?;
    Ok(bytes)
}

fn context(call: &ReleaseContext, bytes: u64) -> Result<PlatformContext, CachedReleaseError> {
    if call
        .deadline
        .is_some_and(|deadline| Instant::now() >= deadline)
    {
        return Err(CachedReleaseError::Budget);
    }
    Ok(PlatformContext {
        operation_id: NativeOperationId(call.correlation_id.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns: call.deadline.map(|deadline| {
            migra_platform::unix::monotonic_ns().saturating_add(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64,
            )
        }),
        max_read_bytes: bytes,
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
        PlatformErrorCode::Corrupt | PlatformErrorCode::InvalidPath => Error::InvalidPolicy,
        PlatformErrorCode::IdentityChanged => Error::Changed,
        PlatformErrorCode::BudgetExceeded | PlatformErrorCode::Deadline => Error::Budget,
        _ => Error::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_core::{Budget, ScalarSemantics, StandardScalars};
    use migra_platform::{RootOpen, unix::Directory};
    use std::{
        fs,
        os::unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, PermissionsExt},
        },
        time::SystemTime,
    };

    #[test]
    fn owner_policy_must_exist_and_have_private_file_permissions() {
        struct Temp(std::path::PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let tmp = Temp(std::env::temp_dir().join(format!(
            "migra-cache-policy-{}-{}", std::process::id(),
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos(),
        )));
        fs::DirBuilder::new().mode(0o700).create(&tmp.0).unwrap();
        let call = ReleaseContext {
            correlation_id: StandardScalars
                .identity("cache-policy-fixture".into())
                .unwrap(),
            deadline: None,
            budget: Budget {
                limits: Default::default(),
            },
        };
        let root = Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: tmp.0.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadOnly,
            ctx: context(&call, MAX_POLICY_FILE).unwrap(),
        })
        .unwrap_or_else(|error| panic!("fixture root: {:?}", error.code));
        let state = ManagedDirectory::admit(root, &context(&call, MAX_POLICY_FILE).unwrap())
            .unwrap_or_else(|error| panic!("fixture owner: {:?}", error.code));
        let verify = || {
            verify_cached_release(
                &state,
                &ExactVersion("1.2.3".into()),
                NativeTarget::X86_64UnknownLinuxGnu,
                &call,
            )
            .err()
        };
        assert_eq!(verify(), Some(CachedReleaseError::Missing));
        let parent = tmp.0.join("release-trust");
        fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
        let version = parent.join("1.2.3");
        fs::DirBuilder::new().mode(0o700).create(&version).unwrap();
        let policy = version.join("policy.json");
        fs::write(&policy, b"{}").unwrap();
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(verify(), Some(CachedReleaseError::Denied));
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(verify(), Some(CachedReleaseError::InvalidPolicy));
        assert!(!tmp.0.join("release-cache").exists());
    }
}
