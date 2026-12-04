use migra_contracts::commands::LockDocument;
use migra_contracts::release::{
    CliPin, CliPlatformPin, NativeTarget, ReleaseManifestIdentity, RuntimeVersionData,
};
use migra_contracts::storage::RuntimeRequirement;
use migra_contracts::{ArtifactRef, Revision};
use migra_platform::PlatformTypes;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use migra_platform::unix::executable::RunningImage;
#[cfg(windows)]
use migra_platform::windows::executable::RunningImage;

use crate::VerifiedReleaseToken;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimePinError {
    UnsupportedTarget,
    IncompatibleCliApi,
    ExecutableMismatch,
    MissingPin,
    PinMismatch,
    InvalidRelease,
    RevisionConflict,
}

/// The immutable release part of the execution closure. The running-image
/// match and the project's exact lock pin are checked separately.
pub struct RuntimeReleaseIdentity {
    pin: CliPin,
    version: RuntimeVersionData,
    runtime: RuntimeRequirement,
    schema_bundle: ArtifactRef,
}

/// Runtime evidence for the current invocation, backed by a verified release,
/// the kernel's executing image and the exact project lock.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub struct AdmittedCliRuntime<'a> {
    release: &'a RuntimeReleaseIdentity,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl AdmittedCliRuntime<'_> {
    pub fn release(&self) -> &RuntimeReleaseIdentity {
        self.release
    }
}

/// The writer fences this exact revision when it adopts the replacement and
/// retains the release and schema dependencies before changing the live lock.
pub struct PreparedRuntimePin {
    expected: Revision,
    replacement: LockDocument,
    requirement: RuntimeRequirement,
    schema_bundle: ArtifactRef,
}

impl PreparedRuntimePin {
    pub fn expected(&self) -> &Revision {
        &self.expected
    }
    pub fn replacement(&self) -> &LockDocument {
        &self.replacement
    }
    pub fn requirement(&self) -> &RuntimeRequirement {
        &self.requirement
    }
    pub fn schema_bundle(&self) -> &ArtifactRef {
        &self.schema_bundle
    }
}

impl<P: PlatformTypes> VerifiedReleaseToken<P> {
    pub fn runtime_identity(
        &self,
        cli_api: u32,
    ) -> Result<RuntimeReleaseIdentity, RuntimePinError> {
        use RuntimePinError as Error;
        let manifest = self.manifest();
        let summary = self.summary();
        if cli_api == 0 || !manifest.profiles.cli_api_versions.contains(&cli_api) {
            return Err(Error::IncompatibleCliApi);
        }
        let mut platforms = Vec::new();
        for platform in &manifest.platforms {
            let executable = crate::release_selection::executable_member(platform)
                .map_err(|_| Error::InvalidRelease)?;
            platforms.push(CliPlatformPin {
                target: platform.target,
                archive_digest: platform.archive.blob.digest.clone(),
                executable_digest: executable.blob.digest.clone(),
            });
        }
        platforms.sort_by_key(|p| p.target as u8);
        let release_manifest_ref = ReleaseManifestIdentity {
            id: manifest.id.clone(),
            digest: summary.manifest_ref.digest.clone(),
        };
        let pin = CliPin {
            version: summary.version.clone(),
            release_manifest_ref: release_manifest_ref.clone(),
            platforms,
        };
        let version = RuntimeVersionData {
            version: summary.version.clone(),
            target: summary.target,
            release_manifest_ref,
            executable_digest: summary.executable.digest.clone(),
            reader_profiles: manifest.profiles.reader_profiles.clone(),
            writer_profiles: manifest.profiles.writer_profiles.clone(),
            control_profiles: manifest.profiles.control_profiles.clone(),
        };
        let runtime = RuntimeRequirement {
            release_manifest: summary.manifest_ref.clone(),
            executable_digest: summary.executable.digest.clone(),
            native_target: native_target_name(summary.target).into(),
        };
        Ok(RuntimeReleaseIdentity {
            pin,
            version,
            runtime,
            schema_bundle: manifest.profiles.schema_bundle.clone(),
        })
    }
}

impl RuntimeReleaseIdentity {
    pub fn pin(&self) -> &CliPin {
        &self.pin
    }

    pub fn version(&self) -> &RuntimeVersionData {
        &self.version
    }

    pub fn requirement(&self) -> &RuntimeRequirement {
        &self.runtime
    }

    pub fn schema_bundle(&self) -> &ArtifactRef {
        &self.schema_bundle
    }

    pub fn verify_lock(&self, lock: &LockDocument) -> Result<(), RuntimePinError> {
        let required = lock.cli.as_ref().ok_or(RuntimePinError::MissingPin)?;
        if required.release_manifest_ref != self.pin.release_manifest_ref
            || required.version != self.pin.version
            || required.platforms.len() != self.pin.platforms.len()
            || self
                .pin
                .platforms
                .iter()
                .any(|p| !required.platforms.contains(p))
        {
            return Err(RuntimePinError::PinMismatch);
        }
        Ok(())
    }

    pub fn prepare_pin(
        &self,
        lock: &LockDocument,
        observed: &Revision,
        expected: &Revision,
    ) -> Result<PreparedRuntimePin, RuntimePinError> {
        if observed != expected {
            return Err(RuntimePinError::RevisionConflict);
        }
        let mut replacement = lock.clone();
        replacement.cli = Some(self.pin.clone());
        Ok(PreparedRuntimePin {
            expected: expected.clone(),
            replacement,
            requirement: self.runtime.clone(),
            schema_bundle: self.schema_bundle.clone(),
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub fn verify_running_image(&self, image: &RunningImage) -> Result<(), RuntimePinError> {
        self.check_image(
            host_target().ok_or(RuntimePinError::UnsupportedTarget)?,
            image.sha256(),
        )
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub fn admit_running_image(
        &self,
        lock: &LockDocument,
        image: &RunningImage,
    ) -> Result<AdmittedCliRuntime<'_>, RuntimePinError> {
        self.verify_lock(lock)?;
        self.verify_running_image(image)?;
        Ok(AdmittedCliRuntime { release: self })
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn check_image(&self, target: NativeTarget, sha256: &[u8; 32]) -> Result<(), RuntimePinError> {
        if target != self.version.target {
            return Err(RuntimePinError::UnsupportedTarget);
        }
        use std::fmt::Write;
        let mut observed = String::from("sha256:");
        for part in sha256 {
            write!(observed, "{part:02x}").expect("String write");
        }
        if self.version.executable_digest != migra_contracts::Digest(observed) {
            return Err(RuntimePinError::ExecutableMismatch);
        }
        Ok(())
    }
}

pub fn host_target() -> Option<NativeTarget> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") if cfg!(target_env = "gnu") => {
            Some(NativeTarget::X86_64UnknownLinuxGnu)
        }
        ("linux", "aarch64") if cfg!(target_env = "gnu") => {
            Some(NativeTarget::Aarch64UnknownLinuxGnu)
        }
        ("macos", "x86_64") => Some(NativeTarget::X86_64AppleDarwin),
        ("macos", "aarch64") => Some(NativeTarget::Aarch64AppleDarwin),
        ("windows", "x86_64") if cfg!(target_env = "msvc") => {
            Some(NativeTarget::X86_64PcWindowsMsvc)
        }
        ("windows", "aarch64") if cfg!(target_env = "msvc") => {
            Some(NativeTarget::Aarch64PcWindowsMsvc)
        }
        _ => None,
    }
}

fn native_target_name(target: NativeTarget) -> &'static str {
    match target {
        NativeTarget::X86_64UnknownLinuxGnu => "x86_64-unknown-linux-gnu",
        NativeTarget::Aarch64UnknownLinuxGnu => "aarch64-unknown-linux-gnu",
        NativeTarget::X86_64AppleDarwin => "x86_64-apple-darwin",
        NativeTarget::Aarch64AppleDarwin => "aarch64-apple-darwin",
        NativeTarget::X86_64PcWindowsMsvc => "x86_64-pc-windows-msvc",
        NativeTarget::Aarch64PcWindowsMsvc => "aarch64-pc-windows-msvc",
    }
}
