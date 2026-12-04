use std::collections::{BTreeMap, BTreeSet};

use migra_contracts::commands::{
    ArtifactDocument, CodecError, CodecLimits, ContractCodec, ContractId, TypedDocument,
};
use migra_contracts::protocol::ProtocolCodec;
use migra_contracts::registry::BuiltinRegistry;
use migra_contracts::release::{
    ArchiveMember, ArchiveMemberRole, ExactVersion, NativeTarget, PlatformRelease, ReleaseAsset,
    ReleaseAssetRole, ReleaseManifest,
};
use migra_contracts::{ArtifactRef, BlobRef, UInt64Decimal};

pub(crate) const MAX_METADATA_BYTES: usize = 8 * 1024 * 1024;

pub(crate) fn metadata_limits() -> CodecLimits {
    CodecLimits {
        max_bytes: UInt64Decimal(MAX_METADATA_BYTES.to_string()),
        max_depth: 48,
        max_items: UInt64Decimal("32768".into()),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseSelectionError {
    InvalidManifest,
    ManifestIdentity,
    UnsupportedTarget,
    UnsupportedInstallerApi,
    InvalidPlatformAssets,
}

/// The declared platform and asset closure of one exact release.
pub struct ReleaseSelection<'a> {
    canonical_manifest: Vec<u8>,
    platform: &'a PlatformRelease,
    executable: &'a ArchiveMember,
    required_assets: Vec<&'a ReleaseAsset>,
}

impl<'a> ReleaseSelection<'a> {
    pub fn resolve(
        manifest: &'a ReleaseManifest,
        manifest_ref: &ArtifactRef,
        version: &ExactVersion,
        target: NativeTarget,
        installer_api: u32,
    ) -> Result<Self, ReleaseSelectionError> {
        use ReleaseSelectionError as Error;

        if manifest.format_revision != 1
            || manifest.version != *version
            || manifest.source.tag != format!("v{}", version.0)
        {
            return Err(Error::InvalidManifest);
        }
        if manifest_ref.kind != "migra.release" || manifest_ref.format_revision != 1 {
            return Err(Error::ManifestIdentity);
        }
        let mut platforms = BTreeMap::new();
        let mut asset_ids = BTreeSet::new();
        for platform in &manifest.platforms {
            // NativeTarget's discriminants are only chart keys within the process.
            if platforms.insert(platform.target as u8, platform).is_some() {
                return Err(Error::InvalidPlatformAssets);
            }
        }
        let platform = *platforms
            .get(&(target as u8))
            .ok_or(Error::UnsupportedTarget)?;
        if installer_api == 0
            || !manifest
                .profiles
                .installer_api_versions
                .contains(&installer_api)
        {
            return Err(Error::UnsupportedInstallerApi);
        }
        for asset in manifest
            .platforms
            .iter()
            .flat_map(|p| [&p.archive, &p.installer, &p.sbom])
            .chain(&manifest.shared_assets)
            .chain(manifest.bootstrap.iter().map(|b| &b.script))
        {
            if !asset_ids.insert(&asset.id.0) {
                return Err(Error::InvalidPlatformAssets);
            }
        }
        let executable = executable_member(platform)?;

        let canonical_manifest = canonical_manifest(manifest, manifest_ref)?;
        let mut required_assets = vec![&platform.archive, &platform.installer, &platform.sbom];
        required_assets.extend(&manifest.shared_assets);
        Ok(Self {
            canonical_manifest,
            platform,
            executable,
            required_assets,
        })
    }

    pub fn canonical_manifest(&self) -> &[u8] {
        &self.canonical_manifest
    }

    pub fn platform(&self) -> &PlatformRelease {
        self.platform
    }

    pub fn executable(&self) -> &ArchiveMember {
        self.executable
    }

    pub fn asset_blobs(&self) -> impl Iterator<Item = &BlobRef> {
        self.required_assets.iter().map(|asset| &asset.blob)
    }
}

pub(crate) fn canonical_manifest(
    manifest: &ReleaseManifest,
    expected: &ArtifactRef,
) -> Result<Vec<u8>, ReleaseSelectionError> {
    use ReleaseSelectionError as Error;
    let registry = BuiltinRegistry::load(|failure| CodecError {
        code: failure.code,
        diagnostics: Vec::new(),
    })
    .map_err(|_| Error::InvalidManifest)?;
    let codec = ProtocolCodec::new(&registry);
    let canonical = codec
        .canonicalize(
            &ContractId {
                kind: expected.kind.clone(),
                revision: expected.format_revision,
            },
            &TypedDocument::Artifact(Box::new(ArtifactDocument::Release(Box::new(
                manifest.clone(),
            )))),
        )
        .map_err(|_| Error::InvalidManifest)?;
    codec
        .verify_artifact(expected, &canonical.bytes, metadata_limits())
        .map_err(|_| Error::ManifestIdentity)?;
    Ok(canonical.bytes)
}

pub(crate) fn executable_member(
    platform: &PlatformRelease,
) -> Result<&ArchiveMember, ReleaseSelectionError> {
    let invalid = ReleaseSelectionError::InvalidPlatformAssets;
    let windows = matches!(
        platform.target,
        NativeTarget::X86_64PcWindowsMsvc | NativeTarget::Aarch64PcWindowsMsvc
    );
    if platform.archive.role != ReleaseAssetRole::Archive
        || platform.installer.role != ReleaseAssetRole::Installer
        || platform.sbom.role != ReleaseAssetRole::Sbom
        || windows != platform.selector_member.is_some()
    {
        return Err(invalid);
    }
    let mut paths = BTreeMap::new();
    for member in &platform.members {
        let path = member.path.0.as_str();
        if path.split('/').any(|part| {
            part.is_empty()
                || matches!(part, "." | "..")
                || part.ends_with([' ', '.'])
                || part
                    .chars()
                    .any(|ch| ch.is_control() || "\\:\"<>|?*".contains(ch))
        }) || paths.insert(path.to_ascii_lowercase(), member).is_some()
        {
            return Err(invalid);
        }
        if member.executable
            != matches!(
                member.role,
                ArchiveMemberRole::Executable | ArchiveMemberRole::Selector
            )
        {
            return Err(invalid);
        }
    }
    for role in [ArchiveMemberRole::Schema, ArchiveMemberRole::Completion] {
        if !platform.members.iter().any(|member| member.role == role) {
            return Err(invalid);
        }
    }
    let mut executables = platform
        .members
        .iter()
        .filter(|member| member.role == ArchiveMemberRole::Executable);
    let executable = executables
        .next()
        .filter(|member| member.path == platform.executable_member)
        .ok_or(invalid)?;
    if executables.next().is_some() {
        return Err(invalid);
    }
    let mut selectors = platform
        .members
        .iter()
        .filter(|member| member.role == ArchiveMemberRole::Selector);
    if selectors.next().map(|member| &member.path) != platform.selector_member.as_ref()
        || selectors.next().is_some()
    {
        return Err(invalid);
    }
    Ok(executable)
}
