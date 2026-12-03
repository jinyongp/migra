use std::collections::{BTreeMap, BTreeSet};

use migra_contracts::commands::{
    ArtifactDocument, CodecError, ContractCodec, ContractId, TypedDocument,
};
use migra_contracts::protocol::ProtocolCodec;
use migra_contracts::registry::BuiltinRegistry;
use migra_contracts::release::{
    ArchiveMember, ArchiveMemberRole, ExactVersion, NativeTarget, PlatformRelease, ReleaseAsset,
    ReleaseAssetRole, ReleaseEvidence, ReleaseManifest, ReleaseProvenance, ReleaseSignature,
    SourceIdentity,
};
use migra_contracts::{ArtifactRef, BlobRef};

use crate::signed_release::metadata_limits;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseSelectionError {
    InvalidManifest,
    ManifestIdentity,
    UnsupportedTarget,
    UnsupportedInstallerApi,
    InvalidPlatformAssets,
    EvidenceIdentity,
}

/// The declared platform and evidence closure of one exact release. Signature
/// checks authenticate these bytes separately with the host's signing policy.
pub struct ReleaseSelection<'a> {
    canonical_manifest: Vec<u8>,
    source: &'a SourceIdentity,
    platform: &'a PlatformRelease,
    executable: &'a ArchiveMember,
    signatures: Vec<&'a ReleaseSignature>,
    provenance: Vec<&'a ReleaseProvenance>,
    required_assets: Vec<&'a ReleaseAsset>,
}

impl<'a> ReleaseSelection<'a> {
    pub fn resolve(
        manifest: &'a ReleaseManifest,
        manifest_ref: &ArtifactRef,
        evidence: &'a ReleaseEvidence,
        version: &ExactVersion,
        target: NativeTarget,
        installer_api: u32,
    ) -> Result<Self, ReleaseSelectionError> {
        use ReleaseSelectionError as Error;

        if manifest.format_revision != 1 || manifest.version != *version {
            return Err(Error::InvalidManifest);
        }
        if manifest_ref.kind != "migra.release"
            || manifest_ref.format_revision != 1
            || evidence.manifest_ref != *manifest_ref
        {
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
        let mut subjects = BTreeSet::from([&manifest_ref.digest.0]);
        for p in &manifest.platforms {
            subjects.insert(&p.archive.blob.digest.0);
            subjects.insert(&p.installer.blob.digest.0);
        }
        if evidence
            .signatures
            .iter()
            .any(|proof| !subjects.contains(&proof.subject.0))
            || evidence
                .provenance
                .iter()
                .any(|proof| !subjects.contains(&proof.subject.0))
        {
            return Err(Error::EvidenceIdentity);
        }
        let signatures: Vec<_> = evidence
            .signatures
            .iter()
            .filter(|proof| proof.subject == manifest_ref.digest)
            .collect();
        let provenance: Vec<_> = evidence
            .provenance
            .iter()
            .filter(|proof| proof.subject == manifest_ref.digest)
            .collect();
        if signatures.is_empty()
            || provenance.is_empty()
            || signatures.len() > 16
            || provenance.len() > 16
        {
            return Err(Error::EvidenceIdentity);
        }
        let mut native_results = BTreeSet::new();
        for native in &evidence.native_results {
            if !native_results.insert(native.target as u8)
                || platforms
                    .get(&(native.target as u8))
                    .is_none_or(|p| p.native_conformance != native.evidence)
            {
                return Err(Error::EvidenceIdentity);
            }
        }
        if native_results.len() != platforms.len() {
            return Err(Error::EvidenceIdentity);
        }
        let mut required_assets = vec![&platform.archive, &platform.installer, &platform.sbom];
        required_assets.extend(&manifest.shared_assets);
        Ok(Self {
            canonical_manifest,
            source: &manifest.source,
            platform,
            executable,
            signatures,
            provenance,
            required_assets,
        })
    }

    pub fn canonical_manifest(&self) -> &[u8] {
        &self.canonical_manifest
    }

    pub(crate) fn source(&self) -> &SourceIdentity {
        self.source
    }

    pub fn platform(&self) -> &PlatformRelease {
        self.platform
    }

    pub fn executable(&self) -> &ArchiveMember {
        self.executable
    }

    pub fn signatures(&self) -> &[&ReleaseSignature] {
        &self.signatures
    }

    pub fn provenance(&self) -> &[&ReleaseProvenance] {
        &self.provenance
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
    for role in [
        ArchiveMemberRole::Schema,
        ArchiveMemberRole::Completion,
        ArchiveMemberRole::License,
    ] {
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
