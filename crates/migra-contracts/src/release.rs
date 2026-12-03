//! Release identity, trust, verification and immutable installation wire values.
//! Evidence references describe claims to verify; decoding never grants trust.

use crate::{
    ArtifactRef, BlobRef, CommandDiagnostic, ConditionStatus, Digest, Nullable, OpaqueId, Revision,
    SchemaRef, UInt64Decimal,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum NativeTarget {
    #[serde(rename = "x86_64-unknown-linux-gnu")]
    X86_64UnknownLinuxGnu,
    #[serde(rename = "aarch64-unknown-linux-gnu")]
    Aarch64UnknownLinuxGnu,
    #[serde(rename = "x86_64-apple-darwin")]
    X86_64AppleDarwin,
    #[serde(rename = "aarch64-apple-darwin")]
    Aarch64AppleDarwin,
    #[serde(rename = "x86_64-pc-windows-msvc")]
    X86_64PcWindowsMsvc,
    #[serde(rename = "aarch64-pc-windows-msvc")]
    Aarch64PcWindowsMsvc,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExactVersion(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(
            pattern = r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$"
        ))
    )]
    pub String,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HttpsUrl(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^https://[^/@#?\s]+([/?][^#\s]*)?$"))
    )]
    pub String,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FullCommitId(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^([0-9a-f]{40}|[0-9a-f]{64})$"))
    )]
    pub String,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RelativePath(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(
            pattern = r"^(?!/)(?!.*\\)(?!.*:)(?!.*\u0000)(?!.*(^|/)\.\.(/|$))(?!.*(^|/)\.(/|$))[^/]+(/[^/]+)*$"
        ))
    )]
    pub String,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SafeFilename(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^(?!\.{1,2}$)[^/\\:\x00-\x1F\x7F]+$"))
    )]
    pub String,
);

/// Output/display path only. Root ownership and filesystem identity are separate.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AbsolutePath(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^(/[^\x00]*|[A-Za-z]:[\\/][^\x00]*|\\\\[^\x00]+)$"))
    )]
    pub String,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Timestamp(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(
            pattern = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$"
        ))
    )]
    pub String,
);

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProfileRef {
    pub id: OpaqueId,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub revision: u32,
    pub digest: Digest,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleaseManifestIdentity {
    pub id: OpaqueId,
    pub digest: Digest,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceIdentity {
    pub repository: HttpsUrl,
    pub commit: FullCommitId,
    pub tag: String,
    pub workflow_repository: HttpsUrl,
    pub workflow_path: RelativePath,
    pub workflow_commit: FullCommitId,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReleaseKind {
    #[serde(rename = "migra.release")]
    Release,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReleaseProduct {
    Migra,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleaseManifest {
    pub kind: ReleaseKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub format_revision: u32,
    pub id: OpaqueId,
    pub product: ReleaseProduct,
    pub version: ExactVersion,
    pub source: SourceIdentity,
    pub published_at: Timestamp,
    pub profiles: ReleaseProfiles,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub platforms: Vec<PlatformRelease>,
    pub shared_assets: Vec<ReleaseAsset>,
    pub bootstrap: Vec<BootstrapAsset>,
    pub support_policy: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub build_evidence: Vec<ArtifactRef>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleaseProfiles {
    #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true), inner(range(min = 1))))]
    pub cli_api_versions: Vec<u32>,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true), inner(range(min = 1))))]
    pub installer_api_versions: Vec<u32>,
    pub schema_bundle: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))]
    pub reader_profiles: Vec<ProfileRef>,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    pub writer_profiles: Vec<ProfileRef>,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    pub control_profiles: Vec<ProfileRef>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlatformRelease {
    pub target: NativeTarget,
    pub archive: ReleaseAsset,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub members: Vec<ArchiveMember>,
    pub executable_member: RelativePath,
    pub installer: ReleaseAsset,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub selector_member: Option<RelativePath>,
    pub sbom: ReleaseAsset,
    pub provenance: ArtifactRef,
    pub native_conformance: ArtifactRef,
    pub prerequisites: Vec<Prerequisite>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReleaseAssetRole {
    Archive,
    Installer,
    Bootstrap,
    Schema,
    Completion,
    License,
    Sbom,
    Signature,
    Provenance,
    Support,
    OtherEvidence,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleaseAsset {
    pub id: OpaqueId,
    pub role: ReleaseAssetRole,
    pub filename: SafeFilename,
    pub blob: BlobRef,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub locations: Vec<HttpsUrl>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ArchiveMemberRole {
    Executable,
    Selector,
    Schema,
    Completion,
    License,
    Sbom,
    Metadata,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ArchiveMember {
    pub path: RelativePath,
    pub blob: BlobRef,
    pub role: ArchiveMemberRole,
    pub executable: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PrerequisiteKind {
    Os,
    Libc,
    CaRoots,
    Shell,
    Downloader,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Prerequisite {
    pub kind: PrerequisiteKind,
    pub name: String,
    pub requirement: String,
    pub evidence: ArtifactRef,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BootstrapKind {
    Sh,
    Powershell,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BootstrapInstaller {
    pub target: NativeTarget,
    pub installer_digest: Digest,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BootstrapAsset {
    pub kind: BootstrapKind,
    pub script: ReleaseAsset,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub installer_by_target: Vec<BootstrapInstaller>,
    pub verifier_profile: ProfileRef,
    pub trust_policy_revision: Revision,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleaseSignature {
    pub subject: Digest,
    pub sigstore_bundle: BlobRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleaseProvenance {
    pub subject: Digest,
    pub statement: BlobRef,
    pub signature_bundle: BlobRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NativeConformanceRef {
    pub target: NativeTarget,
    pub evidence: ArtifactRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleaseEvidence {
    pub manifest_ref: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub signatures: Vec<ReleaseSignature>,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub provenance: Vec<ReleaseProvenance>,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub native_results: Vec<NativeConformanceRef>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InstallBundleKind {
    #[serde(rename = "migra.install_bundle")]
    InstallBundle,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InstallBundle {
    pub kind: InstallBundleKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub format_revision: u32,
    pub release_manifest: ReleaseManifest,
    pub release_evidence: ReleaseEvidence,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))]
    pub targets: Vec<NativeTarget>,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub assets: Vec<BundleAsset>,
    pub minimum_installer: ExactVersion,
    pub verifier_profile: ProfileRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BundleAsset {
    pub blob: BlobRef,
    pub path: RelativePath,
    pub role: ReleaseAssetRole,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SignerConstraint {
    pub issuer: HttpsUrl,
    pub subject: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WorkflowRef {
    Exact { r#ref: String, commit: FullCommitId },
    Protected { policy_ref: ArtifactRef },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceConstraint {
    pub repository: HttpsUrl,
    pub workflow_path: RelativePath,
    pub workflow_ref: WorkflowRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RevocationRequirement {
    OnlineRequired,
    OfflineSnapshot {
        evidence: ArtifactRef,
        as_of: Timestamp,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TrustSnapshot {
    pub policy_id: OpaqueId,
    pub revision: Revision,
    pub digest: Digest,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub allowed_signers: Vec<SignerConstraint>,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub allowed_sources: Vec<SourceConstraint>,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub roots: Vec<BlobRef>,
    pub revocation: RevocationRequirement,
    pub accepted_verifier: ProfileRef,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReleaseAction {
    ReadInstallations,
    FetchRelease,
    Install,
    Select,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReleaseSubject {
    Release {
        version: ExactVersion,
        target: NativeTarget,
    },
    Installation {
        installation_id: OpaqueId,
    },
    Catalog {
        catalog_id: OpaqueId,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleaseGrantView {
    pub actor: OpaqueId,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))]
    pub actions: Vec<ReleaseAction>,
    pub subject_digest: Digest,
    pub allowed_roots: Vec<AbsolutePath>,
    pub policy_ref: ArtifactRef,
    pub policy_revision: Revision,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub valid_until: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum VerificationCheckCode {
    ManifestDigest,
    ProductVersion,
    Target,
    SignerIssuer,
    ProvenanceSubject,
    SourceWorkflow,
    ArchiveDigest,
    InstallerCompatibility,
    NativeConformance,
    Revocation,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VerificationCheck {
    pub code: VerificationCheckCode,
    pub status: VerificationStatus,
    pub evidence_refs: Vec<ArtifactRef>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum VerificationStatus {
    Satisfied,
    Unsatisfied,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum VerificationFreshness {
    CurrentOnline,
    OfflineAsOf { timestamp: Timestamp },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("allOf" = [{
    "properties":{"checks":{"items":{"properties":{"status":{"const":"satisfied"}}},"minItems":10,"maxItems":10,"allOf":[
        {"contains":{"properties":{"code":{"const":"manifest_digest"}}}},
        {"contains":{"properties":{"code":{"const":"product_version"}}}},
        {"contains":{"properties":{"code":{"const":"target"}}}},
        {"contains":{"properties":{"code":{"const":"signer_issuer"}}}},
        {"contains":{"properties":{"code":{"const":"provenance_subject"}}}},
        {"contains":{"properties":{"code":{"const":"source_workflow"}}}},
        {"contains":{"properties":{"code":{"const":"archive_digest"}}}},
        {"contains":{"properties":{"code":{"const":"installer_compatibility"}}}},
        {"contains":{"properties":{"code":{"const":"native_conformance"}}}},
        {"contains":{"properties":{"code":{"const":"revocation"}}}}
    ]}}
}])))]
pub struct VerifiedReleaseSummary {
    pub manifest_ref: ArtifactRef,
    pub version: ExactVersion,
    pub target: NativeTarget,
    pub archive: BlobRef,
    pub executable: BlobRef,
    pub installer_digest: Digest,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub checks: Vec<VerificationCheck>,
    pub trust_revision: Revision,
    pub verified_at: Timestamp,
    pub freshness: VerificationFreshness,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReleaseErrorCode {
    UnsupportedProfile,
    InvalidInput,
    TrustDenied,
    IntegrityMismatch,
    SourceMismatch,
    IdentityConflict,
    RevisionConflict,
    OwnershipConflict,
    DependencyUnavailable,
    InvalidArchive,
    BudgetExceeded,
    PublishFailed,
    SelectionFailed,
    Internal,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReleasePhase {
    Parse,
    Acquire,
    Verify,
    Stage,
    Publish,
    Catalog,
    Activate,
    Render,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReleaseRetryClass {
    Never,
    SameRequest,
    ReconcileFirst,
    AfterInput,
    AfterDependency,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleaseError {
    pub code: ReleaseErrorCode,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub diagnostics: Vec<CommandDiagnostic>,
    pub retry: ReleaseRetryClass,
    pub phase: ReleasePhase,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Activation {
    None,
    IfAbsent,
    Exact { expected: Revision },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InstallationRecord {
    pub installation_id: OpaqueId,
    pub version: ExactVersion,
    pub target: NativeTarget,
    pub release_manifest_ref: ReleaseManifestIdentity,
    pub release_manifest_path: AbsolutePath,
    pub archive_digest: Digest,
    pub executable_digest: Digest,
    pub executable_path: AbsolutePath,
    pub install_root: AbsolutePath,
    pub owner_receipt: ArtifactRef,
    pub verifier_profile: ProfileRef,
    pub verified_at: Timestamp,
    pub revision: Revision,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SelectionRecord {
    pub selection_name: String,
    pub installation_id: OpaqueId,
    pub release_manifest_ref: ReleaseManifestIdentity,
    pub executable_digest: Digest,
    pub entry_path: AbsolutePath,
    pub revision: Revision,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InstallProgress {
    Acquired,
    Verified,
    Staged,
    Published,
    Catalogued,
    ActivationPending,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InstallationState {
    NotCreated,
    Created {
        installation: Box<InstallationRecord>,
    },
    Unknown {
        request_id: OpaqueId,
        last_phase: InstallProgress,
        evidence_refs: Vec<ArtifactRef>,
        reconcile_key: String,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ActivationState {
    NotRequested,
    Activated {
        selection: SelectionRecord,
    },
    AlreadySelected {
        selection: SelectionRecord,
    },
    Rejected {
        error: ReleaseError,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        current: Option<SelectionRecord>,
    },
    Unknown {
        operation_id: OpaqueId,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        previous: Option<SelectionRecord>,
        evidence_refs: Vec<ArtifactRef>,
        reconcile_key: String,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("allOf" = [{
    "if":{"properties":{"installation":{"properties":{"type":{"const":"not_created"}},"required":["type"]}}},
    "then":{"not":{"properties":{"activation":{"properties":{"type":{"enum":["activated","already_selected"]}},"required":["type"]}}}}
}])))]
pub struct InstallOutcome {
    pub installation: InstallationState,
    pub activation: ActivationState,
    pub replayed: bool,
    pub request_id: OpaqueId,
    pub staging_evidence: Vec<ArtifactRef>,
    pub errors: Vec<ReleaseError>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ActivateOutcome {
    Committed {
        selection: SelectionRecord,
    },
    Unchanged {
        selection: SelectionRecord,
    },
    Rejected {
        error: ReleaseError,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        current: Option<SelectionRecord>,
    },
    Unknown {
        operation_id: OpaqueId,
        evidence_refs: Vec<ArtifactRef>,
        reconcile_key: String,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PinState {
    Pending,
    Active,
    Held,
    Released,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PinOwnerKind {
    ProjectLock,
    Run,
    Worker,
    Support,
    Recovery,
    UserHold,
    Selection,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PinSummary {
    pub id: OpaqueId,
    pub state: PinState,
    pub owner_kind: PinOwnerKind,
    pub revision: Revision,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum GcState {
    Eligible,
    Pinned,
    Tombstoned,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RetentionView {
    pub installation_id: OpaqueId,
    pub pins: Vec<PinSummary>,
    pub gc_state: GcState,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogScope {
    pub catalog_id: OpaqueId,
    pub host_id: OpaqueId,
    pub root: AbsolutePath,
    pub unknown_external_roots: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InstallationList {
    pub installations: Vec<InstallationRecord>,
    pub selection: Nullable<SelectionRecord>,
    pub retention: Vec<RetentionView>,
    pub observed_at: Timestamp,
    pub catalog_revision: Revision,
    pub scope: CatalogScope,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExactReleaseLocation {
    pub version: ExactVersion,
    pub manifest_url: HttpsUrl,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub evidence_urls: Vec<HttpsUrl>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ArtifactSignature {
    pub subject: Digest,
    pub bundle: BlobRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ArtifactProvenance {
    pub subject: Digest,
    pub predicate_schema: SchemaRef,
    pub statement: BlobRef,
    pub signature_bundle: BlobRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SignedArtifactEvidence {
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub signatures: Vec<ArtifactSignature>,
    pub provenance: Vec<ArtifactProvenance>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PredicateRequirement {
    pub schema: SchemaRef,
    pub policy_ref: ArtifactRef,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FixedVerificationCheckCode {
    Schema,
    SubjectDigest,
    Signature,
    SignerIssuer,
    SourceWorkflow,
    Predicate,
    Revocation,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FixedVerificationCheck {
    pub code: FixedVerificationCheckCode,
    pub status: VerificationStatus,
    pub evidence_refs: Vec<ArtifactRef>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FixedVerificationSummary {
    pub subject: ArtifactRef,
    pub schema: SchemaRef,
    pub trust_revision: Revision,
    pub verifier_profile: ProfileRef,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub checks: Vec<FixedVerificationCheck>,
    pub verified_at: Timestamp,
    pub freshness: VerificationFreshness,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MaterializedMember {
    pub path: RelativePath,
    pub blob: BlobRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MaterializedInstallation {
    pub published_path: AbsolutePath,
    pub manifest_ref: ArtifactRef,
    pub executable_digest: Digest,
    pub members: Vec<MaterializedMember>,
    pub durability_evidence: ArtifactRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MaterializeOutcome {
    Published {
        value: MaterializedInstallation,
    },
    Reused {
        value: MaterializedInstallation,
    },
    Rejected {
        error: ReleaseError,
    },
    Unknown {
        operation_id: OpaqueId,
        last_phase: MaterializePhase,
        evidence_refs: Vec<ArtifactRef>,
        reconcile_key: String,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MaterializePhase {
    Stage,
    Publish,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CliPlatformPin {
    pub target: NativeTarget,
    pub archive_digest: Digest,
    pub executable_digest: Digest,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CliPin {
    pub version: ExactVersion,
    pub release_manifest_ref: ReleaseManifestIdentity,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub platforms: Vec<CliPlatformPin>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RuntimePinIntentKind {
    #[serde(rename = "migra.runtime_pin_intent")]
    RuntimePinIntent,
}

/// Immutable intent shared by the worktree file CAS and project catalog CAS.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RuntimePinIntent {
    pub kind: RuntimePinIntentKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub format_revision: u32,
    pub project_id: OpaqueId,
    pub worktree_id: OpaqueId,
    pub request_id: OpaqueId,
    pub meaning_digest: Digest,
    pub original_lock: crate::storage::ProjectRecord,
    pub replacement: ArtifactRef,
    pub source_revision: Revision,
    pub prepared_at: crate::domain::Timestamp,
    pub runtime: crate::storage::RuntimeRequirement,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RuntimeVersionData {
    pub version: ExactVersion,
    pub target: NativeTarget,
    pub release_manifest_ref: ReleaseManifestIdentity,
    pub executable_digest: Digest,
    pub reader_profiles: Vec<ProfileRef>,
    pub writer_profiles: Vec<ProfileRef>,
    pub control_profiles: Vec<ProfileRef>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CliPinAssessment {
    pub required: CliPin,
    pub actual: RuntimeVersionData,
    pub status: ConditionStatus,
    pub candidates: Vec<InstallationRecord>,
    pub evidence_refs: Vec<ArtifactRef>,
    pub catalog_scope: Nullable<CatalogScope>,
}

/// Limits are injected by the trusted host; source documents cannot enlarge them.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleaseBudget {
    pub max_download_bytes: UInt64Decimal,
    pub max_extracted_bytes: UInt64Decimal,
    pub max_members: UInt64Decimal,
    pub max_depth: u32,
    pub deadline_ms: UInt64Decimal,
}

/// Releaseway prepares/publishes exact identities; no runtime version selector.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReleasePublicationBinding {
    pub version: ExactVersion,
    pub source_commit: FullCommitId,
    pub tag: String,
    pub assets: Vec<BlobRef>,
    pub releaseway_action_commit: FullCommitId,
    pub prerelease: bool,
    pub make_latest: bool,
}

/// A quick-install script is bound to one release; the alias is a publication name.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BootstrapBinding {
    pub version: ExactVersion,
    pub release_manifest_ref: ReleaseManifestIdentity,
    pub script: BlobRef,
    pub installers: Vec<BootstrapInstaller>,
    pub verifier_profile: ProfileRef,
    pub trust_policy_revision: Revision,
    pub activation: Activation,
    pub output_passthrough: BootstrapOutputContract,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BootstrapOutputContract {
    pub progress_stream: BootstrapProgressStream,
    pub native_stdout: NativeStdoutPolicy,
    #[cfg_attr(feature = "schema", schemars(extend("const" = true)))]
    pub preserve_native_exit: bool,
    pub pre_native_envelope: PreNativeEnvelopePolicy,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BootstrapProgressStream {
    Stderr,
}
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum NativeStdoutPolicy {
    ExactPassthrough,
}
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PreNativeEnvelopePolicy {
    Forbidden,
}
