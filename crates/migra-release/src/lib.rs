//! Release trust, verification and installation boundaries.
#![forbid(unsafe_code)]

mod archive;
#[cfg(target_os = "linux")]
mod cached_policy;
#[cfg(target_os = "linux")]
mod native_cache;
#[cfg(all(target_os = "linux", feature = "native-install"))]
pub mod native_installation;
#[cfg(target_os = "linux")]
mod native_materialization;
mod release_admission;
mod release_assets;
mod release_authenticity;
mod release_selection;
mod runtime;
mod signed_release;
#[cfg(unix)]
mod unix_bundle;

pub use archive::{ArchiveError, unpack_ustar};
#[cfg(target_os = "linux")]
pub use cached_policy::{
    CachedReleaseError, LocalReleaseSource, verify_bootstrap_release, verify_cached_release,
    verify_release_for_install,
};
#[cfg(target_os = "linux")]
pub use native_cache::retain_verified_bundle;
#[cfg(target_os = "linux")]
pub use native_materialization::{
    NativeInstallRequest, NativeMaterialization, NativeMaterializationError,
    materialize_native_release,
};
pub use release_admission::{NativeReleaseTrust, OfflineReleaseError, OfflineReleaseVerifier};
pub use release_assets::ReleaseAssetError;
pub use release_authenticity::{ReleaseAuthenticityError, SlsaBuildExpectation};
pub use release_selection::{ReleaseSelection, ReleaseSelectionError};
#[cfg(target_os = "linux")]
pub use runtime::AdmittedCliRuntime;
pub use runtime::{PreparedRuntimePin, RuntimePinError, RuntimeReleaseIdentity};
pub use signed_release::{OfflineSigningTrust, SignedReleaseError, offline_verifier_profile};
#[cfg(unix)]
pub use unix_bundle::{OfflineBundleError, bundle_version};

use migra_contracts::release::*;
use migra_contracts::{ArtifactRef, BlobRef, Digest, OpaqueId, Revision, SchemaRef};
use migra_core::{
    ActorId, Budget, ExpectedRevision, InvocationId, OperationId, RequestId, ScalarSemantics,
};
use migra_platform::PlatformTypes;
use std::{future::Future, pin::Pin, time::Instant};

pub type ReleaseFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Explicit injected providers; offline callers omit locator and transport.
pub struct ReleaseProviders<F, C, L, T, A> {
    pub filesystem: F,
    pub catalog: C,
    pub locator: Option<L>,
    pub transport: Option<T>,
    pub trust: A,
}

pub struct ReleaseContext {
    pub correlation_id: InvocationId,
    pub deadline: Option<Instant>,
    pub budget: Budget,
}

impl ReleaseContext {
    /// Fixed interactive package limits. The installer never derives its
    /// allocation limits from metadata supplied by an untrusted package.
    pub fn installation(
        invocation: &OpaqueId,
    ) -> Result<Self, migra_contracts::codec::CodecFailure> {
        let correlation_id = migra_contracts::raw_core::identity(invocation)?;
        let limits = [
            ("release.asset_bytes", 512 * 1024 * 1024),
            ("release.asset_count", 128),
        ]
        .into_iter()
        .map(|(name, value)| {
            migra_core::StandardScalars
                .name(name.into())
                .map(|name| (name, value))
        })
        .collect::<Result<_, _>>()
        .map_err(|_| migra_contracts::commands::CodecErrorCode::InvalidValue)?;
        Ok(Self {
            correlation_id,
            deadline: None,
            budget: Budget { limits },
        })
    }
}

pub struct ReleasePermissionQuery {
    pub context: ReleaseContext,
    pub actor: ActorId,
    pub actions: Vec<ReleaseAction>,
    pub subject: ReleaseSubject,
    pub roots: Vec<AbsolutePath>,
}

/// Non-forgeable, owned and deliberately neither Clone nor Serialize.
/// Releasing it never rolls back an installation or changes a durable pin.
/// ```compile_fail
/// fn duplicate(handle: migra_release::ReleaseAuthorityHandle) { let _ = handle.clone(); }
/// ```
/// ```compile_fail
/// fn persist(handle: migra_release::ReleaseAuthorityHandle) { let _ = serde_json::to_value(handle); }
/// ```
pub struct ReleaseAuthorityHandle {
    _view: ReleaseGrantView,
    _principal_binding: Vec<u8>,
}

#[must_use]
pub enum ReleaseAuthorization {
    Granted {
        view: Box<ReleaseGrantView>,
        handle: Box<ReleaseAuthorityHandle>,
        trust: Box<TrustSnapshot>,
    },
    Denied {
        error: ReleaseError,
    },
}

pub trait ReleaseTrustProvider {
    fn authorize(&self, query: ReleasePermissionQuery) -> ReleaseFuture<'_, ReleaseAuthorization>;
    fn revalidate<'a>(
        &'a self,
        handle: &'a ReleaseAuthorityHandle,
        query: ReleasePermissionQuery,
    ) -> ReleaseFuture<'a, ReleaseAuthorization>;
}

/// Owns an opened, fixed asset, not a path to reopen during a retry.
pub struct FileSnapshot<P: PlatformTypes> {
    pub blob: BlobRef,
    pub read: P::Read,
    pub source_display_path: Option<String>,
}
pub struct AssetSnapshot<P: PlatformTypes> {
    pub blob: BlobRef,
    pub snapshot: FileSnapshot<P>,
}
pub struct InstallerIdentity {
    pub version: ExactVersion,
    pub executable_digest: Digest,
}

pub struct VerifyReleaseRequest<P: PlatformTypes> {
    pub context: ReleaseContext,
    pub manifest: ReleaseManifest,
    pub manifest_ref: ArtifactRef,
    pub evidence: ReleaseEvidence,
    pub available_assets: Vec<AssetSnapshot<P>>,
    pub trust: TrustSnapshot,
    pub requested_version: ExactVersion,
    pub target: NativeTarget,
    pub installer_identity: InstallerIdentity,
}

/// Only the release verifier may mint this capability. It owns the opened inputs.
/// A serialized summary, current directory or repository pin cannot construct it.
/// ```compile_fail
/// fn duplicate<P: migra_platform::PlatformTypes>(token: migra_release::VerifiedReleaseToken<P>) {
///     let _ = token.clone();
/// }
/// ```
pub struct VerifiedReleaseToken<P: PlatformTypes> {
    summary: VerifiedReleaseSummary,
    manifest: ReleaseManifest,
    _assets: Vec<AssetSnapshot<P>>,
    _trust: TrustSnapshot,
    #[cfg(unix)]
    bundle: Option<InstallBundle>,
}

impl<P: PlatformTypes> VerifiedReleaseToken<P> {
    pub fn summary(&self) -> &VerifiedReleaseSummary {
        &self.summary
    }

    pub fn manifest(&self) -> &ReleaseManifest {
        &self.manifest
    }
}

#[must_use]
pub enum VerificationOutcome<P: PlatformTypes> {
    Verified {
        summary: Box<VerifiedReleaseSummary>,
        token: Box<VerifiedReleaseToken<P>>,
    },
    Rejected {
        error: ReleaseError,
        checks: Vec<VerificationCheck>,
    },
    Unavailable {
        error: ReleaseError,
        missing: Vec<BlobRef>,
    },
}

pub enum ReleaseSource<P: PlatformTypes> {
    ExactOnline { version: ExactVersion },
    OfflineBundle { snapshot: FileSnapshot<P> },
}

pub struct InstallRequest<P: PlatformTypes> {
    pub context: ReleaseContext,
    pub request_id: RequestId,
    pub source: ReleaseSource<P>,
    pub target: NativeTarget,
    pub install_root: P::Root,
    pub bin_dir: P::Root,
    pub activation: Activation,
    pub authority: ReleaseAuthorityHandle,
    pub trust: TrustSnapshot,
}

pub struct ActivateRequest<P: PlatformTypes> {
    pub context: ReleaseContext,
    pub request_id: RequestId,
    pub installation_id: OpaqueId,
    pub expected: ExpectedRevision,
    pub bin_dir: P::Root,
    pub authority: ReleaseAuthorityHandle,
    pub trust: TrustSnapshot,
}

pub struct ReleaseLookup {
    pub context: ReleaseContext,
    pub product: ReleaseProduct,
    pub version: ExactVersion,
    pub target: NativeTarget,
}
pub trait ReleaseLocator {
    fn locate_exact(
        &self,
        request: ReleaseLookup,
    ) -> ReleaseFuture<'_, Result<ExactReleaseLocation, ReleaseError>>;
}

pub struct ReleaseFetch<P: PlatformTypes> {
    pub context: ReleaseContext,
    pub url: HttpsUrl,
    pub expected: Option<BlobRef>,
    pub destination: P::Stage,
    pub allowed_origins: Vec<String>,
}
pub trait ReleaseTransport<P: PlatformTypes> {
    fn fetch(
        &self,
        request: ReleaseFetch<P>,
    ) -> ReleaseFuture<'_, Result<FileSnapshot<P>, ReleaseError>>;
}

pub struct FixedArtifactVerificationRequest<P: PlatformTypes> {
    pub context: ReleaseContext,
    pub subject: ArtifactRef,
    pub schema: SchemaRef,
    pub snapshot: FileSnapshot<P>,
    pub evidence: SignedArtifactEvidence,
    pub evidence_assets: Vec<AssetSnapshot<P>>,
    pub trust: TrustSnapshot,
    pub expected_predicates: Vec<PredicateRequirement>,
}
pub struct VerifiedArtifactToken<P: PlatformTypes> {
    _summary: FixedVerificationSummary,
    _snapshot: FileSnapshot<P>,
    _trust: TrustSnapshot,
}

#[must_use]
pub enum FixedArtifactVerificationOutcome<P: PlatformTypes> {
    Verified {
        summary: Box<FixedVerificationSummary>,
        token: Box<VerifiedArtifactToken<P>>,
    },
    Rejected {
        error: ReleaseError,
        checks: Vec<FixedVerificationCheck>,
    },
    Unavailable {
        error: ReleaseError,
        missing: Vec<BlobRef>,
    },
}

pub struct MaterializeRequest<P: PlatformTypes> {
    pub context: ReleaseContext,
    pub operation_id: OperationId,
    pub token: VerifiedReleaseToken<P>,
    pub root: P::Root,
    pub stage: P::Stage,
    pub authority: ReleaseAuthorityHandle,
}

/// Services accept owned capabilities and return explicit partial/unknown states.
/// There is no default implementation, hidden catalog creation or automatic upgrade.
pub trait ReleaseService<P: PlatformTypes> {
    fn verify_release(&self, request: VerifyReleaseRequest<P>) -> VerificationOutcome<P>;
    fn verify_fixed_artifact(
        &self,
        request: FixedArtifactVerificationRequest<P>,
    ) -> FixedArtifactVerificationOutcome<P>;
    fn install(&self, request: InstallRequest<P>) -> ReleaseFuture<'_, InstallOutcome>;
    fn materialize(&self, request: MaterializeRequest<P>) -> ReleaseFuture<'_, MaterializeOutcome>;
    fn activate(&self, request: ActivateRequest<P>) -> ReleaseFuture<'_, ActivateOutcome>;
    fn list(
        &self,
        context: ReleaseContext,
        root: P::Root,
        authority: ReleaseAuthorityHandle,
    ) -> Result<InstallationList, ReleaseError>;
    fn reconcile_install(
        &self,
        context: ReleaseContext,
        request_id: RequestId,
        authority: ReleaseAuthorityHandle,
    ) -> Result<InstallOutcome, ReleaseError>;
}

#[derive(Debug, Eq, PartialEq)]
pub enum ReleaseConformanceRequirement {
    ExactVersionNoMovingAlias,
    SixDeclaredNativeTargetsOnly,
    ManifestHasNoSelfDigest,
    ManifestEvidenceSeparateSubject,
    NoArchiveManifestHashCycle,
    UniqueTargetAssetAndMemberIdentity,
    ArchiveMemberClosure,
    WindowsSelectorRequired,
    RejectArchiveEscapeLinksAndDevices,
    StreamDigestLengthAndExtractionBudget,
    NeverTrustAssetLocation,
    OfflineNoLocatorOrTransport,
    IndependentSignerIssuerSourceWorkflowAndSubject,
    RevocationUnknownNeverVerified,
    OfflineFreshnessIsAsOf,
    BundleCannotWidenTrust,
    GrantBindsPrincipalActionsRootsAndPolicy,
    CurrentGrantAtMaterializePublishAndSelect,
    InstallNeverImpliesSelectAuthority,
    VerificationTokensOwnedAndNotSerializable,
    VerificationDoesNotFetchOrRunCode,
    ImmutableNoReplacePublishAndDirectoryDurability,
    CatalogBeforeInstalled,
    InstallAndActivationAreSeparateEffects,
    SelectionExactCasEvenSameVersion,
    SameRequestSameMeaningReplaysOriginalReceipt,
    LostAcknowledgementPreservesUnknown,
    UnknownRetainsOldNewAndPendingPins,
    ConfirmNewPinBeforeReleasingPrevious,
    NoRunWorkerOrProjectPinRelease,
    UnreadableCatalogIsNotAbsent,
    ExistingCatalogReadOnlyForListAndSelector,
    NoImplicitStoreMigration,
    UnsupportedExactHandleLaunchIsUnsupported,
    SelectorNeverDownloadsOrFindsProject,
    SpawnUnknownNeverAutomaticallyStartsSecondProcess,
    ChildExitIsNotMigrationEvidence,
    PinMismatchDoesNotAutoReexecOrInstall,
    OriginalRunRuntimePrecedesCurrentCheckoutPin,
    BootstrapBoundExactVersionAndInstallerDigest,
    BootstrapStderrAndExactNativeStdout,
    PreNativeFailureHasNoNativeEnvelope,
    ReleasewayPublishesVerifiedBytesOnly,
}

pub const REQUIRED_RELEASE_CONFORMANCE: &[ReleaseConformanceRequirement] = &[
    ReleaseConformanceRequirement::ExactVersionNoMovingAlias,
    ReleaseConformanceRequirement::SixDeclaredNativeTargetsOnly,
    ReleaseConformanceRequirement::ManifestHasNoSelfDigest,
    ReleaseConformanceRequirement::ManifestEvidenceSeparateSubject,
    ReleaseConformanceRequirement::NoArchiveManifestHashCycle,
    ReleaseConformanceRequirement::UniqueTargetAssetAndMemberIdentity,
    ReleaseConformanceRequirement::ArchiveMemberClosure,
    ReleaseConformanceRequirement::WindowsSelectorRequired,
    ReleaseConformanceRequirement::RejectArchiveEscapeLinksAndDevices,
    ReleaseConformanceRequirement::StreamDigestLengthAndExtractionBudget,
    ReleaseConformanceRequirement::NeverTrustAssetLocation,
    ReleaseConformanceRequirement::OfflineNoLocatorOrTransport,
    ReleaseConformanceRequirement::IndependentSignerIssuerSourceWorkflowAndSubject,
    ReleaseConformanceRequirement::RevocationUnknownNeverVerified,
    ReleaseConformanceRequirement::OfflineFreshnessIsAsOf,
    ReleaseConformanceRequirement::BundleCannotWidenTrust,
    ReleaseConformanceRequirement::GrantBindsPrincipalActionsRootsAndPolicy,
    ReleaseConformanceRequirement::CurrentGrantAtMaterializePublishAndSelect,
    ReleaseConformanceRequirement::InstallNeverImpliesSelectAuthority,
    ReleaseConformanceRequirement::VerificationTokensOwnedAndNotSerializable,
    ReleaseConformanceRequirement::VerificationDoesNotFetchOrRunCode,
    ReleaseConformanceRequirement::ImmutableNoReplacePublishAndDirectoryDurability,
    ReleaseConformanceRequirement::CatalogBeforeInstalled,
    ReleaseConformanceRequirement::InstallAndActivationAreSeparateEffects,
    ReleaseConformanceRequirement::SelectionExactCasEvenSameVersion,
    ReleaseConformanceRequirement::SameRequestSameMeaningReplaysOriginalReceipt,
    ReleaseConformanceRequirement::LostAcknowledgementPreservesUnknown,
    ReleaseConformanceRequirement::UnknownRetainsOldNewAndPendingPins,
    ReleaseConformanceRequirement::ConfirmNewPinBeforeReleasingPrevious,
    ReleaseConformanceRequirement::NoRunWorkerOrProjectPinRelease,
    ReleaseConformanceRequirement::UnreadableCatalogIsNotAbsent,
    ReleaseConformanceRequirement::ExistingCatalogReadOnlyForListAndSelector,
    ReleaseConformanceRequirement::NoImplicitStoreMigration,
    ReleaseConformanceRequirement::UnsupportedExactHandleLaunchIsUnsupported,
    ReleaseConformanceRequirement::SelectorNeverDownloadsOrFindsProject,
    ReleaseConformanceRequirement::SpawnUnknownNeverAutomaticallyStartsSecondProcess,
    ReleaseConformanceRequirement::ChildExitIsNotMigrationEvidence,
    ReleaseConformanceRequirement::PinMismatchDoesNotAutoReexecOrInstall,
    ReleaseConformanceRequirement::OriginalRunRuntimePrecedesCurrentCheckoutPin,
    ReleaseConformanceRequirement::BootstrapBoundExactVersionAndInstallerDigest,
    ReleaseConformanceRequirement::BootstrapStderrAndExactNativeStdout,
    ReleaseConformanceRequirement::PreNativeFailureHasNoNativeEnvelope,
    ReleaseConformanceRequirement::ReleasewayPublishesVerifiedBytesOnly,
];

/// Describes a lock/catalog pin transition without pretending they share a transaction.
pub struct CliPinTransition {
    pub request_id: RequestId,
    pub expected_lock_revision: Revision,
    pub previous: CliPin,
    pub proposed: CliPin,
    pub pending_pin: OpaqueId,
    pub manifest: ArtifactRef,
}

#[must_use]
pub enum CliPinTransitionOutcome {
    Committed {
        lock_revision: Revision,
        active_pin: OpaqueId,
    },
    Rejected {
        error: ReleaseError,
        preserved_pins: Vec<PinSummary>,
    },
    Unknown {
        request_id: RequestId,
        operation_id: OperationId,
        old_new_pending_pins: Vec<PinSummary>,
        evidence_refs: Vec<ArtifactRef>,
    },
}
