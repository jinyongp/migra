//! Native installer and offline selector interfaces, without an executable.
#![forbid(unsafe_code)]

use migra_contracts::installer::{InstallerEnvelope, InstallerRequest};
use migra_contracts::release::{AbsolutePath, ReleaseError};
use migra_contracts::{ArtifactRef, CommandDiagnostic, Digest, OpaqueId, Revision};
use migra_platform::{InheritedIo, PlatformTypes};
use migra_release::{ReleaseFuture, ReleaseService};
use std::ffi::OsString;

pub struct InstallerInputError {
    pub diagnostics: Vec<CommandDiagnostic>,
    pub suggested_commands: Vec<Vec<String>>,
}

pub struct InstallerInvocationOptions {
    pub output: InstallerOutput,
    pub api_version: u32,
    pub no_input: bool,
    pub quiet: bool,
    pub color: InstallerColor,
}
pub enum InstallerOutput {
    Text,
    Json,
}
pub enum InstallerColor {
    Auto,
    Always,
    Never,
}
pub struct ParsedInstallerRequest {
    pub request: InstallerRequest,
    pub options: InstallerInvocationOptions,
}

pub struct InstallerOutputSink<P: PlatformTypes> {
    pub stdout: P::Io,
    pub stderr: P::Io,
}
pub struct InstallerRenderError {
    pub code: InstallerRenderErrorCode,
    pub result_receipt: Option<ArtifactRef>,
    pub diagnostics: Vec<CommandDiagnostic>,
}
pub enum InstallerRenderErrorCode {
    BrokenPipe,
    Encoding,
    WriteFailed,
}

/// Parsing precedes service composition. Rendering a receipt never redispatches it.
pub trait InstallerFrontend<P: PlatformTypes, R: ReleaseService<P>> {
    fn parse(
        &self,
        argv: &[OsString],
        cwd: AbsolutePath,
    ) -> Result<ParsedInstallerRequest, InstallerInputError>;
    fn dispatch<'a>(
        &'a self,
        request: InstallerRequest,
        release: &'a R,
    ) -> ReleaseFuture<'a, InstallerEnvelope>;
    fn render(
        &self,
        result: InstallerEnvelope,
        output: InstallerOutputSink<P>,
        options: InstallerInvocationOptions,
        context: &migra_contracts::text::TextPresentationContext,
    ) -> Result<u32, InstallerRenderError>;
}

pub struct SelectorRequest<P: PlatformTypes> {
    pub catalog_root: P::Root,
    pub entry: AbsolutePath,
    pub argv: Vec<OsString>,
    pub stdin: InheritedIo<P::NativeHandle>,
    pub stdout: InheritedIo<P::NativeHandle>,
    pub stderr: InheritedIo<P::NativeHandle>,
}

#[must_use]
pub enum SelectorOutcome<P: PlatformTypes> {
    Spawned {
        installation_id: OpaqueId,
        selection_revision: Revision,
        executable_digest: Digest,
        process: P::Child,
    },
    Rejected {
        error: ReleaseError,
    },
    Unknown {
        operation_id: OpaqueId,
        evidence_refs: Vec<ArtifactRef>,
    },
}

/// Reads the explicit runtime catalog; never searches a project or changes selection.
/// Exact opened bytes must survive deletion/replacement races until launch.
pub trait Selector<P: PlatformTypes> {
    fn launch(&self, request: SelectorRequest<P>) -> SelectorOutcome<P>;
}

#[derive(Debug, Eq, PartialEq)]
pub enum InstallerConformanceRequirement {
    ParseBeforeProviderInitialization,
    ExactVersionOrOfflineBundleExactlyOne,
    HostTargetCannotBeOverridden,
    ActivationFalseRejectsExpectedRevision,
    FirstSelectionRequiresObservedAbsence,
    ExistingSelectionRequiresExactCas,
    ActivateRequiresInstallationIdentityAndRevision,
    NoImplicitPathOrProfileMutation,
    InstalledAndSelectedAreIndependent,
    NativeJsonEnvelopeOnceOnStdout,
    ProgressOnStderr,
    ParserFailureHasNoEffects,
    RenderFailurePreservesReceipt,
    InstallerDoesNotDependOnAppStorePgOrAuthoring,
    NoAutomaticStoreMigration,
    SelectorCatalogReadOnly,
    SelectorDoesNotMintDurableRuntimePin,
    StartedCliPinsOriginalRuntimeBeforeEffects,
    NoFallbackAfterTrustRejection,
    ExactHandleLaunchRequired,
    UnknownLaunchPreservedNoAutomaticRetry,
}

pub const REQUIRED_INSTALLER_CONFORMANCE: &[InstallerConformanceRequirement] = &[
    InstallerConformanceRequirement::ParseBeforeProviderInitialization,
    InstallerConformanceRequirement::ExactVersionOrOfflineBundleExactlyOne,
    InstallerConformanceRequirement::HostTargetCannotBeOverridden,
    InstallerConformanceRequirement::ActivationFalseRejectsExpectedRevision,
    InstallerConformanceRequirement::FirstSelectionRequiresObservedAbsence,
    InstallerConformanceRequirement::ExistingSelectionRequiresExactCas,
    InstallerConformanceRequirement::ActivateRequiresInstallationIdentityAndRevision,
    InstallerConformanceRequirement::NoImplicitPathOrProfileMutation,
    InstallerConformanceRequirement::InstalledAndSelectedAreIndependent,
    InstallerConformanceRequirement::NativeJsonEnvelopeOnceOnStdout,
    InstallerConformanceRequirement::ProgressOnStderr,
    InstallerConformanceRequirement::ParserFailureHasNoEffects,
    InstallerConformanceRequirement::RenderFailurePreservesReceipt,
    InstallerConformanceRequirement::InstallerDoesNotDependOnAppStorePgOrAuthoring,
    InstallerConformanceRequirement::NoAutomaticStoreMigration,
    InstallerConformanceRequirement::SelectorCatalogReadOnly,
    InstallerConformanceRequirement::SelectorDoesNotMintDurableRuntimePin,
    InstallerConformanceRequirement::StartedCliPinsOriginalRuntimeBeforeEffects,
    InstallerConformanceRequirement::NoFallbackAfterTrustRejection,
    InstallerConformanceRequirement::ExactHandleLaunchRequired,
    InstallerConformanceRequirement::UnknownLaunchPreservedNoAutomaticRetry,
];
