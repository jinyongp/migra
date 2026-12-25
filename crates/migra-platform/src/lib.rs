#![forbid(unsafe_code)]

pub mod input;
pub mod paths;
#[cfg(any(unix, windows))]
pub mod read_only;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod startup;
#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use unix as local;
#[cfg(windows)]
pub use windows as local;

use serde::{Deserialize, Serialize};

pub struct NativeOperationId(pub Vec<u8>);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "encoding", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativePath {
    Unix { bytes: Vec<u8> },
    Windows { utf16: Vec<u16> },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("anyOf" = [
    {"properties":{"segments":{"items":{"properties":{"encoding":{"const":"unix"},"bytes":{"minItems":1,"items":{"not":{"enum":[0,47]}},"not":{"enum":[[46],[46,46]]}}}}}}},
    {"properties":{"segments":{"items":{"properties":{"encoding":{"const":"windows"},"utf16":{"minItems":1,"items":{"not":{"enum":[0,47,92,58]}},"not":{"enum":[[46],[46,46]]}}}}}}}
])))]
#[serde(deny_unknown_fields)]
pub struct RelativePath {
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub segments: Vec<NativePath>,
}

pub type Sha256Bytes = [u8; 32];

/// One child of a listed source directory, observed without following it.
#[derive(Debug, PartialEq, Eq)]
pub struct ListedEntry {
    pub name: NativePath,
    pub kind: ListedKind,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ListedKind {
    File,
    Directory,
    /// A symbolic link and its raw target, never resolved by the platform.
    Link {
        target: std::ffi::OsString,
    },
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeObjectKey {
    Posix {
        device: u64,
        inode: u64,
        birthtime_ns: Option<u64>,
    },
    Windows {
        volume_serial: u64,
        file_id: [u8; 16],
    },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeFileEvidence {
    pub profile_id: Vec<u8>,
    pub object_key: NativeObjectKey,
    pub managed_generation: Vec<u8>,
    pub marker_relative: RelativePath,
    pub marker_sha256: Sha256Bytes,
    pub content_sha256: Sha256Bytes,
    pub byte_length: u64,
}

pub struct PlatformContext {
    pub operation_id: NativeOperationId,
    pub deadline_monotonic_ns: Option<u64>,
    pub max_read_bytes: u64,
    pub max_write_bytes: u64,
    pub max_entries: u64,
    pub max_processes: u32,
}

pub struct PlatformError {
    pub code: PlatformErrorCode,
    pub phase: PlatformPhase,
    pub os_code: Option<i32>,
    pub operation_id: NativeOperationId,
    pub may_have_mutated: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PlatformErrorCode {
    InvalidPath,
    Missing,
    PermissionDenied,
    AlreadyExists,
    IdentityChanged,
    Unsupported,
    Busy,
    Deadline,
    BudgetExceeded,
    Corrupt,
    Io,
    Internal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformPhase {
    BeforeOpen,
    Opened,
    Staged,
    Synced,
    NameChanged,
    SpawnRequested,
    Ipc,
}

#[must_use]
pub enum FsMutation<T> {
    Applied {
        value: T,
        durability: NativeDurability,
    },
    Unchanged {
        value: T,
        durability: NativeDurability,
    },
    Rejected {
        error: PlatformError,
    },
    Unknown {
        operation_id: NativeOperationId,
        phase: PlatformPhase,
    },
}

#[must_use]
pub enum NativeDurability {
    Confirmed {
        profile_id: Vec<u8>,
    },
    Unknown {
        profile_id: Vec<u8>,
        phase: PlatformPhase,
    },
}

pub struct FsCapabilities {
    pub profile_id: Vec<u8>,
    pub local_filesystem: bool,
    pub no_follow: bool,
    pub no_replace_publish: bool,
    pub file_sync: bool,
    pub directory_sync: bool,
    pub stable_file_identity: bool,
    pub guarded_replace: bool,
    pub handle_bound_launch: bool,
    pub read_only_wal: bool,
    pub evidence: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RelativePathRejection {
    EmptySegment,
    MixedNativeEncoding,
    ForeignOperatingSystemEncoding,
    Rooted,
    DriveQualified,
    Unc,
    CurrentDirectory,
    ParentDirectory,
    Nul,
    SeparatorWithinSegment,
    ReservedName,
    CaseCollision,
    NormalizationCollision,
    AlternateDataStream,
}

pub const REQUIRED_RELATIVE_PATH_REJECTIONS: &[RelativePathRejection] = &[
    RelativePathRejection::EmptySegment,
    RelativePathRejection::MixedNativeEncoding,
    RelativePathRejection::ForeignOperatingSystemEncoding,
    RelativePathRejection::Rooted,
    RelativePathRejection::DriveQualified,
    RelativePathRejection::Unc,
    RelativePathRejection::CurrentDirectory,
    RelativePathRejection::ParentDirectory,
    RelativePathRejection::Nul,
    RelativePathRejection::SeparatorWithinSegment,
    RelativePathRejection::ReservedName,
    RelativePathRejection::CaseCollision,
    RelativePathRejection::NormalizationCollision,
    RelativePathRejection::AlternateDataStream,
];

#[derive(Debug, PartialEq, Eq)]
pub enum NativeConformanceRequirement {
    ZeroBudgetDeniesOperation,
    MonotonicDeadlineNeverPersisted,
    RootRelativeNoFollowOpen,
    CapabilityRequiresObservedProfileEvidence,
    IdentityRequiresIncarnationEvidence,
    MarkerAndContentRevalidatedOnReopen,
    UnsupportedIncarnationFailsClosed,
    StageAppendUsesExactOffset,
    DirectoryStageRequiresRegisteredRegularEntry,
    NoSpecialOrLinkedStageEntries,
    ExecutablePermissionsAreOwnerOnly,
    SyncCoversFilesAndRequiredDirectories,
    PublishRequiresSameFilesystemAtomicNoReplace,
    NamePublicationDoesNotProveDirectorySync,
    GuardExcludesCooperatingWritersOnly,
    ReplaceRechecksExpectedIdentityUnderGuard,
    RemoveRequiresSameManagedIncarnation,
    UnknownDirectoryChildrenBlockRemoval,
    DropDoesNotRollbackKillOrResolveEffects,
    MayHaveMutatedIsNotRetrySafe,
    LaunchBindsExactVerifiedExecutableBytes,
    NoShellOrPathSearch,
    EnvironmentIsExplicitAllowList,
    RejectNulDuplicateEnvironmentAndEncodingMismatch,
    OnlyExplicitHandlesAreInherited,
    SpawnTransfersExecutableCwdAndInheritedHandles,
    PipeCanBeTakenOnlyOnce,
    SpawnAcknowledgementDoesNotProveDurableAcceptance,
    LostSpawnAcknowledgementIsUnknown,
    StopOrExitDoesNotProveExternalEffectCancellation,
    StopTargetsNativeProcessIdentityAndGeneration,
    NativeProcessIsNotSandbox,
    IpcValidatesAclAndNativePeerIdentity,
    IpcNeverTrustsSelfDeclaredPidOrEndpointName,
    ByteStreamsPermitShortReadsAndWrites,
    ZeroReadLimitRejected,
    ChunkOffsetCountsReceivedBytes,
    EofOrPartialFrameDoesNotProveMessageCompletion,
}

pub const REQUIRED_NATIVE_CONFORMANCE: &[NativeConformanceRequirement] = &[
    NativeConformanceRequirement::ZeroBudgetDeniesOperation,
    NativeConformanceRequirement::MonotonicDeadlineNeverPersisted,
    NativeConformanceRequirement::RootRelativeNoFollowOpen,
    NativeConformanceRequirement::CapabilityRequiresObservedProfileEvidence,
    NativeConformanceRequirement::IdentityRequiresIncarnationEvidence,
    NativeConformanceRequirement::MarkerAndContentRevalidatedOnReopen,
    NativeConformanceRequirement::UnsupportedIncarnationFailsClosed,
    NativeConformanceRequirement::StageAppendUsesExactOffset,
    NativeConformanceRequirement::DirectoryStageRequiresRegisteredRegularEntry,
    NativeConformanceRequirement::NoSpecialOrLinkedStageEntries,
    NativeConformanceRequirement::ExecutablePermissionsAreOwnerOnly,
    NativeConformanceRequirement::SyncCoversFilesAndRequiredDirectories,
    NativeConformanceRequirement::PublishRequiresSameFilesystemAtomicNoReplace,
    NativeConformanceRequirement::NamePublicationDoesNotProveDirectorySync,
    NativeConformanceRequirement::GuardExcludesCooperatingWritersOnly,
    NativeConformanceRequirement::ReplaceRechecksExpectedIdentityUnderGuard,
    NativeConformanceRequirement::RemoveRequiresSameManagedIncarnation,
    NativeConformanceRequirement::UnknownDirectoryChildrenBlockRemoval,
    NativeConformanceRequirement::DropDoesNotRollbackKillOrResolveEffects,
    NativeConformanceRequirement::MayHaveMutatedIsNotRetrySafe,
    NativeConformanceRequirement::LaunchBindsExactVerifiedExecutableBytes,
    NativeConformanceRequirement::NoShellOrPathSearch,
    NativeConformanceRequirement::EnvironmentIsExplicitAllowList,
    NativeConformanceRequirement::RejectNulDuplicateEnvironmentAndEncodingMismatch,
    NativeConformanceRequirement::OnlyExplicitHandlesAreInherited,
    NativeConformanceRequirement::SpawnTransfersExecutableCwdAndInheritedHandles,
    NativeConformanceRequirement::PipeCanBeTakenOnlyOnce,
    NativeConformanceRequirement::SpawnAcknowledgementDoesNotProveDurableAcceptance,
    NativeConformanceRequirement::LostSpawnAcknowledgementIsUnknown,
    NativeConformanceRequirement::StopOrExitDoesNotProveExternalEffectCancellation,
    NativeConformanceRequirement::StopTargetsNativeProcessIdentityAndGeneration,
    NativeConformanceRequirement::NativeProcessIsNotSandbox,
    NativeConformanceRequirement::IpcValidatesAclAndNativePeerIdentity,
    NativeConformanceRequirement::IpcNeverTrustsSelfDeclaredPidOrEndpointName,
    NativeConformanceRequirement::ByteStreamsPermitShortReadsAndWrites,
    NativeConformanceRequirement::ZeroReadLimitRejected,
    NativeConformanceRequirement::ChunkOffsetCountsReceivedBytes,
    NativeConformanceRequirement::EofOrPartialFrameDoesNotProveMessageCompletion,
];

pub trait FileIdentity {}
pub trait ChangeToken {}

pub trait PlatformTypes: Sized {
    type Identity: FileIdentity;
    type Change: ChangeToken;
    type Root: RootHandle;
    type Read: ReadHandle<Types = Self>;
    type Stage: StagingHandle<Types = Self>;
    type Guard: RootMutationGuard;
    type Executable: ExecutableHandle;
    type Child: ChildHandle<Types = Self>;
    type NativeHandle: OwnedNativeHandle;
    type Io: IoHandle;
    type Listener: IpcListenerHandle<Types = Self>;
    type Channel: IpcChannelHandle;
}

/// ```compile_fail
/// fn duplicate<H: migra_platform::RootHandle>(handle: H) {
///     let _ = handle.clone();
/// }
/// ```
/// ```compile_fail
/// fn persist<H: migra_platform::RootHandle>(handle: H) {
///     let _ = serde_json::to_value(handle);
/// }
/// ```
pub trait RootHandle: Sized {}
pub trait RootMutationGuard: Sized {}
pub trait ExecutableHandle: Sized {}
pub trait OwnedNativeHandle: Sized {}

pub struct RootOpen {
    pub path: NativePath,
    pub mode: RootMode,
    pub ctx: PlatformContext,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RootMode {
    ExistingReadOnly,
    ExistingReadWrite,
    CreatePrivateIfAbsent,
}

pub struct ReadOpen<I: FileIdentity> {
    pub relative: RelativePath,
    pub expected_identity: Option<I>,
    pub max_bytes: u64,
    pub ctx: PlatformContext,
}

pub struct FileObservation<T: PlatformTypes> {
    pub identity: T::Identity,
    pub change: T::Change,
    pub byte_length: u64,
    pub regular_file: bool,
}

pub struct NativeReadRange {
    pub offset: u64,
    pub max_bytes: u64,
}

pub struct NativeChunk {
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub end: bool,
}

pub struct StageCreate {
    pub kind: StageKind,
    pub ctx: PlatformContext,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StageKind {
    RegularFile,
    Directory,
}

pub struct StageEntry {
    pub relative: RelativePath,
    pub kind: StageKind,
    pub private_executable: bool,
}

pub struct PublishedEntry<I: FileIdentity> {
    pub relative: RelativePath,
    pub identity: I,
    pub kind: StageKind,
}

pub trait ReadHandle: Sized {
    type Types: PlatformTypes<Read = Self>;

    fn observe(&self) -> Result<FileObservation<Self::Types>, PlatformError>;
    fn capture_evidence(
        &self,
        managed_generation: Vec<u8>,
        marker: &Self,
        marker_relative: RelativePath,
        expected_sha256: Sha256Bytes,
    ) -> Result<NativeFileEvidence, PlatformError>;
    fn read(&mut self, range: NativeReadRange) -> Result<NativeChunk, PlatformError>;
    fn close(self) -> Result<(), PlatformError>;
}

pub trait StagingHandle: Sized {
    type Types: PlatformTypes<Stage = Self>;

    fn create_entry(&mut self, entry: StageEntry) -> Result<(), PlatformError>;
    fn write(
        &mut self,
        relative: Option<RelativePath>,
        offset: u64,
        bytes: &[u8],
    ) -> Result<u64, PlatformError>;
    fn sync(&mut self) -> Result<NativeDurability, PlatformError>;
    fn observe(
        &self,
        relative: Option<RelativePath>,
    ) -> Result<FileObservation<Self::Types>, PlatformError>;
}

pub trait FsPlatform {
    type Types: PlatformTypes;

    fn probe(
        &self,
        root: &<Self::Types as PlatformTypes>::Root,
    ) -> Result<FsCapabilities, PlatformError>;
    fn open_root(
        &self,
        request: RootOpen,
    ) -> Result<<Self::Types as PlatformTypes>::Root, PlatformError>;
    fn open_read(
        &self,
        root: &<Self::Types as PlatformTypes>::Root,
        request: ReadOpen<<Self::Types as PlatformTypes>::Identity>,
    ) -> Result<<Self::Types as PlatformTypes>::Read, PlatformError>;
    fn create_stage(
        &self,
        root: &<Self::Types as PlatformTypes>::Root,
        request: StageCreate,
    ) -> Result<<Self::Types as PlatformTypes>::Stage, PlatformError>;
    fn publish_no_replace(
        &self,
        root: &<Self::Types as PlatformTypes>::Root,
        stage: <Self::Types as PlatformTypes>::Stage,
        relative: RelativePath,
        operation_id: NativeOperationId,
    ) -> FsMutation<PublishedEntry<<Self::Types as PlatformTypes>::Identity>>;
    fn acquire_mutation_guard(
        &self,
        root: &<Self::Types as PlatformTypes>::Root,
        ctx: PlatformContext,
    ) -> Result<<Self::Types as PlatformTypes>::Guard, PlatformError>;
    fn replace_under_guard(
        &self,
        root: &<Self::Types as PlatformTypes>::Root,
        guard: &mut <Self::Types as PlatformTypes>::Guard,
        stage: <Self::Types as PlatformTypes>::Stage,
        relative: RelativePath,
        expected: <Self::Types as PlatformTypes>::Identity,
        operation_id: NativeOperationId,
    ) -> FsMutation<PublishedEntry<<Self::Types as PlatformTypes>::Identity>>;
    fn remove_if_identity(
        &self,
        root: &<Self::Types as PlatformTypes>::Root,
        relative: RelativePath,
        expected: <Self::Types as PlatformTypes>::Identity,
        ctx: PlatformContext,
    ) -> FsMutation<()>;
    fn observe_entry(
        &self,
        root: &<Self::Types as PlatformTypes>::Root,
        relative: RelativePath,
        ctx: PlatformContext,
    ) -> Result<Option<PublishedEntry<<Self::Types as PlatformTypes>::Identity>>, PlatformError>;
    fn reopen_evidenced(
        &self,
        root: &<Self::Types as PlatformTypes>::Root,
        relative: RelativePath,
        evidence: NativeFileEvidence,
        ctx: PlatformContext,
    ) -> Result<<Self::Types as PlatformTypes>::Read, PlatformError>;
    fn close_root(&self, root: <Self::Types as PlatformTypes>::Root) -> Result<(), PlatformError>;
}

pub struct ExecutableOpen {
    pub relative: RelativePath,
    pub expected_sha256: Sha256Bytes,
    pub expected_length: u64,
    pub ctx: PlatformContext,
}

pub struct EnvironmentEntry {
    pub name: NativePath,
    pub value: NativePath,
}

pub enum InheritedIo<H: OwnedNativeHandle> {
    Null,
    Pipe,
    ExplicitHandle { handle: H },
}

pub struct SpawnRequest<T: PlatformTypes> {
    pub executable: T::Executable,
    pub argv: Vec<NativePath>,
    pub cwd: T::Root,
    pub environment: Vec<EnvironmentEntry>,
    pub stdin: InheritedIo<T::NativeHandle>,
    pub stdout: InheritedIo<T::NativeHandle>,
    pub stderr: InheritedIo<T::NativeHandle>,
    pub inherited_handles: Vec<T::NativeHandle>,
    pub ctx: PlatformContext,
}

#[must_use]
pub enum SpawnResult<C> {
    Spawned {
        child: C,
        observation: ProcessObservation,
    },
    Rejected {
        error: PlatformError,
    },
    Unknown {
        operation_id: NativeOperationId,
    },
}

pub struct ProcessObservation {
    pub process_identity: Vec<u8>,
    pub started_monotonic_ns: u64,
    pub executable_sha256: Sha256Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitResult {
    Exited { code: i32 },
    Signaled { signal: i32 },
    StillRunning,
    Unknown,
}

pub struct StopRequest {
    pub kind: StopKind,
    pub ctx: PlatformContext,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StopKind {
    Interrupt,
    Terminate,
    Kill,
}

#[must_use]
pub enum StopResult {
    Requested,
    AlreadyExited { status: WaitResult },
    Rejected { error: PlatformError },
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PipeName {
    Stdin,
    Stdout,
    Stderr,
}

pub trait ProcessPlatform {
    type Types: PlatformTypes;

    fn open_executable(
        &self,
        root: &<Self::Types as PlatformTypes>::Root,
        request: ExecutableOpen,
    ) -> Result<<Self::Types as PlatformTypes>::Executable, PlatformError>;
    fn spawn(
        &self,
        request: SpawnRequest<Self::Types>,
    ) -> SpawnResult<<Self::Types as PlatformTypes>::Child>;
}

/// ```compile_fail
/// fn closed<C: migra_platform::ChildHandle>(child: C) {
///     let _ = child.close();
///     let _ = child.observe();
/// }
/// ```
pub trait ChildHandle: Sized {
    type Types: PlatformTypes<Child = Self>;

    fn observe(&self) -> Result<WaitResult, PlatformError>;
    fn wait(&mut self, ctx: PlatformContext) -> Result<WaitResult, PlatformError>;
    fn request_stop(&mut self, request: StopRequest) -> StopResult;
    fn take_pipe(
        &mut self,
        stream: PipeName,
    ) -> Result<<Self::Types as PlatformTypes>::Io, PlatformError>;
    fn close(self) -> Result<(), PlatformError>;
}

pub trait IoHandle: Sized {
    fn read(&mut self, max_bytes: u64, ctx: PlatformContext) -> Result<NativeChunk, PlatformError>;
    fn write(&mut self, bytes: &[u8], ctx: PlatformContext) -> Result<u64, PlatformError>;
    fn close(self) -> Result<(), PlatformError>;
}

pub struct IpcAddress<R: RootHandle> {
    pub root: R,
    pub name: NativePath,
}

pub struct PeerConstraint {
    pub owner_identity: Vec<u8>,
    pub allowed_process_identity: Option<Vec<u8>>,
}

pub struct PeerObservation {
    pub owner_identity: Vec<u8>,
    pub process_identity: Option<Vec<u8>>,
    pub mechanism: PeerMechanism,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PeerMechanism {
    UnixPeerCredentials,
    WindowsNamedPipeIdentity,
}

pub struct IpcListen<R: RootHandle> {
    pub address: IpcAddress<R>,
    pub peer: PeerConstraint,
    pub ctx: PlatformContext,
}

pub struct IpcConnect<R: RootHandle> {
    pub address: IpcAddress<R>,
    pub peer: PeerConstraint,
    pub ctx: PlatformContext,
}

pub trait IpcPlatform {
    type Types: PlatformTypes;

    fn listen(
        &self,
        request: IpcListen<<Self::Types as PlatformTypes>::Root>,
    ) -> Result<<Self::Types as PlatformTypes>::Listener, PlatformError>;
    fn connect(
        &self,
        request: IpcConnect<<Self::Types as PlatformTypes>::Root>,
    ) -> Result<<Self::Types as PlatformTypes>::Channel, PlatformError>;
}

pub trait IpcListenerHandle: Sized {
    type Types: PlatformTypes<Listener = Self>;

    fn accept(
        &mut self,
        ctx: PlatformContext,
    ) -> Result<<Self::Types as PlatformTypes>::Channel, PlatformError>;
    fn close(self) -> Result<(), PlatformError>;
}

pub trait IpcChannelHandle: Sized {
    fn peer(&self) -> PeerObservation;
    fn read(&mut self, max_bytes: u64, ctx: PlatformContext) -> Result<NativeChunk, PlatformError>;
    fn write(&mut self, bytes: &[u8], ctx: PlatformContext) -> Result<u64, PlatformError>;
    fn close(self) -> Result<(), PlatformError>;
}
