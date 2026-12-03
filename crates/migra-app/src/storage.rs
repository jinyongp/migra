//! App-owned storage ports. Only signatures and owned request/result carriers.
use crate::foundation::{CallContext, MutationOutcome, PortError, PortFuture};
use crate::planning::ProjectRequestRecord;
pub use migra_contracts::storage::SourcePath;
use migra_contracts::storage::{
    self as wire, ArchiveFetched, ArchiveHold, ArchiveProfileRef, ArchiveReceipt, ArchiveSubject,
    ArchiveVerification, ArtifactPublication, BlobPublish, CapturedSourceSnapshot,
    ExplicitOutputReport, PinOwner, PinRecord, PinState, ProjectBatchResult, ProjectNameLookup,
    ProjectReadCondition, ProjectRecord, ProjectRecordFilter, ProjectRecordKey, ProjectRecordPage,
    ProjectUniqueSelector, PruneCandidate, PruneDecision, PruneProposal, PruneResult,
    ResourceSubject, SourceEntryRequest, SourceFileWrite, SourceWriteReport, StagingDisposition,
    StoredClosure,
};
pub use migra_core::{ArchiveHoldId, CursorId, OutputRootId, PinId, PruneId, SourceRootId};
use migra_core::{
    ArtifactRef, BlobRef, ExpectedRevision, OperationId, ProjectId, RequestId, Revision, SchemaRef,
    WorktreeId,
};

pub struct SourceSnapshotRequest {
    pub operation_id: OperationId,
    pub project_id: ProjectId,
    pub worktree_id: WorktreeId,
    pub root_locator: SourceRootId,
    pub entries: Vec<SourceEntryRequest>,
    pub ctx: CallContext,
}
pub trait SourceSnapshotPort: Send + Sync {
    fn capture(
        &self,
        request: SourceSnapshotRequest,
    ) -> PortFuture<'_, MutationOutcome<CapturedSourceSnapshot>>;
    fn read(
        &self,
        snapshot: ArtifactRef,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<CapturedSourceSnapshot, PortError>>;
}
pub struct SourceViewCondition {
    pub project_id: ProjectId,
    pub key: ProjectRecordKey,
    pub expected: ExpectedRevision,
}
pub struct SourceWriteRequest {
    pub operation_id: OperationId,
    pub root_locator: SourceRootId,
    pub files: Vec<SourceFileWrite>,
    pub view: Option<SourceViewCondition>,
    pub runtime_pin_ids: Vec<PinId>,
    pub ctx: CallContext,
}
pub trait SourceWritePort: Send + Sync {
    /// A committed report can contain known per-file failures/skips; callers
    /// inspect every item rather than treating report persistence as all-written.
    /// Uncertain native effects keep the root unresolved with partial observations.
    fn compare_write(
        &self,
        request: SourceWriteRequest,
    ) -> PortFuture<'_, MutationOutcome<SourceWriteReport>>;
    fn resolve_operation(
        &self,
        operation_id: OperationId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>>;
}
pub enum Absent {
    Required,
}
pub struct ExplicitOutputRequest {
    pub operation_id: OperationId,
    pub root_locator: OutputRootId,
    pub path: SourcePath,
    pub content: BlobRef,
    pub expected: Absent,
    pub ctx: CallContext,
}
pub trait ExplicitOutputPort: Send + Sync {
    fn write_absent(
        &self,
        request: ExplicitOutputRequest,
    ) -> PortFuture<'_, MutationOutcome<ExplicitOutputReport>>;
    fn resolve_operation(
        &self,
        operation_id: OperationId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>>;
}

pub struct ArtifactReadRequest {
    pub artifact: ArtifactRef,
    pub ctx: CallContext,
}
pub struct BlobReadRequest {
    pub blob: BlobRef,
    pub ctx: CallContext,
}
pub struct ReadRange {
    pub offset: u64,
    pub max_bytes: u64,
}
pub struct ReadChunk {
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub end: bool,
}
/// An owned open reader. It cannot be cloned or serialized through this API.
/// Closing consumes it; dropping a reader does not release a retention pin.
/// ```compile_fail
/// use migra_app::storage::ArtifactReader;
/// fn duplicate(reader: Box<dyn ArtifactReader>) -> Box<dyn ArtifactReader> { reader.clone() }
/// ```
pub trait ArtifactReader: Send {
    fn read(&mut self, range: ReadRange) -> PortFuture<'_, Result<ReadChunk, PortError>>;
    fn close(self: Box<Self>) -> PortFuture<'static, Result<(), PortError>>;
}
pub struct UploadBegin {
    pub operation_id: OperationId,
    pub expected: BlobRef,
    pub ctx: CallContext,
}
pub struct UploadChunk {
    pub offset: u64,
    pub bytes: Vec<u8>,
}
pub struct UploadProgress {
    pub accepted_length: u64,
}
/// ```compile_fail
/// use migra_app::storage::BlobUpload;
/// fn cannot_finish_and_abort(upload: Box<dyn BlobUpload>) {
///     let _ = upload.finish();
///     let _ = upload.abort();
/// }
/// ```
pub trait BlobUpload: Send {
    /// The handle's already accepted prefix for the exact begin request. This
    /// fixed local observation performs no IO and is not durable publication
    /// or retention proof. Even a complete prefix still requires finish.
    fn progress(&self) -> UploadProgress;
    fn append(&mut self, chunk: UploadChunk) -> PortFuture<'_, Result<UploadProgress, PortError>>;
    fn finish(self: Box<Self>) -> PortFuture<'static, MutationOutcome<BlobPublish>>;
    fn abort(self: Box<Self>) -> PortFuture<'static, MutationOutcome<StagingDisposition>>;
}
pub struct ArtifactPublishRequest {
    pub operation_id: OperationId,
    pub artifact: ArtifactRef,
    pub content: BlobRef,
    pub closure: StoredClosure,
    pub expected: ExpectedRevision,
    pub ctx: CallContext,
}
pub trait ArtifactStorePort: Send + Sync {
    fn open_artifact(
        &self,
        request: ArtifactReadRequest,
    ) -> PortFuture<'_, Result<Box<dyn ArtifactReader>, PortError>>;
    fn open_blob(
        &self,
        request: BlobReadRequest,
    ) -> PortFuture<'_, Result<Box<dyn ArtifactReader>, PortError>>;
    fn begin_blob(
        &self,
        request: UploadBegin,
    ) -> PortFuture<'_, Result<Box<dyn BlobUpload>, PortError>>;
    fn publish(
        &self,
        request: ArtifactPublishRequest,
    ) -> PortFuture<'_, MutationOutcome<ArtifactPublication>>;
    fn resolve_operation(
        &self,
        operation_id: OperationId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>>;
}

pub struct ProjectRecordRead {
    pub project_id: ProjectId,
    pub key: ProjectRecordKey,
    pub ctx: CallContext,
}
pub struct ProjectRecordWrite {
    pub operation_id: OperationId,
    pub project_id: ProjectId,
    pub key: ProjectRecordKey,
    pub schema: SchemaRef,
    pub payload: ArtifactRef,
    pub references: Vec<ResourceSubject>,
    pub expected: ExpectedRevision,
    pub runtime_pin_ids: Vec<PinId>,
    pub ctx: CallContext,
}
/// All write conditions and read conditions belong to one catalog transaction.
pub struct ProjectRecordBatch {
    pub operation_id: OperationId,
    pub project_id: ProjectId,
    /// Fence a complete observation whose missing rows are significant, such
    /// as the absence of incoming bindings in a scanned project namespace.
    pub expected_generation: Option<Revision>,
    pub writes: Vec<ProjectRecordWrite>,
    pub read_conditions: Vec<ProjectReadCondition>,
    pub ctx: CallContext,
}
pub struct ProjectNameRead {
    pub project_id: ProjectId,
    pub selector: ProjectUniqueSelector,
    pub ctx: CallContext,
}
pub struct ProjectRecordScan {
    pub project_id: ProjectId,
    pub filter: ProjectRecordFilter,
    pub page_size: u32,
    pub cursor: Option<CursorId>,
    pub ctx: CallContext,
}
pub struct ProjectRequestEntry {
    pub record: ProjectRequestRecord,
    pub revision: Revision,
}
pub struct ProjectRequestReserve {
    pub project_id: ProjectId,
    pub record: ProjectRequestRecord,
    pub ctx: CallContext,
}
pub trait ProjectStorePort: Send + Sync {
    fn read(
        &self,
        request: ProjectRecordRead,
    ) -> PortFuture<'_, Result<Option<ProjectRecord>, PortError>>;
    fn compare_put(
        &self,
        request: ProjectRecordWrite,
    ) -> PortFuture<'_, MutationOutcome<ProjectRecord>>;
    fn compare_batch(
        &self,
        request: ProjectRecordBatch,
    ) -> PortFuture<'_, MutationOutcome<ProjectBatchResult>>;
    fn read_by_name(
        &self,
        request: ProjectNameRead,
    ) -> PortFuture<'_, Result<ProjectNameLookup, PortError>>;
    fn scan(
        &self,
        request: ProjectRecordScan,
    ) -> PortFuture<'_, Result<ProjectRecordPage, PortError>>;
    fn resolve_operation(
        &self,
        operation_id: OperationId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>>;
    fn lookup_request(
        &self,
        project_id: ProjectId,
        request_id: RequestId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<Option<ProjectRequestEntry>, PortError>>;
    fn reserve_request(
        &self,
        request: ProjectRequestReserve,
    ) -> PortFuture<'_, MutationOutcome<ProjectRequestEntry>>;
}

pub struct ArchivePublishRequest {
    pub operation_id: OperationId,
    pub profile: ArchiveProfileRef,
    pub closure: StoredClosure,
    pub expected: ExpectedRevision,
    pub protection_evidence: Vec<ArtifactRef>,
    pub ctx: CallContext,
}
pub struct ArchiveFetchRequest {
    pub operation_id: OperationId,
    pub receipt: ArchiveReceipt,
    pub subject: ArchiveSubject,
    pub ctx: CallContext,
}
pub struct ArchiveVerifyRequest {
    pub receipt: ArchiveReceipt,
    pub ctx: CallContext,
}
pub struct ArchiveHoldRequest {
    pub operation_id: OperationId,
    pub hold_id: ArchiveHoldId,
    pub receipt: ArchiveReceipt,
    pub owner: PinOwner,
    pub expected: ExpectedRevision,
    pub evidence_refs: Vec<ArtifactRef>,
    pub ctx: CallContext,
}
pub struct ArchiveHoldRelease {
    pub operation_id: OperationId,
    pub hold_id: ArchiveHoldId,
    pub profile: ArchiveProfileRef,
    pub expected: Revision,
    pub release_evidence: Vec<ArtifactRef>,
    pub ctx: CallContext,
}
pub trait ArchivePort: Send + Sync {
    fn publish(
        &self,
        request: ArchivePublishRequest,
    ) -> PortFuture<'_, MutationOutcome<ArchiveReceipt>>;
    fn fetch(
        &self,
        request: ArchiveFetchRequest,
    ) -> PortFuture<'_, MutationOutcome<ArchiveFetched>>;
    fn verify(
        &self,
        request: ArchiveVerifyRequest,
    ) -> PortFuture<'_, Result<ArchiveVerification, PortError>>;
    fn resolve(
        &self,
        operation_id: OperationId,
        profile: ArchiveProfileRef,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<Option<ArchiveReceipt>, PortError>>;
    fn acquire_hold(
        &self,
        request: ArchiveHoldRequest,
    ) -> PortFuture<'_, MutationOutcome<ArchiveHold>>;
    fn release_hold(
        &self,
        request: ArchiveHoldRelease,
    ) -> PortFuture<'_, MutationOutcome<ArchiveHold>>;
    fn read_hold(
        &self,
        profile: ArchiveProfileRef,
        hold_id: ArchiveHoldId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<Option<ArchiveHold>, PortError>>;
}
pub struct PinAcquireRequest {
    pub operation_id: OperationId,
    pub pin_id: PinId,
    pub subject: ResourceSubject,
    pub owner: PinOwner,
    pub expected: ExpectedRevision,
    pub evidence_refs: Vec<ArtifactRef>,
    pub ctx: CallContext,
}
pub struct PinTransitionRequest {
    pub operation_id: OperationId,
    pub pin_id: PinId,
    pub expected: Revision,
    pub next: PinState,
    pub evidence_refs: Vec<ArtifactRef>,
    pub ctx: CallContext,
}
pub trait RuntimePinPort: Send + Sync {
    fn acquire(&self, request: PinAcquireRequest) -> PortFuture<'_, MutationOutcome<PinRecord>>;
    fn transition(
        &self,
        request: PinTransitionRequest,
    ) -> PortFuture<'_, MutationOutcome<PinRecord>>;
    fn read(
        &self,
        pin_id: PinId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<Option<PinRecord>, PortError>>;
}
pub struct PrunePrepare {
    pub operation_id: OperationId,
    pub candidates: Vec<PruneCandidate>,
    pub ctx: CallContext,
}
pub struct PruneApply {
    pub operation_id: OperationId,
    pub proposal: PruneProposal,
    pub expected: Revision,
    pub ctx: CallContext,
}
pub trait PrunePort: Send + Sync {
    fn prepare(&self, request: PrunePrepare) -> PortFuture<'_, Result<PruneDecision, PortError>>;
    fn issued(
        &self,
        preparation: OperationId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<Option<PruneProposal>, PortError>>;
    fn apply(&self, request: PruneApply) -> PortFuture<'_, MutationOutcome<PruneResult>>;
    fn reconcile(
        &self,
        prune_id: PruneId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<PruneResult, PortError>>;
}

/// Internal observation preserves PortError. Unknown is never None/NotRecorded.
pub enum StoreOperationObservation {
    NotRecorded,
    Committed {
        result: wire::StoreOperationResult,
        revision: Revision,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        operation_id: OperationId,
        evidence_refs: Vec<ArtifactRef>,
        partial: Option<wire::StoreOperationResult>,
    },
}

/// Required semantic checks are declarations for provider conformance, not code
/// that executes filesystem mutations or interprets policy at runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageObligation {
    ExplicitSourceEntriesOnly,
    SafeRelativePaths,
    RejectLinksAndSpecialFiles,
    PerFileIdentityBeforeAfter,
    VerifiedPerFileDoesNotClaimGlobalSnapshot,
    SnapshotReadNeverFallsBackToSource,
    SourceRevisionBindsRootAndPath,
    SourceGuardIsCooperative,
    SourceFailureStopsFollowingWrites,
    SourcePartialIsReconciled,
    OutputIsAbsentOnly,
    ReaderIntegrityBeforeConsumerSuccess,
    UploadContiguousOffsets,
    UploadDuplicateExactBytesOnly,
    UploadLengthAndDomainDigest,
    NoReplacePublication,
    FileAndDirectoryDurability,
    PublicationPinBeforeStage,
    CatalogCommitIsArtifactLinearization,
    OperationIdentityAndMeaningDedup,
    UnknownResolvesOriginalOperation,
    DropDoesNotAbortOrRelease,
    ProjectKindAndSchemaBound,
    RegisteredTargetIsNotPhysicalTarget,
    RequestPreparedBeforeWork,
    RequestReplayPreservesOperationAndAttempt,
    UnknownLookupIsNotAbsence,
    BatchChecksSingleTransaction,
    BatchWritesNonemptyUnique,
    BatchInnerContextMatches,
    BatchRevisionMatchesCommit,
    EntityAndNameIndexAtomic,
    ReleasedIndexRetainsOwner,
    NamesUseRawUtf8Equality,
    CompoundKeysUseTypedTuples,
    BoundNameRequiresLiveEntity,
    NameReadSingleSnapshot,
    CursorBindsScopeAndGeneration,
    ArchiveExactObjectVersion,
    ArchiveAccessFailureIsNotMissing,
    ArchiveProtectedClosureComplete,
    ArchiveFetchUsesLocalPublication,
    ArchiveHeldBeforeHostLoss,
    ArchiveHoldHasNoAutomaticExpiry,
    PendingPinBeforeCrossCatalogReference,
    PinOwnerImmutable,
    PendingReleaseNeedsNoEffectEvidence,
    HeldEvidenceIsMonotone,
    ReleasedPinIsTerminal,
    HandoffAcquiresNewPinFirst,
    PruneRechecksAllPinsInTransaction,
    PruneGenerationAndResourceCas,
    TombstoneBlocksPinAndPublish,
    DeleteExactMaterializationIdentity,
    DeleteAndCatalogAreSeparateEffects,
    UnknownDeleteRetainsTombstone,
    ClosureIncludesBackingBlobAndRuntime,
    NoTtlOrPidAbsenceAsReleaseProof,
}

pub const STORAGE_OBLIGATIONS: &[StorageObligation] = &[
    StorageObligation::ExplicitSourceEntriesOnly,
    StorageObligation::SafeRelativePaths,
    StorageObligation::RejectLinksAndSpecialFiles,
    StorageObligation::PerFileIdentityBeforeAfter,
    StorageObligation::VerifiedPerFileDoesNotClaimGlobalSnapshot,
    StorageObligation::SnapshotReadNeverFallsBackToSource,
    StorageObligation::SourceRevisionBindsRootAndPath,
    StorageObligation::SourceGuardIsCooperative,
    StorageObligation::SourceFailureStopsFollowingWrites,
    StorageObligation::SourcePartialIsReconciled,
    StorageObligation::OutputIsAbsentOnly,
    StorageObligation::ReaderIntegrityBeforeConsumerSuccess,
    StorageObligation::UploadContiguousOffsets,
    StorageObligation::UploadDuplicateExactBytesOnly,
    StorageObligation::UploadLengthAndDomainDigest,
    StorageObligation::NoReplacePublication,
    StorageObligation::FileAndDirectoryDurability,
    StorageObligation::PublicationPinBeforeStage,
    StorageObligation::CatalogCommitIsArtifactLinearization,
    StorageObligation::OperationIdentityAndMeaningDedup,
    StorageObligation::UnknownResolvesOriginalOperation,
    StorageObligation::DropDoesNotAbortOrRelease,
    StorageObligation::ProjectKindAndSchemaBound,
    StorageObligation::RegisteredTargetIsNotPhysicalTarget,
    StorageObligation::RequestPreparedBeforeWork,
    StorageObligation::RequestReplayPreservesOperationAndAttempt,
    StorageObligation::UnknownLookupIsNotAbsence,
    StorageObligation::BatchChecksSingleTransaction,
    StorageObligation::BatchWritesNonemptyUnique,
    StorageObligation::BatchInnerContextMatches,
    StorageObligation::BatchRevisionMatchesCommit,
    StorageObligation::EntityAndNameIndexAtomic,
    StorageObligation::ReleasedIndexRetainsOwner,
    StorageObligation::NamesUseRawUtf8Equality,
    StorageObligation::CompoundKeysUseTypedTuples,
    StorageObligation::BoundNameRequiresLiveEntity,
    StorageObligation::NameReadSingleSnapshot,
    StorageObligation::CursorBindsScopeAndGeneration,
    StorageObligation::ArchiveExactObjectVersion,
    StorageObligation::ArchiveAccessFailureIsNotMissing,
    StorageObligation::ArchiveProtectedClosureComplete,
    StorageObligation::ArchiveFetchUsesLocalPublication,
    StorageObligation::ArchiveHeldBeforeHostLoss,
    StorageObligation::ArchiveHoldHasNoAutomaticExpiry,
    StorageObligation::PendingPinBeforeCrossCatalogReference,
    StorageObligation::PinOwnerImmutable,
    StorageObligation::PendingReleaseNeedsNoEffectEvidence,
    StorageObligation::HeldEvidenceIsMonotone,
    StorageObligation::ReleasedPinIsTerminal,
    StorageObligation::HandoffAcquiresNewPinFirst,
    StorageObligation::PruneRechecksAllPinsInTransaction,
    StorageObligation::PruneGenerationAndResourceCas,
    StorageObligation::TombstoneBlocksPinAndPublish,
    StorageObligation::DeleteExactMaterializationIdentity,
    StorageObligation::DeleteAndCatalogAreSeparateEffects,
    StorageObligation::UnknownDeleteRetainsTombstone,
    StorageObligation::ClosureIncludesBackingBlobAndRuntime,
    StorageObligation::NoTtlOrPidAbsenceAsReleaseProof,
];
