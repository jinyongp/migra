#![forbid(unsafe_code)]

pub mod profile;
pub mod results;
#[cfg(feature = "sqlite")]
pub mod sqlite;
pub mod transitions;

use migra_core::OperationId;
use std::collections::BTreeMap;
use std::time::Instant;

pub use migra_contracts::storage::{
    CatalogBody, CatalogCommit, CatalogCommitOutcome, CatalogError, CatalogErrorCode, CatalogKey,
    CatalogLocation, CatalogNamespace, CatalogOperationObservation, CatalogPhase, CatalogProfile,
    CatalogPut, CatalogReadCondition, CatalogRecord, CatalogRetry, CatalogRollback,
    CatalogSnapshot, CatalogTransactionSpec, CatalogViewKind, ExpectedRevision,
    MaterializationMarker, PinCommand, ResourceCommand, ResourceRecord, ResourceState,
    TombstoneCommand, TombstonePrepare, TombstoneRecord, TombstoneState,
};
use migra_contracts::{ArtifactRef, Digest, Revision};

pub struct CatalogDeadline(pub Instant);

pub struct CatalogBudget {
    pub limits: BTreeMap<String, u64>,
}

pub struct CatalogContext {
    pub operation_id: OperationId,
    pub deadline: Option<CatalogDeadline>,
    pub budget: CatalogBudget,
}

pub struct CatalogOpenRequest {
    pub location: CatalogLocation,
    pub view: CatalogViewKind,
    pub profile: CatalogProfile,
    pub ctx: CatalogContext,
}

pub struct Absent;

pub struct CatalogCreateRequest {
    pub open: CatalogOpenRequest,
    pub operation_id: OperationId,
    pub expected: Absent,
}

pub struct CatalogReadRequest {
    pub keys: Vec<CatalogKey>,
    pub at_generation: Option<Revision>,
    pub ctx: CatalogContext,
}

pub struct CatalogScanRequest {
    pub namespace: CatalogNamespace,
    pub limit: u32,
    pub cursor: Option<String>,
    pub ctx: CatalogContext,
}

pub trait CatalogOpen {
    type View: CatalogView;

    fn open_existing_read_only(
        &self,
        request: CatalogOpenRequest,
    ) -> Result<Self::View, CatalogError>;
    fn open_existing_read_write(
        &self,
        request: CatalogOpenRequest,
    ) -> Result<Self::View, CatalogError>;
    fn create_new(&self, request: CatalogCreateRequest) -> CatalogCommitOutcome<Self::View>;
}

/// ```compile_fail
/// fn duplicate<V: migra_catalog::CatalogView>(view: V) {
///     let _ = view.clone();
/// }
/// ```
/// ```compile_fail
/// fn persist<V: migra_catalog::CatalogView>(view: V) {
///     let _ = serde_json::to_value(view);
/// }
/// ```
pub trait CatalogView: Sized {
    type Transaction<'view>: CatalogTransaction
    where
        Self: 'view;

    fn read(&self, request: CatalogReadRequest) -> Result<CatalogSnapshot, CatalogError>;
    fn scan(&self, request: CatalogScanRequest) -> Result<CatalogSnapshot, CatalogError>;
    fn begin(
        &mut self,
        expected_generation: Option<Revision>,
        ctx: CatalogContext,
    ) -> Result<Self::Transaction<'_>, CatalogError>;
    fn lookup_operation(
        &self,
        operation_id: OperationId,
        ctx: CatalogContext,
    ) -> Result<CatalogOperationObservation, CatalogError>;
    fn close(self) -> Result<(), CatalogError>;
}

/// ```compile_fail
/// fn recommit<T: migra_catalog::CatalogTransaction>(
///     transaction: T, first: migra_core::OperationId, second: migra_core::OperationId,
///     digest: migra_contracts::Digest,
/// ) {
///     let _ = transaction.commit(first, digest.clone(), None);
///     let _ = transaction.commit(second, digest, None);
/// }
/// ```
/// ```compile_fail
/// fn closed_while_transaction_open<V: migra_catalog::CatalogView>(
///     mut view: V, context: migra_catalog::CatalogContext,
/// ) {
///     if let Ok(transaction) = view.begin(None, context) {
///         let _ = view.close();
///         let _ = transaction.rollback();
///     }
/// }
/// ```
pub trait CatalogTransaction: Sized {
    /// Store results are journaled atomically with their mutation. Providers that
    /// cannot preserve them must explicitly reject this capability.
    fn set_store_result(
        &mut self,
        _result: migra_contracts::storage::CatalogResultTemplate,
    ) -> Result<(), CatalogError> {
        Err(CatalogError {
            code: CatalogErrorCode::UnsupportedProfile,
            message: "This catalog cannot journal a typed storage result.".into(),
            record_key: None,
            observed_revision: None,
            phase: CatalogPhase::TransactionOpen,
            retry: CatalogRetry::Never,
        })
    }
    fn check(&mut self, condition: CatalogReadCondition) -> Result<(), CatalogError>;
    fn put(&mut self, put: CatalogPut) -> Result<(), CatalogError>;
    fn pin(&mut self, command: PinCommand) -> Result<(), CatalogError>;
    fn resource(&mut self, command: ResourceCommand) -> Result<(), CatalogError>;
    fn tombstone(&mut self, command: TombstoneCommand) -> Result<(), CatalogError>;
    fn commit(
        self,
        operation_id: OperationId,
        payload_digest: Digest,
        result_ref: Option<ArtifactRef>,
    ) -> CatalogCommitOutcome<CatalogCommit>;
    fn rollback(self) -> CatalogRollback;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogConformanceRequirement {
    VerifiedLocalSqliteWalFullProfile,
    RejectNetworkOrUnknownFilesystem,
    ReadOnlyNeverCreatesMigratesOrBypassesLiveWal,
    CreateNewRequiresConfirmedAbsence,
    WriteRequiresMatchingWriterSchema,
    PositiveFormatRevisionAndPageLimit,
    SafeRelativeCatalogName,
    ViewNamespaceIsolation,
    OperationJournalIsViewScoped,
    TransactionInheritsDeadlineAndBudget,
    NoDirectPutForProtectedResourcePinTombstoneOrOperation,
    RejectConflictingDuplicateMutations,
    CommitAndJournalAreOneDurableTransaction,
    SameOperationSameDigestReturnsOriginalResult,
    SameOperationDifferentDigestConflicts,
    CommitAcknowledgementLossRequiresOriginalReconciliation,
    NotRecordedRequiresHealthyRecoveredObservation,
    NotRecordedDoesNotProveNoExternalEffect,
    NewPinAndTombstoneSerializeAtSameGeneration,
    StaleGenerationNeverSilentlyRebased,
    BeginPublicationChecksRootAndClosureTombstones,
    BeginPublicationAndPendingPinAreAtomic,
    ConfirmPublicationRequiresMaterializationEvidence,
    AbortPublicationRequiresFinalNameAbsenceEvidence,
    ExistingAvailableBytesAreNeverReplaced,
    ResourceGenerationChangesOnlyForNewMaterialization,
    BackingBlobIsIncludedInArtifactClosure,
    PinRetentionCoversFullMaterializedClosure,
    TombstoneChecksRevisionAvailableStateAndPins,
    DeletionConclusionUpdatesResourceAtomically,
    OldTombstoneCannotDeleteNewIncarnation,
    TombstoneTerminalStatesCannotTransition,
    RepeatedSameTombstoneConclusionIsUnchanged,
    JournalRetainedWhileReferencedObligationsExist,
    CursorBindsViewProfileGenerationNamespaceAndLastKey,
    ScanUsesCanonicalKeyBytesAtOneGeneration,
    MissingRecordAndUnknownRecordRemainDistinct,
    CloseAndDropNeverCommit,
    DropIsNotConfirmedRollback,
    NoRawSqlConnectionOrAutomaticUpgrade,
}

pub const REQUIRED_CATALOG_CONFORMANCE: &[CatalogConformanceRequirement] = &[
    CatalogConformanceRequirement::VerifiedLocalSqliteWalFullProfile,
    CatalogConformanceRequirement::RejectNetworkOrUnknownFilesystem,
    CatalogConformanceRequirement::ReadOnlyNeverCreatesMigratesOrBypassesLiveWal,
    CatalogConformanceRequirement::CreateNewRequiresConfirmedAbsence,
    CatalogConformanceRequirement::WriteRequiresMatchingWriterSchema,
    CatalogConformanceRequirement::PositiveFormatRevisionAndPageLimit,
    CatalogConformanceRequirement::SafeRelativeCatalogName,
    CatalogConformanceRequirement::ViewNamespaceIsolation,
    CatalogConformanceRequirement::OperationJournalIsViewScoped,
    CatalogConformanceRequirement::TransactionInheritsDeadlineAndBudget,
    CatalogConformanceRequirement::NoDirectPutForProtectedResourcePinTombstoneOrOperation,
    CatalogConformanceRequirement::RejectConflictingDuplicateMutations,
    CatalogConformanceRequirement::CommitAndJournalAreOneDurableTransaction,
    CatalogConformanceRequirement::SameOperationSameDigestReturnsOriginalResult,
    CatalogConformanceRequirement::SameOperationDifferentDigestConflicts,
    CatalogConformanceRequirement::CommitAcknowledgementLossRequiresOriginalReconciliation,
    CatalogConformanceRequirement::NotRecordedRequiresHealthyRecoveredObservation,
    CatalogConformanceRequirement::NotRecordedDoesNotProveNoExternalEffect,
    CatalogConformanceRequirement::NewPinAndTombstoneSerializeAtSameGeneration,
    CatalogConformanceRequirement::StaleGenerationNeverSilentlyRebased,
    CatalogConformanceRequirement::BeginPublicationChecksRootAndClosureTombstones,
    CatalogConformanceRequirement::BeginPublicationAndPendingPinAreAtomic,
    CatalogConformanceRequirement::ConfirmPublicationRequiresMaterializationEvidence,
    CatalogConformanceRequirement::AbortPublicationRequiresFinalNameAbsenceEvidence,
    CatalogConformanceRequirement::ExistingAvailableBytesAreNeverReplaced,
    CatalogConformanceRequirement::ResourceGenerationChangesOnlyForNewMaterialization,
    CatalogConformanceRequirement::BackingBlobIsIncludedInArtifactClosure,
    CatalogConformanceRequirement::PinRetentionCoversFullMaterializedClosure,
    CatalogConformanceRequirement::TombstoneChecksRevisionAvailableStateAndPins,
    CatalogConformanceRequirement::DeletionConclusionUpdatesResourceAtomically,
    CatalogConformanceRequirement::OldTombstoneCannotDeleteNewIncarnation,
    CatalogConformanceRequirement::TombstoneTerminalStatesCannotTransition,
    CatalogConformanceRequirement::RepeatedSameTombstoneConclusionIsUnchanged,
    CatalogConformanceRequirement::JournalRetainedWhileReferencedObligationsExist,
    CatalogConformanceRequirement::CursorBindsViewProfileGenerationNamespaceAndLastKey,
    CatalogConformanceRequirement::ScanUsesCanonicalKeyBytesAtOneGeneration,
    CatalogConformanceRequirement::MissingRecordAndUnknownRecordRemainDistinct,
    CatalogConformanceRequirement::CloseAndDropNeverCommit,
    CatalogConformanceRequirement::DropIsNotConfirmedRollback,
    CatalogConformanceRequirement::NoRawSqlConnectionOrAutomaticUpgrade,
];
