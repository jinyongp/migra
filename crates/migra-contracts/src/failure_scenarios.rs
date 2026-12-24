//! Situation-specific diagnostic obligations and independent conformance cases.
//! Only normalized, scoped observations are admitted. Native exception text,
//! diagnostic names, and process codes are never classification inputs.
//! There is no classifier or execution implementation in this module.

use crate::{
    DiagnosticCode, EvidenceSlotValue, FailureCategory, OpaqueId, OutputDirective, OutputFacts,
    Phase, SemanticAssessment, TypedFailureFacts,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Closed semantic observations from independently scoped validation or evidence.
/// A value claims an observed cause, never merely a transport/native error class.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FailureObservation {
    SourceInputClaimBusy,
    SourceInputChangedDuringCapture,
    SourceInputDeadlineReached,
    SourceInputPermissionDenied,
    SourceInputAbsent,
    SourceInputPathRejected,
    SourceInputReadFailed,
    SourceInputKindUnsupported,
    InexactSourceIntegerObserved,
    FormattingDifferenceObserved,
    StorageBudgetBoundReached,
    StorageMutationUnconfirmed,
    StorageProtectionUnavailable,
    StorageRecordDisagrees,
    StorageInputRejected,
    StorageRevisionChanged,
    OriginalCancellationConfirmed,
    InputContractRejected,
    CommandPathAbsent,
    ArgumentDomainRejected,
    OptionSetContradiction,
    OutputChoiceContradiction,
    RequestIdentityMalformed,
    CliApiNotReadable,
    InputEncodingNotUtf8,
    JsonGrammarRejected,
    JsonTrailingValueObserved,
    ObjectMemberRepeated,
    UndeclaredDocumentMember,
    RequiredDocumentMemberAbsent,
    DocumentValueRejected,
    ExactSchemaRejected,
    DocumentReaderNotAvailable,
    AdmissionBudgetExhausted,
    TomlGrammarRejected,
    RootVersionMemberObserved,
    DiagnosticLookupAbsent,
    SourceLanguageNotAdmitted,
    SourceReferenceUnresolved,
    SourceGraphCycleObserved,
    ExpressionTypeRejected,
    InlineSecretObserved,
    AmbientCompileDependencyObserved,
    SourceRevisionChanged,
    FormattingMeaningNotProven,
    UpgradeMeaningLost,
    WriterPayloadRejected,
    CompilationBudgetExhausted,
    SelectionHasMultipleCandidates,
    BindingAndSelectionDisagree,
    PhysicalIncarnationChanged,
    ExtentOwnershipOverlap,
    PlannedScopeRevisionChanged,
    HistoryIdentityRepeated,
    OperationCapabilityAbsent,
    ExecutionProfileNotAdmitted,
    ProfileConformanceAbsent,
    MaterializedDescriptorChanged,
    AmbientConnectionSourceObserved,
    ProviderFramingRejected,
    CurrentPermissionDenied,
    SameScopeCredentialAbsent,
    CredentialLeaseInvalidated,
    RequiredReviewAbsent,
    TargetAuthorityAbsent,
    OriginalAuthorityUnestablished,
    BootstrapOwnershipDisagrees,
    AuthoritativeRevisionChanged,
    ReservedMeaningDisagrees,
    RetainedRemovalObserved,
    ResourceOwnerDisagrees,
    ApplicableCliPinDisagrees,
    OriginalClosureDisagrees,
    GuardAdmissionExhausted,
    GuardedSessionUnestablished,
    ControlGenerationDisagrees,
    OriginalOperationFailureConfirmed,
    DeclaredConstraintFailureConfirmed,
    AtomicTransactionGuaranteeAbsent,
    CommitAcknowledgementAbsent,
    OriginalEffectUnresolved,
    OriginalReceiptUnestablished,
    RetainedOutputAbsent,
    CancelTerminationUnconfirmed,
    RollbackAcknowledgementAbsent,
    RequiredPredicateFalse,
    RequiredPredicateUndecidable,
    JobAdmissionAcknowledgementAbsent,
    OriginalJobUnobservable,
    OriginalWorkerUnobservable,
    DurableJobLifetimeAbsent,
    CompletionWaitBoundReached,
    OriginalRunDurablyPaused,
    CancellationBeforeDispatchVerified,
    ExactDependencyUnobtainable,
    PinnedBytesAbsent,
    FixedDigestDisagrees,
    PublicationAcknowledgementAbsent,
    ExistingCatalogReaderAbsent,
    CatalogInvariantRejected,
    CatalogAccessBoundReached,
    ExistingCatalogUnopenable,
    DurablePublicationUnconfirmed,
    LivePreservationPinObserved,
    DeletionGenerationDisagrees,
    ArchiveClosureIncomplete,
    ProtectedClosureUnrestorable,
    ManagedRootEscapeObserved,
    OpenedObjectIdentityChanged,
    NativeGuaranteeAbsent,
    ChildCreationUnconfirmed,
    ReleaseDocumentRejected,
    ExactReleaseAbsent,
    CurrentReleaseTrustDenied,
    ReleaseBundleDigestMismatch,
    ReleaseBundlePinConflict,
    ReleaseSourceMismatch,
    ArchiveExtractionBoundaryRejected,
    InstallationPublicationUnconfirmed,
    ActivationOwnershipDisagrees,
    OriginalObservationUnobtainable,
    RequestedCoverageIncomplete,
    CursorBindingDisagrees,
    CursorSnapshotNotRetained,
    HistoricalEvidenceNotRetained,
    ResultDeliveryContractUnmet,
    StdoutSinkRejected,
    ResultEncodingRejected,
    DiagnosticEmissionBudgetExhausted,
    SupplierDiagnosticClaimRejected,
    SupplierParameterClaimRejected,
    SupplierEvidenceClaimRejected,
    SupplierReasonNotRegistered,
    ConsumerMeaningNotReadable,
    InternalInvariantInterrupted,
    ProposedResultContradictsFacts,
    FixedDiagnosticCatalogAbsent,
    FixedDiagnosticCatalogRejected,
    DiagnosticCatalogReaderAbsent,
    LockProjectionBytesDisagree,
    LockDependencyEscapesClosure,
    LockComponentNotPinned,
    SquashRewriteProofAbsent,
    SquashPreservedIdentityDisagrees,
    SquashHistoricalReceiptInvented,
    SquashReplacementCycleObserved,
    SquashRoutePolicyAbsent,
    SquashOriginalEffectUnresolved,
    SquashReverseAssetsAbsent,
    SquashPublicationRevisionChanged,
    HistoryInputRejected,
    HistoryEntryUnresolved,
    SqlFileStatementRejected,
    SqlFileStepRejected,
    SqlFileCheckFailed,
    SqlFileRuleBroken,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FailureSubject {
    UserRequest,
    SourceSnapshot,
    FixedClosure,
    Target,
    OriginalRun,
    OriginalOutput,
    Catalog,
    NativeObject,
    Runtime,
    Release,
    DiagnosticSupplier,
    DiagnosticConsumer,
    ResultDelivery,
    Squash,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FailureEvidenceKind {
    CauseObservation,
    Responsibility,
    SourceSnapshot,
    RevisionComparison,
    LockedClosure,
    DispatchBoundary,
    EffectBoundary,
    AuthorizationDecision,
    OriginalMapping,
    RetainedOutput,
    TrustDecision,
    QueryCoverage,
    SinkBoundary,
    PublicationBoundary,
    InvariantIdentity,
    CatalogIdentity,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FailureResponsibility {
    OwnedContract,
    SubjectQuery,
    PermittedPartialQuery,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailureScenarioPolicy {
    #[cfg_attr(feature = "schema", schemars(extend("const" = "migra.failure_scenario_policy")))]
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u16,
    #[cfg_attr(feature = "schema", schemars(extend("const" = false)))]
    pub provider_verified: bool,
    pub rules: Vec<FailureScenarioRule>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailureScenarioRule {
    pub id: String,
    pub observation: FailureObservation,
    pub subjects: Vec<FailureSubject>,
    pub diagnostic: DiagnosticCode,
    pub category: FailureCategory,
    pub phases: Vec<Phase>,
    /// References establish the observation, including evidence that an ack is
    /// unavailable. They never promote missing receipts to confirmed effects.
    pub required_evidence: Vec<FailureEvidenceKind>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailureScenarioIdentity {
    pub invocation: OpaqueId,
    pub request: Option<OpaqueId>,
    pub operation: Option<OpaqueId>,
    pub run: Option<OpaqueId>,
    pub effect: Option<OpaqueId>,
    pub attempt: Option<OpaqueId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailureScenarioContext {
    pub subject: FailureSubject,
    pub phase: Phase,
    pub responsibility: FailureResponsibility,
    pub original: FailureScenarioIdentity,
    pub evidence: BTreeMap<FailureEvidenceKind, EvidenceSlotValue>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailureScenarioDiagnostic {
    pub code: DiagnosticCode,
    pub category: FailureCategory,
    pub phase: Phase,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FailureHandlingAction {
    PreserveEvidence,
    PreserveOriginalIdentity,
    BlockNewDispatch,
    CorrectInput,
    InspectSupport,
    RestoreOriginalAuthority,
    InspectOriginalState,
    ReconcileOriginal,
    RestoreExactDependency,
    RecoverOriginalOutput,
    RepeatOriginalRead,
    PreserveEveryMember,
    PreserveRecoveryPins,
    WaitOriginal,
    RedispatchProducer,
    ReplaceOriginalIdentity,
    InferNoEffectFromMissingAck,
    BootstrapReplacementAuthority,
    DropRecoveryPins,
    SkipCurrentAuthorization,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailureScenarioHandling {
    pub required_actions: Vec<FailureHandlingAction>,
    pub forbidden_actions: Vec<FailureHandlingAction>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailureScenarioExpectation {
    pub assessment: SemanticAssessment,
    pub handling: FailureScenarioHandling,
    pub output: OutputDirective,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailureScenarioCase {
    pub id: String,
    pub justification: String,
    pub observation: FailureObservation,
    pub context_profile: String,
    pub facts_profile: String,
    pub expected_diagnostics: Vec<FailureScenarioDiagnostic>,
    /// Independent evidence obligations make weakening the rule image visible;
    /// populated evidence alone cannot establish which evidence was required.
    pub expected_required_evidence: Vec<FailureEvidenceKind>,
    pub expected_profile: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailureScenarioCorpus {
    #[cfg_attr(feature = "schema", schemars(extend("const" = "migra.failure_scenarios")))]
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u16,
    #[cfg_attr(feature = "schema", schemars(extend("const" = false)))]
    pub provider_verified: bool,
    pub context_profiles: BTreeMap<String, FailureScenarioContext>,
    /// Additional facts for situations not represented by the shared assessment
    /// corpus. Existing names cannot be replaced or silently weakened.
    pub additional_facts_profiles: BTreeMap<String, TypedFailureFacts>,
    pub output_profiles: BTreeMap<String, OutputFacts>,
    pub expected_profiles: BTreeMap<String, FailureScenarioExpectation>,
    pub cases: Vec<FailureScenarioCase>,
}
