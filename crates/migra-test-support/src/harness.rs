use migra_app::{CallContext, PortError, PortFuture};
use migra_core::{
    ArtifactRef, AttemptId, Bytes, Diagnostic, Diagnostics, Digest, EffectId, EvidenceRef, Id,
    Name, PositiveInt, RequestId, SchemaRef, SessionGeneration, Timestamp, UInt64,
};

pub mod identity {
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub enum Fixture {}
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub enum Fault {}
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub enum Canary {}
}

pub type FixtureId = Id<identity::Fixture>;
pub type FaultId = Id<identity::Fault>;
pub type CanaryId = Id<identity::Canary>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureOwnership {
    OwnedIsolated,
    PureValues,
}

/// Canary bytes are deliberately not Debug or serialized into public evidence.
pub struct SecretCanary {
    pub id: CanaryId,
    pub bytes: Bytes,
}

pub struct FixtureSpec {
    pub id: FixtureId,
    pub input_closure: Vec<ArtifactRef>,
    pub ownership: FixtureOwnership,
    pub initial_evidence: Vec<EvidenceRef>,
    pub expected: Vec<Expectation>,
    pub canaries: Vec<SecretCanary>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    BeforeAdmission,
    AfterAdmissionCommit,
    BeforeDispatch,
    AfterEffectBeforeReceipt,
    AfterEffectReceiptCommit,
    BeforeOutputPublication,
    AfterBlobRename,
    AfterCatalogCommit,
    BeforeSelectionLaunch,
    AfterCancelSend,
    BeforeControlResponse,
    BeforeFinalRender,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectedFault {
    LoseResponse,
    Disconnect,
    ProcessExit,
    CorruptRead,
    ExhaustBudget,
    DenyPermission,
    CompetingRevision,
    WithholdOutput,
    BlockUntilReleased,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FaultSpec {
    pub id: FaultId,
    pub at: Boundary,
    pub occurrence: PositiveInt,
    pub fault: InjectedFault,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceKind {
    Admission,
    Dispatch,
    Receipt,
    Observation,
    Cancellation,
    Close,
    Publication,
    CatalogCommit,
    RuntimePin,
    Selection,
    Launch,
    Render,
    Compile,
    Writer,
    FactoryInit,
    SecretAccess,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceEvent {
    pub sequence: UInt64,
    pub kind: TraceKind,
    pub subject: Name,
    pub request_id: Option<RequestId>,
    pub effect_id: Option<EffectId>,
    pub attempt_id: Option<AttemptId>,
    pub session_generation: Option<SessionGeneration>,
    pub evidence: Vec<EvidenceRef>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceSelector {
    pub kind: TraceKind,
    pub subject: Option<Name>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceCoverage {
    pub selector: TraceSelector,
    pub after_exclusive: UInt64,
    pub through_inclusive: UInt64,
    pub complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicChannel {
    Dto,
    Event,
    Error,
    Stdout,
    Stderr,
    Report,
    Log,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CollectedOutput {
    pub channel: PublicChannel,
    pub artifact: ArtifactRef,
    pub complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Expectation {
    NoCall {
        selector: TraceSelector,
    },
    ExactlyCalls {
        selector: TraceSelector,
        count: UInt64,
    },
    SameIdentity {
        selector: TraceSelector,
    },
    Ordered {
        first: TraceSelector,
        second: TraceSelector,
    },
    OutcomeMatches {
        schema: SchemaRef,
        expected: ArtifactRef,
    },
    EvidencePreserved {
        reference: EvidenceRef,
    },
    NoSecret {
        canary: CanaryId,
    },
    RevisionConflictPreservesOriginal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundaryReached {
    pub fault_id: FaultId,
    pub sequence: UInt64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssertionReport {
    pub passed: Vec<Expectation>,
    pub failed: Vec<AssertionFailure>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssertionFailure {
    pub expectation: Expectation,
    pub actual: Vec<TraceEvent>,
    pub diagnostics: Diagnostics,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FixtureCleanup {
    Cleaned { evidence: Vec<EvidenceRef> },
    Retained { locator: Name, reason: Diagnostic },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationLevel {
    Specification,
    FixtureOracle,
    ProviderIntegration,
    NativeProfile,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConformanceResult {
    Passed,
    Failed,
    Unsupported,
    NotRun,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceEvidence {
    pub suite_id: Name,
    pub suite_revision: Digest,
    pub case_id: Name,
    pub provider_descriptor: ArtifactRef,
    pub runtime_closure: Vec<ArtifactRef>,
    pub profile: ArtifactRef,
    pub environment_facts: ArtifactRef,
    pub verification_level: VerificationLevel,
    pub result: ConformanceResult,
    pub trace: Option<ArtifactRef>,
    pub diagnostics: Diagnostics,
    pub observed_at: Option<Timestamp>,
    pub assertions: Option<AssertionReport>,
    pub cleanup: Option<FixtureCleanup>,
}

pub trait HarnessFactory: Send + Sync {
    fn create(&self, spec: FixtureSpec) -> Result<Box<dyn Harness>, Diagnostics>;
}

pub trait Harness: Send {
    fn arm(&mut self, fault: FaultSpec) -> Result<(), Diagnostics>;
    fn await_boundary<'a>(
        &'a mut self,
        fault_id: FaultId,
        ctx: CallContext,
    ) -> PortFuture<'a, Result<BoundaryReached, PortError>>;
    fn release(&mut self, fault_id: FaultId) -> Result<(), Diagnostics>;
    fn trace(&self, after: UInt64) -> Vec<TraceEvent>;
    fn probe_coverage(&self, after: UInt64) -> Vec<TraceCoverage>;
    fn collected_output(&self) -> Vec<CollectedOutput>;
    fn evaluate(&self, expected: Vec<Expectation>) -> AssertionReport;
    fn close(self: Box<Self>, ctx: CallContext) -> PortFuture<'static, FixtureCleanup>;
}
