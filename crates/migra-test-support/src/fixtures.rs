//! Typed synthetic observations for testing assertion oracles, never provider evidence.
use migra_contracts::{ConditionStatus, EffectStatus, OpaqueId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum LayerCase {
    #[serde(rename = "LI-01")]
    Li01,
    #[serde(rename = "LI-02")]
    Li02,
    #[serde(rename = "LI-03")]
    Li03,
    #[serde(rename = "LI-04")]
    Li04,
    #[serde(rename = "LI-05")]
    Li05,
    #[serde(rename = "LI-06")]
    Li06,
    #[serde(rename = "LI-07")]
    Li07,
    #[serde(rename = "LI-08")]
    Li08,
    #[serde(rename = "LI-09")]
    Li09,
    #[serde(rename = "LI-10")]
    Li10,
    #[serde(rename = "LI-11")]
    Li11,
    #[serde(rename = "LI-12")]
    Li12,
    #[serde(rename = "LI-13")]
    Li13,
    #[serde(rename = "LI-14")]
    Li14,
    #[serde(rename = "LI-15")]
    Li15,
    #[serde(rename = "LI-16")]
    Li16,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedKind {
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    pub kind: RecordedKind,
    pub subject: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedIdentity {
    pub request: OpaqueId,
    pub effect: OpaqueId,
    pub attempt: OpaqueId,
    pub session: OpaqueId,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedTrace {
    pub sequence: u64,
    pub kind: RecordedKind,
    pub subject: String,
    pub identity: Option<RecordedIdentity>,
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeCoverage {
    pub selector: Selector,
    pub complete: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputChannel {
    Dto,
    Event,
    Error,
    Stdout,
    Stderr,
    Report,
    Log,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedOutput {
    pub channel: OutputChannel,
    pub text: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Rejected,
    OriginalResult,
    Unknown,
    Blocked,
    Confirmed,
    Conflict,
    Unavailable,
    Preserved,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedState {
    pub disposition: Disposition,
    pub effect: EffectStatus,
    pub condition: ConditionStatus,
    pub exit_code: u8,
    pub durable_admission: bool,
    pub output_available: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecordedExpectation {
    NoCall {
        selector: Selector,
    },
    ExactlyCalls {
        selector: Selector,
        count: u64,
    },
    SameIdentity {
        selector: Selector,
        expected: RecordedIdentity,
    },
    Ordered {
        first: Selector,
        second: Selector,
    },
    OutcomeMatches {
        expected: ObservedState,
    },
    EvidencePreserved {
        reference: String,
    },
    NoSecret {
        canary_id: String,
        required_channels: Vec<OutputChannel>,
    },
    RevisionConflictPreservesOriginal {
        original: String,
    },
    FixedArtifact {
        field: String,
        expected: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NamedArtifact {
    pub field: String,
    pub reference: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OracleCanary {
    pub id: String,
    pub synthetic_bytes: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderStatus {
    NotRun,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OracleCase {
    pub id: LayerCase,
    pub scenario: String,
    pub gate_refs: Vec<String>,
    pub provider_status: ProviderStatus,
    pub observed_at: Option<String>,
    pub observed: ObservedState,
    pub trace: Vec<RecordedTrace>,
    pub probes: Vec<ProbeCoverage>,
    pub expectations: Vec<RecordedExpectation>,
    pub artifacts: Vec<NamedArtifact>,
    pub canaries: Vec<OracleCanary>,
    pub output: Vec<CapturedOutput>,
    pub original_revision: Option<String>,
    pub current_revision: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceManifest {
    pub suite: String,
    pub revision: u32,
    pub cases: Vec<OracleCase>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedResult {
    Passed,
    Failed,
    Unsupported,
    NotRun,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedVerification {
    Specification,
    FixtureOracle,
    ProviderIntegration,
    NativeProfile,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedCleanup {
    Cleaned,
    Retained,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedEvidence {
    pub case_id: LayerCase,
    pub suite_revision: String,
    pub provider_descriptor: String,
    pub runtime_closure: Vec<String>,
    pub profile: String,
    pub environment_facts: String,
    pub verification: RecordedVerification,
    pub result: RecordedResult,
    pub observed_at: Option<String>,
    pub trace_artifact: Option<String>,
    pub assertions_passed: u32,
    pub assertions_failed: u32,
    pub cleanup: Option<RecordedCleanup>,
    pub cleanup_evidence: Vec<String>,
    pub retained_locator: Option<String>,
    pub reason: Option<String>,
    pub unresolved_effect: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultArmResult {
    Armed,
    Conflict,
    Unsupported,
    BoundaryPassed,
    InvalidOccurrence,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FaultOracleCase {
    pub id: String,
    pub at: crate::Boundary,
    pub occurrence: u32,
    pub fault: crate::InjectedFault,
    pub already_passed: bool,
    pub atomic_effect_receipt: bool,
    pub same_id_different_meaning: bool,
    pub expected: FaultArmResult,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FaultManifest {
    pub cases: Vec<FaultOracleCase>,
}
