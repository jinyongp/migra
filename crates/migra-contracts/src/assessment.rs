//! Declarative assessment contracts. These types contain no classifier.
//!
//! The rule image and independent scenario corpus are interpreted only by the
//! contract tests. Neither diagnostic codes nor prose determine process exits.

use crate::{CommandOutcome, ConditionStatus, EffectStatus, FailureCategory, Phase, Retry};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CompletionContract {
    Query,
    Mutation,
    Acceptance,
    Gate,
    Completion,
    Wait,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CompletionFact {
    Met,
    AcceptedDurably,
    NotReached,
    WaitExpired,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DispatchStage {
    NotApplicable,
    NotSent,
    Sent,
    MayHaveSent,
}

/// Confirmed means evidence resolved the scope, including confirmed rollback.
/// It does not mean that sending or receiving an acknowledgement proves success.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EffectResolution {
    NotApplicable,
    Confirmed,
    Unresolved,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputKnowledge {
    NotRequired,
    Available,
    Unavailable,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FailureBasis {
    InvalidInput,
    Unsupported,
    AuthorityDenied,
    StateConflict,
    ConfirmedExecutionFailure,
    UnsatisfiedCondition,
    UnknownCondition,
    UnknownEffect,
    CompletionNotReached,
    UnavailableDependency,
    ReportingFailure,
    InternalFailure,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FailureObligation {
    #[default]
    Contract,
    /// Retrieval of a retained output from an already confirmed producer.
    /// This fact must come from that original receipt, not output availability.
    RetainedOutput,
}

/// The causal rank is assigned from the intended operation graph, not diagnostic
/// list order. Equal ranks are resolved by the shipped typed basis priority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TypedFailureFact {
    pub basis: FailureBasis,
    pub category: FailureCategory,
    pub phase: Phase,
    pub causal_rank: u32,
    /// Omission has the declared internal default `contract`; only an explicit
    /// typed output-retrieval failure may request output recovery.
    #[serde(default)]
    pub obligation: FailureObligation,
}

/// Knowledge for the responsibility of this invocation. A queried run's state
/// belongs in `queried_subject_effect`, never in the query's own effect field.
/// `same_request_verified` concerns read/re-observation only in this policy;
/// it never authorizes replaying an effect or acquiring broader authority.
/// Gate always requires its predicate. Completion and Wait always require
/// completion knowledge; callers cannot weaken a CommandSpec by flipping flags.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("allOf" = [
    {
        "if": {"properties": {"contract": {"const": "gate"}}, "required": ["contract"]},
        "then": {"properties": {"required_condition": {"const": true}}}
    },
    {
        "if": {"properties": {"contract": {"enum": ["completion", "wait"]}}, "required": ["contract"]},
        "then": {"properties": {"required_completion": {"const": true}}}
    }
])))]
pub struct TypedFailureFacts {
    pub contract: CompletionContract,
    pub completion: CompletionFact,
    pub dispatch: DispatchStage,
    pub effect: EffectStatus,
    pub effect_resolution: EffectResolution,
    pub condition: ConditionStatus,
    pub output: OutputKnowledge,
    pub required_effect: bool,
    pub required_condition: bool,
    pub required_completion: bool,
    pub same_request_verified: bool,
    pub reporting_failed: bool,
    pub failures: Vec<TypedFailureFact>,
    /// Internal verification metadata, outside the public result envelope.
    /// Omission and explicit null both mean no queried-subject projection was
    /// supplied; neither is evidence that the subject had no effects.
    pub queried_subject_effect: Option<EffectStatus>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AssessmentReason {
    ContractMet,
    AcceptedDurably,
    InvalidInput,
    Unsupported,
    AuthorityDenied,
    StateConflict,
    ConfirmedFailure,
    UnknownRequiredFact,
    IncompleteContract,
    MissingDependency,
    ReportingFailure,
    InternalFailure,
}

/// Closed typed keys, not an expression language or provider supplied script.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AssessmentMatch {
    RequiredEffectUnknown,
    RequiredConditionUnknown,
    RequiredCompletionUnknown,
    AcceptedDurably,
    QueryMet,
    ContractMet,
    InvalidInput,
    Unsupported,
    AuthorityDenied,
    StateConflict,
    ConfirmedFailure,
    OutputDependency,
    OutputInternal,
    MissingDependency,
    IncompleteContract,
    ReportingFailure,
    InternalFailure,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RetryAssessmentPolicy {
    Never,
    AfterInput,
    AfterDependency,
    ReconcileOriginal,
    ReadSameRequestIfVerified,
    ObserveSameRequestIfVerified,
}

/// Recovery intent is not executable argv or authority. Public NextAction
/// projection must separately verify original identity, prerequisites and CAS.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RecoveryIntent {
    None,
    FixInput,
    InspectOriginal,
    RestoreDependency,
    ObtainAuthority,
    ReconcileOriginal,
    RepeatRead,
    WaitOriginal,
    RecoverOutput,
    PreserveAndReport,
    InspectSupport,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AssessmentRule {
    pub id: String,
    pub key: AssessmentMatch,
    pub reason: AssessmentReason,
    pub outcome: CommandOutcome,
    #[cfg_attr(feature = "schema", schemars(range(min = 0, max = 8)))]
    pub exit_code: u8,
    pub retry_policy: RetryAssessmentPolicy,
    pub recovery: RecoveryIntent,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AssessmentFallback {
    RejectInvalidFacts,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanSetExitPolicy {
    RequiredUnknownThenFirstNonzeroInputOrder,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AssessmentPolicy {
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^migra\.assessment_policy$"))
    )]
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u32,
    #[cfg_attr(
        feature = "schema",
        schemars(regex(
            pattern = r"^validate_facts_then_required_unknown_then_causal_minimum_then_typed_tiebreaker_then_exactly_one_key$"
        ))
    )]
    pub evaluation: String,
    pub fallback: AssessmentFallback,
    pub plan_set_exit: PlanSetExitPolicy,
    pub required_unknown_priority: Vec<AssessmentMatch>,
    pub causal_tiebreaker: Vec<FailureBasis>,
    pub rules: Vec<AssessmentRule>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExitAssessment {
    #[cfg_attr(feature = "schema", schemars(range(min = 0, max = 8)))]
    pub code: u8,
    pub reason: AssessmentReason,
    pub decisive_fact_indices: Vec<u32>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SemanticAssessment {
    pub outcome: CommandOutcome,
    pub effect_status: EffectStatus,
    pub condition_status: ConditionStatus,
    pub assessment: ExitAssessment,
    pub retry: Retry,
    pub recovery: RecoveryIntent,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AssessmentCase {
    pub id: String,
    pub source_case: String,
    pub justification: String,
    pub diagnostic_codes: Vec<String>,
    pub facts_profile: String,
    pub expected: SemanticAssessment,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AssessmentCaseCorpus {
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^migra\.assessment_cases$"))
    )]
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u32,
    pub provider_verified: bool,
    pub profiles: BTreeMap<String, TypedFailureFacts>,
    pub cases: Vec<AssessmentCase>,
}
