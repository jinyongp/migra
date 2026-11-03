//! Static diagnostic catalog data. No loader, classifier, renderer, or provider lives here.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::diagnostic::{FailureCategory, Phase, Retry, Severity};

/// The human-maintained TOML source, expressed as a closed serializable contract.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CatalogSource {
    pub kind: String,
    pub api_version: u16,
    pub status: String,
    pub default_locale: String,
    pub facts_requirement: FactsRequirement,
    pub code_pattern: String,
    pub unknown_provider_code: String,
    pub unknown_consumer_code_policy: String,
    pub categories: Vec<FailureCategory>,
    pub phases: Vec<Phase>,
    pub template_contract: TemplateContract,
    pub parameter_types: BTreeMap<String, ParameterType>,
    pub context_slots: ContextSlots,
    pub contexts: BTreeMap<String, SlotProfile>,
    pub evidence_contract: EvidenceContract,
    pub evidence: BTreeMap<String, EvidenceProfile>,
    pub retry_policies: BTreeMap<String, RetryPolicy>,
    pub recovery_recipes: BTreeMap<String, RecoveryRecipe>,
    pub groups: BTreeMap<String, DiagnosticGroup>,
    pub diagnostics: BTreeMap<String, DiagnosticEntry>,
    pub legacy_mappings: Vec<LegacyMapping>,
    pub generation: GenerationContract,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TemplateContract {
    pub grammar: String,
    pub parameter_rule: String,
    pub escaping: String,
    pub localization: String,
    pub forbidden_values: Vec<String>,
    pub machine_branching: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParameterType {
    pub wire_kind: ParameterWireKind,
    pub validation: ParameterValidation,
    pub allow_unavailable: bool,
    pub description: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ParameterWireKind {
    TextSafe,
    IdRef,
    RevisionRef,
    UintBounded,
    Enum,
    Bool,
    PublicDigest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ParameterValidation {
    TrustedLabel,
    SchemaField,
    RegisteredDiagnosticCode,
    Unsigned64,
    ExactVersion,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ContextSlots {
    pub states: Vec<ContextAvailability>,
    pub observed_values: String,
    pub minimum: Vec<ContextSlot>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ContextAvailability {
    Observed,
    NotCreated,
    NotObserved,
    Withheld,
    Unavailable,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ContextSlot {
    Invocation,
    Command,
    Phase,
    ResponsibilityScope,
    Request,
    Project,
    SourceSnapshot,
    SourceLocation,
    Selection,
    BindingRevision,
    PhysicalIdentity,
    Operation,
    Authority,
    ExpectedRevision,
    ObservedRevision,
    Run,
    Effect,
    Attempt,
    SessionGeneration,
    Profile,
    Artifact,
    Closure,
    RuntimeRequirement,
    RuntimeCatalog,
    Query,
    Subject,
    Coverage,
    ObservedAt,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SlotProfile {
    pub slots: Vec<ContextSlot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EvidenceContract {
    pub states: Vec<EvidenceAvailability>,
    pub available: String,
    pub unknown_rule: String,
    pub scope: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EvidenceAvailability {
    Available,
    NotObserved,
    Unavailable,
    Withheld,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSlot {
    ValidatedContract,
    ViolationLocation,
    DispatchBoundary,
    SourceSnapshot,
    ValidationResult,
    RequestedSelection,
    ResolvedBinding,
    IdentityObservation,
    RequiredPermission,
    PolicyRevision,
    AuthorizationDecision,
    ExpectedRevision,
    ObservedRevision,
    OriginalRequestMapping,
    MutationBoundary,
    OriginalMapping,
    EffectObservation,
    ReceiptObservation,
    GuardObservation,
    OutputObservation,
    ExpectedDigest,
    ObservedDigest,
    PublicationBoundary,
    CatalogObservation,
    ReleaseOrRuntimeRequirement,
    TrustObservation,
    MaterializationBoundary,
    SelectionRevision,
    PinObservation,
    QueryScope,
    ObservedAt,
    AuthorityRevision,
    Coverage,
    OriginalSubjectObservation,
    OriginalResult,
    OutputBoundary,
    RedactionDecision,
    LastConfirmedBoundary,
    InvariantId,
    ProtectedIncidentRef,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EvidenceProfile {
    pub slots: Vec<EvidenceSlot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RetryPolicy {
    pub eligible: Vec<Retry>,
    pub rule: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RecoveryRecipe {
    pub steps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DiagnosticGroup {
    pub owner: String,
    pub category: FailureCategory,
    pub default_severity: Severity,
    pub allowed_severities: Vec<Severity>,
    pub severity_policy: SeverityPolicy,
    pub context: String,
    pub evidence: String,
    pub retry_policy: String,
    pub recovery_recipes: Vec<String>,
    pub phases: Vec<Phase>,
}

/// One group reference plus explicit overrides; no recursive inheritance is possible.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DiagnosticEntry {
    pub group: String,
    pub summary: String,
    pub template: String,
    pub parameters: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub category: Option<FailureCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub default_severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub allowed_severities: Option<Vec<Severity>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub severity_policy: Option<SeverityPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub retry_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub recovery_recipes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub phases: Option<Vec<Phase>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LegacyMapping {
    pub source_namespace: NativeNamespace,
    pub source_code: String,
    pub predicate: MappingPredicate,
    pub target: String,
    pub parameter_sources: BTreeMap<String, ParameterSource>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NativeNamespace {
    PlanningDiagnostic,
    FoundationReason,
    CatalogReason,
    PlatformReason,
    ReleaseReason,
    DriverReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MappingPredicate {
    DeclaredInputViolation,
    ExactSchemaViolation,
    UnsupportedAdapterOperation,
    UnsupportedAdapterProfile,
    CurrentAuthorityDenied,
    RequiredCredentialUnavailable,
    FixedTargetIdentityMismatch,
    ExpectedRevisionMismatch,
    GuardNotAcquired,
    ExactDependencyUnavailable,
    OriginalEvidenceOutsideRetention,
    LockedProviderProtocolViolation,
    InputBudgetBeforeDispatch,
    PossibleEffectAfterDispatch,
    OriginalObservationUnavailable,
    UnexpectedInternalFailure,
    RetainedRemovalTombstone,
    ApplicableCliPinMismatch,
    CursorSnapshotNotRetained,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ParameterSource {
    DeclaredContract,
    DeclaredSchema,
    DeclaredOperation,
    LockedProfile,
    DeclaredAction,
    DeclaredDependency,
    LockedProtocol,
    DeclaredBudget,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct GenerationContract {
    pub planned_outputs: Vec<String>,
    pub validation: Vec<String>,
    pub implemented: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SeverityPolicy {
    ErrorOnly,
    SubjectObservationOnly,
    PartialQueryOnly,
    ReportingFailure,
    InternalFailure,
}

/// Every registered public diagnostic carries explicit slot availability,
/// including pre-dispatch errors whose request/effect identities do not yet exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FactsRequirement {
    Required,
}
