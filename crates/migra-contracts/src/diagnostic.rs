use crate::catalog::{ContextSlot, EvidenceSlot};
use crate::{
    ArtifactRef, BindingIdentity, BlobRef, Digest, EvidenceRef, HistoryKey, OpaqueId, Program,
    Revision, RuntimeProfileRef, UInt64Decimal,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DiagnosticCode(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^migra\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$"))
    )]
    pub String,
);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FailureCategory {
    Input,
    Unsupported,
    Authority,
    Conflict,
    Execution,
    Unknown,
    Incomplete,
    Dependency,
    Internal,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Phase {
    BeforeDispatch,
    Observation,
    Materialization,
    Reporting,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Retry {
    Never,
    SameRequest,
    ReconcileFirst,
    AfterInput,
    AfterDependency,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum UnavailableReason {
    NotCreated,
    NotObserved,
    Withheld,
    Unavailable,
    NotApplicable,
}

/// Per-code catalog schemas further constrain names, namespaces and enum values.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DiagnosticParameterValue {
    TextSafe {
        #[cfg_attr(
            feature = "schema",
            schemars(regex(pattern = r"^[^\x00-\x1F\x7F-\x9F]*$"))
        )]
        value: String,
    },
    IdRef {
        namespace: String,
        value: OpaqueId,
    },
    RevisionRef {
        value: Revision,
    },
    #[serde(rename = "uint_bounded")]
    UIntBounded {
        value: UInt64Decimal,
    },
    Enum {
        value: String,
    },
    Bool {
        value: bool,
    },
    PublicDigest {
        value: Digest,
    },
    Unavailable {
        reason: UnavailableReason,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CommandErrorSummary {
    pub category: FailureCategory,
    pub phase: Phase,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Location {
    None,
    JsonPointer {
        #[cfg_attr(
            feature = "schema",
            schemars(regex(pattern = r"^(|(/([^~/]|~[01])*)*)$"))
        )]
        pointer: String,
    },
    SourceSpan {
        span: SourceSpan,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceSpan {
    pub source: BlobRef,
    pub start_byte: UInt64Decimal,
    pub end_byte: UInt64Decimal,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DiagnosticScope {
    Invocation,
    Project {
        project_id: OpaqueId,
    },
    RegisteredTarget {
        target_id: OpaqueId,
    },
    Binding {
        identity: BindingIdentity,
    },
    Artifact {
        artifact: ArtifactRef,
    },
    Run {
        run_id: OpaqueId,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        effect_id: Option<OpaqueId>,
    },
    Store {
        authority: ArtifactRef,
    },
    Source {
        source: BlobRef,
    },
    Host {
        host_id: OpaqueId,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DiagnosticOrigin {
    Builtin {
        component: String,
    },
    External {
        profile: RuntimeProfileRef,
        provider_digest: Digest,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AuthorityScopeView {
    TargetHistory {
        key: HistoryKey,
    },
    TargetResource {
        identity: BindingIdentity,
    },
    ProjectCatalog {
        project_id: OpaqueId,
        catalog_id: OpaqueId,
    },
    RuntimeCatalog {
        catalog_id: OpaqueId,
    },
    SourcePublication {
        project_id: OpaqueId,
        operation_id: OpaqueId,
    },
    HostOperation {
        host_id: OpaqueId,
        operation_id: OpaqueId,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RequestLink {
    pub request_id: OpaqueId,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub operation_id: Option<OpaqueId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub run_id: Option<OpaqueId>,
    pub effect_ids: Vec<OpaqueId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub attempt_id: Option<OpaqueId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub session_generation: Option<OpaqueId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub expected_revision: Option<Revision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub observed_revision: Option<Revision>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DispatchKnowledge {
    NotApplicable,
    NotSent { evidence_refs: Vec<EvidenceRef> },
    Sent { evidence_refs: Vec<EvidenceRef> },
    MayHaveSent { evidence_refs: Vec<EvidenceRef> },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EffectKnowledge {
    None,
    NotStarted { evidence_refs: Vec<EvidenceRef> },
    Partial { evidence_refs: Vec<EvidenceRef> },
    Complete { evidence_refs: Vec<EvidenceRef> },
    Unknown { evidence_refs: Vec<EvidenceRef> },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ConditionKnowledge {
    NotChecked,
    Satisfied { evidence_refs: Vec<EvidenceRef> },
    Unsatisfied { evidence_refs: Vec<EvidenceRef> },
    Unknown { evidence_refs: Vec<EvidenceRef> },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MissingFactKind {
    AuthorityIdentity,
    AuthoritativeAbsence,
    CurrentAuthorization,
    DispatchConfirmation,
    EffectOutcome,
    Receipt,
    Output,
    ObservationCoverage,
    GuardRelease,
    OriginalSessionTerminal,
    OriginalRequestMapping,
    RequiredPredicate,
    DurableAcceptance,
    PublicationState,
    CompatibleProfile,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MissingFact {
    pub kind: MissingFactKind,
    pub scope: DiagnosticScope,
}

/// Slot state is separate from an observed value. A withheld identity is never
/// represented as an absent resource or as a made-up opaque ID.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "availability", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ContextSlotValue {
    Observed { value: Box<ContextObservedValue> },
    NotCreated,
    NotObserved,
    Withheld,
    Unavailable,
    NotApplicable,
}

/// The catalog associates each slot with its exact allowed value variant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ContextObservedValue {
    Identity {
        namespace: ContextSlot,
        value: OpaqueId,
    },
    Revision {
        value: Revision,
    },
    Artifact {
        value: ArtifactRef,
    },
    Source {
        value: BlobRef,
    },
    Location {
        value: Location,
    },
    Scope {
        value: DiagnosticScope,
    },
    Command {
        program: Program,
        #[cfg_attr(feature = "schema", schemars(inner(length(min = 1))))]
        path: Vec<String>,
    },
    Phase {
        value: Phase,
    },
    Timestamp {
        #[cfg_attr(feature = "schema", schemars(extend("format" = "date-time")))]
        value: String,
    },
    Profile {
        value: RuntimeProfileRef,
    },
    Binding {
        value: BindingIdentity,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "availability", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EvidenceSlotValue {
    Available {
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        evidence_refs: Vec<EvidenceRef>,
    },
    NotObserved,
    Unavailable,
    Withheld,
    NotApplicable,
}

/// Redacted public projection; absence never means an effect was not dispatched.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DiagnosticFactsDto {
    pub origin: DiagnosticOrigin,
    pub responsibility: DiagnosticScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub authority_scope: Option<AuthorityScopeView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub request: Option<RequestLink>,
    pub dispatch: DispatchKnowledge,
    pub effect: EffectKnowledge,
    pub condition: ConditionKnowledge,
    pub context_slots: BTreeMap<ContextSlot, ContextSlotValue>,
    pub evidence_slots: BTreeMap<EvidenceSlot, EvidenceSlotValue>,
    pub evidence_refs: Vec<EvidenceRef>,
    pub missing_facts: Vec<MissingFact>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("allOf" = [{
    "if": {"properties": {"severity": {"const": "error"}}, "required": ["severity"]},
    "then": {"required": ["error"], "properties": {"error": {"type": "object"}}}
}])))]
pub struct CommandDiagnostic {
    pub code: DiagnosticCode,
    pub severity: Severity,
    pub message: String,
    pub parameters: BTreeMap<String, DiagnosticParameterValue>,
    pub path: Location,
    pub related: Vec<Location>,
    pub redacted_details: BTreeMap<String, String>,
    pub scope: DiagnosticScope,
    pub retry: Retry,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub error: Option<CommandErrorSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub facts: Option<DiagnosticFactsDto>,
}
