//! Closed, evidence-dependent native error interpretation declarations.
//! No mapper, classifier, renderer, provider, or retry executor is implemented.

use crate::DiagnosticCode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ErrorMappingCatalog {
    pub kind: String,
    pub api_version: u16,
    pub status: MappingStatus,
    /// The one existing outcome/effect/exit precedence policy. This registry
    /// cannot replace it with a native-code-to-exit lookup table.
    pub assessment_policy: String,
    pub diagnostic_catalog: String,
    pub selection: DiagnosticSelection,
    pub supplied_diagnostics: SuppliedDiagnosticPolicy,
    pub unrecognized_reason: DiagnosticCode,
    pub invalid_claim: DiagnosticCode,
    pub invariants: Vec<MappingInvariant>,
    pub families: Vec<NativeErrorFamily>,
    /// A listed family's subject must be supplied, and both its variant and
    /// subject bounds must admit the claim. No default-to-user-input exists.
    pub contextual_candidates: Vec<ContextualDiagnosticCandidates>,
    pub carriers: Vec<ErrorCarrier>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MappingStatus {
    Specified,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DiagnosticSelection {
    /// Only when there is no supplied public diagnostic: candidates bound a
    /// proposed native-reason fallback. Order is immaterial; a variant alone
    /// cannot select the first candidate or determine outcome/effect/retry.
    NativeFallbackProposalWithScopedEvidence,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SuppliedDiagnosticPolicy {
    /// A coarse native reason does not erase valid detailed public claims.
    /// Validate catalog membership, parameters, phase, scope and evidence;
    /// preserve the validated claims without applying native fallback bounds.
    ValidateAndPreserveRegisteredScopedClaims,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MappingFact {
    ResponsibilityScope,
    Phase,
    OriginalIdentity,
    DispatchBoundary,
    EffectKnowledge,
    SubjectKind,
    ValidationEvidence,
    ExpectedAndObservedRevision,
    DependencyIdentity,
    AuthorityDecision,
    PublicationBoundary,
    ObservationScope,
    OutputBoundary,
    TrustEvidence,
    RequiredObligations,
    SupplierClaimEvidence,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MappingInvariant {
    ValidateCatalogParametersContextAndEvidence,
    PreserveOriginalIdentityAndRecovery,
    PreserveEffectKnowledge,
    UnknownMutationRequiresReconciliation,
    ObservationFailurePreservesQueriedSubject,
    ReportingFailureNeverRedispatchesProducer,
    NoRetryOrExitFromNativeCodeAlone,
    PartialOutcomeRetainsEveryMember,
    NativeTextAndOsCodesAreNotPublicMessages,
    ProtocolErrorDoesNotProveNoEffect,
    AssessmentPolicyOwnsPrecedence,
    MissingEvidenceNeverProvesRejectionOrRollback,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NativeErrorFamily {
    pub id: String,
    /// Repository-relative source and exact declaration name, checked via AST.
    pub source: String,
    pub item: String,
    pub required_facts: Vec<MappingFact>,
    pub policy: NativeVariantPolicy,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum NativeVariantPolicy {
    Mapped {
        variants: BTreeMap<String, NativeVariantMapping>,
    },
    /// Exact mirrored variant sets only. This is not wildcard inheritance.
    Mirror { family: String },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NativeVariantMapping {
    #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))]
    pub candidates: Vec<DiagnosticCode>,
    pub required_facts: Vec<MappingFact>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ContextualDiagnosticCandidates {
    pub family: String,
    pub subject: MappingSubject,
    pub candidates: Vec<DiagnosticCode>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MappingSubject {
    UserInput,
    FixedArtifact,
    ProviderMessage,
    ResultEncoding,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ErrorCarrier {
    pub source: String,
    pub item: String,
    pub kind: ErrorCarrierKind,
    pub required_facts: Vec<MappingFact>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ErrorCarrierKind {
    /// Diagnostics are already public claims; validate registry membership,
    /// parameters and scoped evidence. There is no invented native enum.
    PreDispatchDiagnosticClaims,
    /// An i32 JSON-RPC error code is protocol metadata, not a business error
    /// enum, durable rejection receipt, outcome, effect, or retry instruction.
    ProtocolNumericWithOptionalDiagnostic,
}
