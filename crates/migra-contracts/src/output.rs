//! Output transport definitions and declarative policy, without an emitter.

use crate::{EffectStatus, OpaqueId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputMode {
    Text,
    Json,
    Jsonl,
}

/// `Ambiguous` covers repeated, contradictory, or incomplete format options.
/// The original argument bytes are deliberately absent from this contract.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FormatSelection {
    Default,
    Text,
    Json,
    Jsonl,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputCommandSupport {
    Ordinary,
    RunEvents,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputInputState {
    Parsed,
    Rejected,
    /// Required input could not be obtained. Preserve the typed authority,
    /// dependency, conflict or internal assessment instead of forcing syntax exit2.
    Unavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputTermination {
    Normal,
    Interrupted,
    Killed,
    OutOfMemory,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StdoutState {
    Available,
    FailedBeforeWrite,
    FailedAfterPrefix,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OutputFacts {
    pub selection: FormatSelection,
    pub command: OutputCommandSupport,
    pub input: OutputInputState,
    pub termination: OutputTermination,
    pub stdout: StdoutState,
    pub stderr_available: bool,
    /// Actual failed write/flush, distinct from an absent optional stderr sink.
    #[serde(default)]
    pub stderr_failed: bool,
    pub quiet: bool,
    /// This never selects a machine output mode automatically.
    pub stdout_is_terminal: bool,
    #[cfg_attr(feature = "schema", schemars(range(min = 0, max = 8)))]
    pub assessed_exit: u8,
    pub effect_status: EffectStatus,
    /// The consumer's complete checkpoint or original explicit resume cursor.
    /// Successful Write/flush alone does not prove the consumer received/parses
    /// a line and must not manufacture a new recovery checkpoint.
    pub last_complete_event_cursor: Option<OpaqueId>,
    /// A truncated line cannot advance the recovery cursor.
    pub incomplete_event_cursor: Option<OpaqueId>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputRuleKey {
    Normal,
    AmbiguousFormat,
    UnsupportedJsonl,
    RejectedInput,
    UnavailableInput,
    StdoutFailedBeforeWrite,
    StdoutFailedAfterPrefix,
    StderrFailed,
    Interrupted,
    Killed,
    OutOfMemory,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputModePolicy {
    SelectedOrDefault,
    TextFallback,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StdoutPolicy {
    ModePayload,
    NoWriteForJsonlOtherwiseModePayload,
    NoWrite,
    PreserveWrittenPrefix,
    MayBeAbsent,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FinalEnvelopePolicy {
    ByMode,
    Never,
    NeverAppend,
    NotGuaranteed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StderrPolicy {
    ProgressAndSafeDiagnostics,
    MinimalSafeDiagnosticAndRecovery,
    NoGuarantee,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputExitPolicy {
    PreserveAssessment,
    InputRejected,
    ReportingFailureUnlessNonzero,
    HostTermination,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputDispatchPolicy {
    OriginalAuthorizationRequired,
    Forbidden,
    NoRedispatch,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputRecoveryPolicy {
    None,
    FixInput,
    OriginalResultOrCompleteEventCursor,
    InspectOriginal,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OutputRule {
    pub key: OutputRuleKey,
    pub mode: OutputModePolicy,
    pub stdout: StdoutPolicy,
    pub final_envelope: FinalEnvelopePolicy,
    pub stderr: StderrPolicy,
    pub exit: OutputExitPolicy,
    pub dispatch: OutputDispatchPolicy,
    pub recovery: OutputRecoveryPolicy,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TransportEvidencePolicy {
    NeverInferEffectOrCompletionFromOutput,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum JsonlAuthorityPolicy {
    AuthorityEventsOnlyNoSyntheticTerminal,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MachineFramingPolicy {
    Utf8JsonDocumentLfAndJsonlOneValuePerLineNoDecoration,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum QuietPolicy {
    SuppressProgressOnly,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PublicTextPolicy {
    EscapeTerminalControlsAndRedactBeforeProjection,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OutputPolicy {
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u32,
    pub default_mode: OutputMode,
    pub priority: Vec<OutputRuleKey>,
    pub machine_framing: MachineFramingPolicy,
    pub jsonl_authority: JsonlAuthorityPolicy,
    pub evidence: TransportEvidencePolicy,
    pub quiet: QuietPolicy,
    pub public_text: PublicTextPolicy,
    pub rules: Vec<OutputRule>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StdoutDisposition {
    TextResult,
    JsonEnvelopeDocument,
    RunEventLines,
    Empty,
    WrittenPrefixOnly,
    MayBeAbsent,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EnvelopeDisposition {
    ExactlyOneIfWriteSucceeds,
    Never,
    NeverAppend,
    NotGuaranteed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StderrDisposition {
    ProgressAndSafeDiagnostics,
    MinimalSafeDiagnosticAndRecovery,
    Unavailable,
    NoGuarantee,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ProgressDisposition {
    StderrOnly,
    Suppressed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputExitExpectation {
    Assessed {
        #[cfg_attr(feature = "schema", schemars(range(min = 0, max = 8)))]
        code: u8,
    },
    HostDefined,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputRecovery {
    None,
    FixInput,
    RecoverOriginalResult,
    ReconnectFromCompleteCursor,
    InspectOriginal,
}

/// Conformance expectation, not a receipt proving that bytes were delivered.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OutputDirective {
    pub mode: OutputMode,
    pub stdout: StdoutDisposition,
    pub final_envelope: EnvelopeDisposition,
    pub stderr: StderrDisposition,
    pub progress: ProgressDisposition,
    pub exit: OutputExitExpectation,
    pub dispatch: OutputDispatchPolicy,
    pub recovery: OutputRecovery,
    pub effect_status: EffectStatus,
    pub recovery_cursor: Option<OpaqueId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OutputCase {
    pub id: String,
    pub justification: String,
    pub facts_profile: String,
    pub expected: OutputDirective,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OutputCaseCorpus {
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u32,
    pub provider_verified: bool,
    pub profiles: BTreeMap<String, OutputFacts>,
    pub cases: Vec<OutputCase>,
}
