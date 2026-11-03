//! Human presentation contract, not a renderer or a stable parsing interface.
//!
//! Text summarizes the existing result; it never reassesses effects, launches
//! recovery, or fetches more data. Screen samples are independently authored
//! expectations, not evidence that a provider emitted these bytes.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextSection {
    Headline,
    Scope,
    Result,
    Diagnostics,
    Next,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextStatus {
    Ok,
    Accepted,
    Incomplete,
    Blocked,
    Failed,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextProfile {
    Summary,
    List,
    Events,
    Help,
    /// Explicitly requested generated source is verbatim stdout, with no status
    /// header or summary width/line budget. Diagnostics stay on stderr. This
    /// preserves shell syntax; it never exposes a Debug/DTO representation.
    Content,
}

/// Host observations for each sink, not process-global environment discovery.
/// Unknown/zero columns use the profile fallback. `no_color` suppresses auto
/// color; explicit `--color` overrides it. Machine output always stays plain.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TextPresentationContext {
    pub stdout_is_terminal: bool,
    pub stderr_is_terminal: bool,
    pub stdout_columns: Option<u16>,
    pub stderr_columns: Option<u16>,
    pub no_color: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextWidthRule {
    SinkColumnsMinusOneCappedAtPreferred,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextWrapRule {
    WordsThenGraphemesAmbiguousWidthOne,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextOverflowRule {
    /// At extremely small widths the complete status word may occupy its own
    /// line, even when the terminal is narrower than that word. This bounded
    /// exception preserves meaning without pretending the viewport is wider.
    ExactRecoveryTokenStatusWordOrSingleGraphemeOnly,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextStyleRule {
    /// Headline is STATUS + two spaces + a short sentence. Nonempty sections
    /// have one blank line between them. Labels occupy twelve display cells
    /// plus one separator; continuation/stacked values indent up to two cells,
    /// reserving at least one cell for content. A headline status may occupy
    /// its own line when status plus two spaces will not fit.
    /// Below the threshold, labels stack above values. Lists have at most three
    /// short columns and become stacked records when those columns do not fit.
    /// No boxes, vertical borders, decorative emoji, automatic pager or tabs.
    AsciiStatusWordsAlignedLabelsNoBorders,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextColorRule {
    /// Optional bold headline/status only: OK green, ACCEPTED cyan,
    /// INCOMPLETE/BLOCKED/UNKNOWN yellow, FAILED red. Body and labels retain the
    /// terminal foreground, never faint text. Disabling SGR changes no words.
    StatusAndHeadingOnlyNeverMeaningAlone,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextBudgetRule {
    /// Ordinary summaries aim for 6-12 lines; the default compact budget is 24
    /// final lines across both sinks. Omit optional detail before essential
    /// facts. Mandatory safety information or narrow reflow may exceed it.
    CompactSummaryPreserveSafetyAllowNarrowWrap,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextOmissionRule {
    /// Preview up to eight records in provider/input order. Include omitted
    /// counts and all relevant failure/unknown counts from the returned page.
    /// Next-page availability is separate from local preview omission. Never
    /// infer a global total or hide an unavailable scope as an empty result.
    ReturnedPageCountsAndReadOnlyContinuationNeverInventTotal,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextSafetyRule {
    PreservePartialUnknownAcceptanceAndObservedSubjectState,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextDetailRule {
    /// Show scope only when supplied by the result. For example, RunData has
    /// a plan ID, but no inline environment/target or per-step counts; rendering
    /// it must not invent those facts or perform a plan/target lookup for them.
    /// Escape C0/C1, ESC, forged line breaks, bidi overrides and bidi isolates
    /// in user values before measuring/wrapping; redact secrets first.
    /// Diagnostic prose comes first, with the stable code on a secondary line.
    TaskFactsAndRecoveryOnlyNoDtoDebugSecretsOrImplicitFetch,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextChannelRule {
    StandaloneStdoutResultStderrDiagnosticsNoCrossStreamOrder,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextProgressRule {
    AppendOnlyStageChangesOnStderrQuietSuppressesProgressOnly,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextActionRule {
    OneAdvisoryActionExactArgvOnlyWhenShellKnownNeverRerunForOutput,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TextCommandProfile {
    pub commands: Vec<String>,
    pub profile: TextProfile,
}

/// Soft compactness budgets apply to summaries, not explicit help/content or
/// an unbounded event stream. Mandatory uncertainty, partial effects, omitted
/// counts and original recovery identity outrank the line budget. A formatter
/// may not truncate an exact recovery token to satisfy the preferred width.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TextPolicy {
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u32,
    pub section_order: Vec<TextSection>,
    pub preferred_columns: u16,
    pub stack_below_columns: u16,
    pub label_columns: u16,
    pub indent_columns: u16,
    pub summary_line_budget: u16,
    pub preview_rows: u16,
    pub diagnostic_limit: u16,
    pub next_action_limit: u16,
    pub width: TextWidthRule,
    pub wrap: TextWrapRule,
    pub overflow: TextOverflowRule,
    pub style: TextStyleRule,
    pub color: TextColorRule,
    pub budget: TextBudgetRule,
    pub omissions: TextOmissionRule,
    pub safety: TextSafetyRule,
    pub details: TextDetailRule,
    pub channels: TextChannelRule,
    pub progress: TextProgressRule,
    pub actions: TextActionRule,
    pub command_profiles: Vec<TextCommandProfile>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextStream {
    Stdout,
    Stderr,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TextBlock {
    pub section: TextSection,
    /// Plain LF-terminated sample; one blank line separates nonempty blocks.
    pub text: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TextRequiredFact {
    pub stream: TextStream,
    pub text: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TextWidthException {
    pub stream: TextStream,
    /// Exact indivisible recovery token, never an entire prose line/command.
    pub token: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TextScreenSample {
    pub id: String,
    pub justification: String,
    /// Registry command ID, or absent for commandless invocation failures.
    pub command: Option<String>,
    pub status: TextStatus,
    pub context: TextPresentationContext,
    pub quiet: bool,
    pub stdout: Vec<TextBlock>,
    pub stderr: Vec<TextBlock>,
    /// Independently authored stage notices, never a result or receipt.
    pub progress: Vec<String>,
    pub required_facts: Vec<TextRequiredFact>,
    pub forbidden_text: Vec<String>,
    pub width_exceptions: Vec<TextWidthException>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TextScreenCorpus {
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u32,
    pub provider_verified: bool,
    pub samples: Vec<TextScreenSample>,
}
