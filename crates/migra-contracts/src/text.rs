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

/// Semantic styling/evidence classification, never a label to print.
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
    ExactRecoveryTokenOrSingleGraphemeOnly,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextStyleRule {
    /// Lead with a short outcome sentence, prefixed by a single status glyph:
    /// success ✓, accepted →, incomplete …, blocked !, failed ×, unknown ?.
    /// A glyph is supplementary; the sentence itself must convey the outcome.
    /// Optional real user names form one compact context caption, not fields.
    /// Explain only consequences relevant to the user's next decision. Indent
    /// context/explanation two cells, then separate an action paragraph with
    /// one blank line; executable advice indents four cells. At tiny widths,
    /// reduce indentation rather than inventing a minimum terminal width.
    /// Lists use at most three short columns and become prose records below
    /// the threshold. No label/value dump, boxes, boilerplate success footer,
    /// automatic pager, decorative emoji or tabs. User values retain Unicode.
    OutcomeSentenceCompactContextAndAction,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextColorRule {
    /// Optional bold outcome sentence/glyph only: success green, accepted cyan,
    /// incomplete/blocked/unknown yellow, failed red. Context and explanation
    /// use the terminal foreground, never faint text. Disabling SGR changes no
    /// words. Do not print an internal status word to add redundant emphasis.
    StatusAndHeadingOnlyNeverMeaningAlone,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextBudgetRule {
    /// Ordinary summaries aim for 1-6 lines; the default compact budget is 12
    /// final lines across both sinks. Omit optional detail before essential
    /// facts. Mandatory safety information or narrow reflow may exceed it.
    CompactSummaryPreserveSafetyAllowNarrowWrap,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TextOmissionRule {
    /// Preview up to five records in provider/input order. Include omitted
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
    /// Raw statuses/revisions, diagnostic codes, plan/run/request IDs and
    /// digests are absent from routine summaries. Retain exact values only
    /// when a comparison or recovery needs them; do not add a tracking footer.
    /// One plain-language primary cause goes to stderr, with a count/summary of
    /// further issues. Do not repeat the result headline as the diagnostic.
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
    /// Render only an offered, authorized-to-disclose next action. Command
    /// snippets use exact portable argv tokens [A-Za-z0-9_./:-]+. Otherwise
    /// describe the action and retain the original recovery token separately;
    /// never guess shell quoting, split a token, or rerun to get another format.
    OneAdvisoryActionPortableTokensOtherwiseDescribeNeverRerunForOutput,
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
    /// Plain LF-terminated sample. Headline/context/explanation form a compact
    /// paragraph. Only the action section starts a new paragraph. Sources/help
    /// retain their own layout. stdout/stderr never have a joint ordering.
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
    /// Meaning used for emphasis and conformance; never dumped as an enum word.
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
