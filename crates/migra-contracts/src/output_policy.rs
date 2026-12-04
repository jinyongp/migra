//! Pure output policy evaluation. Transport observations never become effect
//! evidence and partial writes never advance an authority event cursor.
use crate::{classifier::AssessmentError as Error, *};

#[cfg(test)]
#[path = "output_policy_tests.rs"]
mod tests;

const PRIORITY: [OutputRuleKey; 11] = [
    OutputRuleKey::Interrupted,
    OutputRuleKey::Killed,
    OutputRuleKey::OutOfMemory,
    OutputRuleKey::StdoutFailedAfterPrefix,
    OutputRuleKey::StdoutFailedBeforeWrite,
    OutputRuleKey::StderrFailed,
    OutputRuleKey::AmbiguousFormat,
    OutputRuleKey::UnsupportedJsonl,
    OutputRuleKey::UnavailableInput,
    OutputRuleKey::RejectedInput,
    OutputRuleKey::Normal,
];
pub struct OutputPolicyEngine {
    policy: OutputPolicy,
}
fn safe(rule: &OutputRule) -> bool {
    let (mode, stdout, envelope, stderr, exit, dispatch, recovery) = match rule.key {
        OutputRuleKey::Normal => (
            OutputModePolicy::SelectedOrDefault,
            StdoutPolicy::ModePayload,
            FinalEnvelopePolicy::ByMode,
            StderrPolicy::ProgressAndSafeDiagnostics,
            OutputExitPolicy::PreserveAssessment,
            OutputDispatchPolicy::OriginalAuthorizationRequired,
            OutputRecoveryPolicy::None,
        ),
        OutputRuleKey::AmbiguousFormat => (
            OutputModePolicy::TextFallback,
            StdoutPolicy::ModePayload,
            FinalEnvelopePolicy::Never,
            StderrPolicy::MinimalSafeDiagnosticAndRecovery,
            OutputExitPolicy::InputRejected,
            OutputDispatchPolicy::Forbidden,
            OutputRecoveryPolicy::FixInput,
        ),
        OutputRuleKey::UnsupportedJsonl => (
            OutputModePolicy::SelectedOrDefault,
            StdoutPolicy::NoWrite,
            FinalEnvelopePolicy::Never,
            StderrPolicy::MinimalSafeDiagnosticAndRecovery,
            OutputExitPolicy::InputRejected,
            OutputDispatchPolicy::Forbidden,
            OutputRecoveryPolicy::FixInput,
        ),
        OutputRuleKey::RejectedInput => (
            OutputModePolicy::SelectedOrDefault,
            StdoutPolicy::NoWriteForJsonlOtherwiseModePayload,
            FinalEnvelopePolicy::ByMode,
            StderrPolicy::MinimalSafeDiagnosticAndRecovery,
            OutputExitPolicy::InputRejected,
            OutputDispatchPolicy::Forbidden,
            OutputRecoveryPolicy::FixInput,
        ),
        OutputRuleKey::UnavailableInput => (
            OutputModePolicy::SelectedOrDefault,
            StdoutPolicy::NoWriteForJsonlOtherwiseModePayload,
            FinalEnvelopePolicy::ByMode,
            StderrPolicy::MinimalSafeDiagnosticAndRecovery,
            OutputExitPolicy::PreserveAssessment,
            OutputDispatchPolicy::Forbidden,
            OutputRecoveryPolicy::FixInput,
        ),
        OutputRuleKey::StdoutFailedBeforeWrite
        | OutputRuleKey::StdoutFailedAfterPrefix
        | OutputRuleKey::StderrFailed => (
            OutputModePolicy::SelectedOrDefault,
            if rule.key == OutputRuleKey::StdoutFailedBeforeWrite {
                StdoutPolicy::NoWrite
            } else {
                StdoutPolicy::PreserveWrittenPrefix
            },
            FinalEnvelopePolicy::NeverAppend,
            StderrPolicy::MinimalSafeDiagnosticAndRecovery,
            OutputExitPolicy::ReportingFailureUnlessNonzero,
            OutputDispatchPolicy::NoRedispatch,
            OutputRecoveryPolicy::OriginalResultOrCompleteEventCursor,
        ),
        OutputRuleKey::Interrupted | OutputRuleKey::Killed | OutputRuleKey::OutOfMemory => (
            OutputModePolicy::SelectedOrDefault,
            StdoutPolicy::MayBeAbsent,
            FinalEnvelopePolicy::NotGuaranteed,
            StderrPolicy::NoGuarantee,
            OutputExitPolicy::HostTermination,
            OutputDispatchPolicy::NoRedispatch,
            OutputRecoveryPolicy::InspectOriginal,
        ),
    };
    (
        rule.mode,
        rule.stdout,
        rule.final_envelope,
        rule.stderr,
        rule.exit,
        rule.dispatch,
        rule.recovery,
    ) == (mode, stdout, envelope, stderr, exit, dispatch, recovery)
}
fn matches(key: OutputRuleKey, facts: &OutputFacts) -> bool {
    match key {
        OutputRuleKey::Normal => true,
        OutputRuleKey::Interrupted => facts.termination == OutputTermination::Interrupted,
        OutputRuleKey::Killed => facts.termination == OutputTermination::Killed,
        OutputRuleKey::OutOfMemory => facts.termination == OutputTermination::OutOfMemory,
        OutputRuleKey::StdoutFailedBeforeWrite => facts.stdout == StdoutState::FailedBeforeWrite,
        OutputRuleKey::StdoutFailedAfterPrefix => facts.stdout == StdoutState::FailedAfterPrefix,
        OutputRuleKey::StderrFailed => facts.stderr_failed,
        OutputRuleKey::AmbiguousFormat => facts.selection == FormatSelection::Ambiguous,
        OutputRuleKey::UnsupportedJsonl => {
            facts.selection == FormatSelection::Jsonl
                && facts.command != OutputCommandSupport::RunEvents
        }
        OutputRuleKey::RejectedInput => facts.input == OutputInputState::Rejected,
        OutputRuleKey::UnavailableInput => facts.input == OutputInputState::Unavailable,
    }
}
fn facts(value: &OutputFacts) -> Result<(), Error> {
    if value.stderr_failed && value.stderr_available {
        return Err(Error::InvalidFacts(
            "A failed stderr sink cannot remain available.",
        ));
    }
    if value.assessed_exit > 8 {
        return Err(Error::InvalidFacts("Invalid output assessment exit."));
    }
    let syntax = value.input == OutputInputState::Rejected
        || value.selection == FormatSelection::Ambiguous
        || (value.selection == FormatSelection::Jsonl
            && value.command != OutputCommandSupport::RunEvents);
    if syntax && (value.assessed_exit != 2 || value.effect_status != EffectStatus::None) {
        return Err(Error::InvalidFacts(
            "Syntax/format rejection must retain input assessment and no invocation effect.",
        ));
    }
    if value.input == OutputInputState::Unavailable
        && (value.assessed_exit == 0 || value.effect_status != EffectStatus::None)
    {
        return Err(Error::InvalidFacts(
            "Unavailable admission input cannot imply success or target effects.",
        ));
    }
    let cursor =
        value.last_complete_event_cursor.is_some() || value.incomplete_event_cursor.is_some();
    if cursor
        && (value.selection != FormatSelection::Jsonl
            || value.command != OutputCommandSupport::RunEvents
            || value.input != OutputInputState::Parsed)
    {
        return Err(Error::InvalidFacts(
            "An event cursor requires an admitted authority event stream.",
        ));
    }
    if value.incomplete_event_cursor.is_some()
        && (value.stdout != StdoutState::FailedAfterPrefix
            || value.incomplete_event_cursor == value.last_complete_event_cursor)
    {
        return Err(Error::InvalidFacts(
            "A partial event cannot become the last complete event.",
        ));
    }
    if [
        value.last_complete_event_cursor.as_ref(),
        value.incomplete_event_cursor.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|id| id.0.is_empty() || id.0.chars().any(char::is_control))
    {
        return Err(Error::InvalidFacts(
            "An event cursor must retain its valid original identity.",
        ));
    }
    Ok(())
}
impl OutputPolicyEngine {
    pub fn builtin() -> Result<Self, Error> {
        #[derive(serde::Deserialize)]
        struct Image {
            output: OutputPolicy,
        }
        let image: Image = serde_json::from_str(include_str!("../catalog/registry.json"))
            .map_err(|_| Error::InvalidPolicy)?;
        Self::new(image.output)
    }
    pub fn new(policy: OutputPolicy) -> Result<Self, Error> {
        if policy.kind != "migra.output_policy"
            || policy.api_version != 1
            || policy.default_mode != OutputMode::Text
            || policy.priority != PRIORITY
            || policy.rules.len() != PRIORITY.len()
            || PRIORITY
                .iter()
                .any(|key| policy.rules.iter().filter(|rule| rule.key == *key).count() != 1)
            || policy.rules.iter().any(|rule| !safe(rule))
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self { policy })
    }
    pub fn assess(&self, value: &OutputFacts) -> Result<OutputDirective, Error> {
        facts(value)?;
        let rule = self
            .policy
            .priority
            .iter()
            .find(|key| matches(**key, value))
            .and_then(|key| self.policy.rules.iter().find(|rule| rule.key == *key))
            .ok_or(Error::InvalidPolicy)?;
        let mode = match rule.mode {
            OutputModePolicy::TextFallback => OutputMode::Text,
            OutputModePolicy::SelectedOrDefault => match value.selection {
                FormatSelection::Default | FormatSelection::Ambiguous => self.policy.default_mode,
                FormatSelection::Text => OutputMode::Text,
                FormatSelection::Json => OutputMode::Json,
                FormatSelection::Jsonl => OutputMode::Jsonl,
            },
        };
        let payload = match mode {
            OutputMode::Text if value.assessed_exit != 0 => StdoutDisposition::Empty,
            OutputMode::Text => StdoutDisposition::TextResult,
            OutputMode::Json => StdoutDisposition::JsonEnvelopeDocument,
            OutputMode::Jsonl => StdoutDisposition::RunEventLines,
        };
        let stdout = match rule.stdout {
            StdoutPolicy::ModePayload => payload,
            StdoutPolicy::NoWriteForJsonlOtherwiseModePayload if mode != OutputMode::Jsonl => {
                payload
            }
            StdoutPolicy::NoWriteForJsonlOtherwiseModePayload | StdoutPolicy::NoWrite => {
                StdoutDisposition::Empty
            }
            StdoutPolicy::PreserveWrittenPrefix => StdoutDisposition::WrittenPrefixOnly,
            StdoutPolicy::MayBeAbsent => StdoutDisposition::MayBeAbsent,
        };
        let final_envelope = match rule.final_envelope {
            FinalEnvelopePolicy::ByMode if mode == OutputMode::Json => {
                EnvelopeDisposition::ExactlyOneIfWriteSucceeds
            }
            FinalEnvelopePolicy::ByMode | FinalEnvelopePolicy::Never => EnvelopeDisposition::Never,
            FinalEnvelopePolicy::NeverAppend => EnvelopeDisposition::NeverAppend,
            FinalEnvelopePolicy::NotGuaranteed => EnvelopeDisposition::NotGuaranteed,
        };
        let stderr = if !value.stderr_available {
            StderrDisposition::Unavailable
        } else {
            match rule.stderr {
                StderrPolicy::ProgressAndSafeDiagnostics => {
                    StderrDisposition::ProgressAndSafeDiagnostics
                }
                StderrPolicy::MinimalSafeDiagnosticAndRecovery => {
                    StderrDisposition::MinimalSafeDiagnosticAndRecovery
                }
                StderrPolicy::NoGuarantee => StderrDisposition::NoGuarantee,
            }
        };
        let exit = match rule.exit {
            OutputExitPolicy::PreserveAssessment => OutputExitExpectation::Assessed {
                code: value.assessed_exit,
            },
            OutputExitPolicy::InputRejected => OutputExitExpectation::Assessed { code: 2 },
            OutputExitPolicy::ReportingFailureUnlessNonzero => OutputExitExpectation::Assessed {
                code: if value.assessed_exit == 0 {
                    1
                } else {
                    value.assessed_exit
                },
            },
            OutputExitPolicy::HostTermination => OutputExitExpectation::HostDefined,
        };
        let recovery = match rule.recovery {
            OutputRecoveryPolicy::None => OutputRecovery::None,
            OutputRecoveryPolicy::FixInput => OutputRecovery::FixInput,
            OutputRecoveryPolicy::InspectOriginal => OutputRecovery::InspectOriginal,
            OutputRecoveryPolicy::OriginalResultOrCompleteEventCursor
                if mode == OutputMode::Jsonl =>
            {
                OutputRecovery::ReconnectFromCompleteCursor
            }
            OutputRecoveryPolicy::OriginalResultOrCompleteEventCursor => {
                OutputRecovery::RecoverOriginalResult
            }
        };
        let recovery_cursor = if mode == OutputMode::Jsonl
            && matches!(
                recovery,
                OutputRecovery::ReconnectFromCompleteCursor | OutputRecovery::InspectOriginal
            ) {
            value.last_complete_event_cursor.clone()
        } else {
            None
        };
        Ok(OutputDirective {
            mode,
            stdout,
            final_envelope,
            stderr,
            progress: if !value.quiet && stderr == StderrDisposition::ProgressAndSafeDiagnostics {
                ProgressDisposition::StderrOnly
            } else {
                ProgressDisposition::Suppressed
            },
            exit,
            dispatch: rule.dispatch,
            recovery,
            effect_status: value.effect_status,
            recovery_cursor,
        })
    }
}
