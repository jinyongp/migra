//! Verification-only interpretation shared by output and failure scenarios.
//! No product crate links this helper or gains a renderer or dispatcher.

use migra_contracts::*;

pub const POLICY: &str = include_str!("../../policy/output-rules.toml");
pub const KEYS: [OutputRuleKey; 11] = [
    OutputRuleKey::Normal,
    OutputRuleKey::AmbiguousFormat,
    OutputRuleKey::UnsupportedJsonl,
    OutputRuleKey::RejectedInput,
    OutputRuleKey::UnavailableInput,
    OutputRuleKey::StdoutFailedBeforeWrite,
    OutputRuleKey::StdoutFailedAfterPrefix,
    OutputRuleKey::StderrFailed,
    OutputRuleKey::Interrupted,
    OutputRuleKey::Killed,
    OutputRuleKey::OutOfMemory,
];

pub fn load_policy() -> Result<OutputPolicy, String> {
    let value = super::catalog_support::toml_value(POLICY)?;
    let policy =
        serde_json::from_value(value).map_err(|error| format!("output policy: {error}"))?;
    validate_policy(&policy)?;
    Ok(policy)
}

fn unique<T: PartialEq>(values: &[T]) -> bool {
    values
        .iter()
        .enumerate()
        .all(|(index, value)| !values[..index].contains(value))
}

pub fn validate_policy(policy: &OutputPolicy) -> Result<(), String> {
    if policy.kind != "migra.output_policy"
        || policy.api_version != 1
        || policy.default_mode != OutputMode::Text
    {
        return Err("invalid policy identity/default".into());
    }
    let keys: Vec<_> = policy.rules.iter().map(|rule| rule.key).collect();
    if keys.len() != KEYS.len()
        || !unique(&keys)
        || !unique(&policy.priority)
        || policy.priority.len() != KEYS.len()
        || KEYS
            .iter()
            .any(|key| !keys.contains(key) || !policy.priority.contains(key))
    {
        return Err("policy must contain every closed key once".into());
    }
    if policy.priority.last() != Some(&OutputRuleKey::Normal) {
        return Err("normal must be the final fallback".into());
    }
    for rule in &policy.rules {
        match rule.key {
            OutputRuleKey::StdoutFailedBeforeWrite
            | OutputRuleKey::StdoutFailedAfterPrefix
            | OutputRuleKey::StderrFailed => {
                if rule.final_envelope != FinalEnvelopePolicy::NeverAppend
                    || rule.dispatch != OutputDispatchPolicy::NoRedispatch
                    || rule.exit != OutputExitPolicy::ReportingFailureUnlessNonzero
                {
                    return Err(
                        "sink failure may not append, redispatch, or replace an existing nonzero"
                            .into(),
                    );
                }
            }
            OutputRuleKey::Interrupted | OutputRuleKey::Killed | OutputRuleKey::OutOfMemory => {
                if rule.final_envelope != FinalEnvelopePolicy::NotGuaranteed
                    || rule.exit != OutputExitPolicy::HostTermination
                    || rule.dispatch != OutputDispatchPolicy::NoRedispatch
                {
                    return Err(
                        "abrupt termination cannot promise output or authorize redispatch".into(),
                    );
                }
            }
            OutputRuleKey::AmbiguousFormat => {
                if rule.mode != OutputModePolicy::TextFallback
                    || rule.exit != OutputExitPolicy::InputRejected
                    || rule.dispatch != OutputDispatchPolicy::Forbidden
                {
                    return Err(
                        "ambiguous mode requires text input rejection without dispatch".into(),
                    );
                }
            }
            OutputRuleKey::RejectedInput | OutputRuleKey::UnsupportedJsonl => {
                if rule.exit != OutputExitPolicy::InputRejected
                    || rule.dispatch != OutputDispatchPolicy::Forbidden
                {
                    return Err("rejected input cannot dispatch".into());
                }
            }
            OutputRuleKey::UnavailableInput => {
                if rule.exit != OutputExitPolicy::PreserveAssessment
                    || rule.dispatch != OutputDispatchPolicy::Forbidden
                {
                    return Err(
                        "unavailable input must preserve its typed assessment and forbid dispatch"
                            .into(),
                    );
                }
            }
            OutputRuleKey::Normal => {}
        }
    }
    Ok(())
}

pub fn validate_facts(facts: &OutputFacts) -> Result<(), String> {
    if facts.stderr_failed && facts.stderr_available {
        return Err("failed stderr cannot remain available".into());
    }
    if facts.assessed_exit > 8 {
        return Err("invalid assessment exit".into());
    }
    let rejected = facts.input == OutputInputState::Rejected
        || facts.selection == FormatSelection::Ambiguous
        || (facts.selection == FormatSelection::Jsonl
            && facts.command != OutputCommandSupport::RunEvents);
    if rejected && (facts.assessed_exit != 2 || facts.effect_status != EffectStatus::None) {
        return Err(
            "bootstrap rejection must preserve input assessment and no invocation effect".into(),
        );
    }
    if facts.input == OutputInputState::Unavailable
        && (facts.assessed_exit == 0 || facts.effect_status != EffectStatus::None)
    {
        return Err(
            "unavailable input must retain a failure assessment without invocation effects".into(),
        );
    }
    if (facts.last_complete_event_cursor.is_some() || facts.incomplete_event_cursor.is_some())
        && (facts.selection != FormatSelection::Jsonl
            || facts.command != OutputCommandSupport::RunEvents
            || facts.input != OutputInputState::Parsed)
    {
        return Err("event cursor requires declared JSONL run events".into());
    }
    if facts.incomplete_event_cursor.is_some() && facts.stdout != StdoutState::FailedAfterPrefix {
        return Err("incomplete event cursor requires a partial write".into());
    }
    if facts.incomplete_event_cursor.is_some()
        && facts.incomplete_event_cursor == facts.last_complete_event_cursor
    {
        return Err("incomplete event cannot be the last complete event".into());
    }
    Ok(())
}

pub fn matches(key: OutputRuleKey, facts: &OutputFacts) -> bool {
    match key {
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
        OutputRuleKey::Normal => true,
    }
}

pub fn evaluate(policy: &OutputPolicy, facts: &OutputFacts) -> Result<OutputDirective, String> {
    validate_policy(policy)?;
    validate_facts(facts)?;
    let key = policy
        .priority
        .iter()
        .find(|key| matches(**key, facts))
        .ok_or("missing fallback")?;
    let rule = policy
        .rules
        .iter()
        .find(|rule| rule.key == *key)
        .ok_or("missing rule")?;
    let mode = match rule.mode {
        OutputModePolicy::TextFallback => OutputMode::Text,
        OutputModePolicy::SelectedOrDefault => match facts.selection {
            FormatSelection::Default | FormatSelection::Ambiguous => policy.default_mode,
            FormatSelection::Text => OutputMode::Text,
            FormatSelection::Json => OutputMode::Json,
            FormatSelection::Jsonl => OutputMode::Jsonl,
        },
    };
    let payload = match mode {
        OutputMode::Text if facts.assessed_exit != 0 => StdoutDisposition::Empty,
        OutputMode::Text => StdoutDisposition::TextResult,
        OutputMode::Json => StdoutDisposition::JsonEnvelopeDocument,
        OutputMode::Jsonl => StdoutDisposition::RunEventLines,
    };
    let stdout = match rule.stdout {
        StdoutPolicy::ModePayload => payload,
        StdoutPolicy::NoWriteForJsonlOtherwiseModePayload if mode != OutputMode::Jsonl => payload,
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
    let stderr = if !facts.stderr_available {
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
    let progress = if !facts.quiet && stderr == StderrDisposition::ProgressAndSafeDiagnostics {
        ProgressDisposition::StderrOnly
    } else {
        ProgressDisposition::Suppressed
    };
    let exit = match rule.exit {
        OutputExitPolicy::PreserveAssessment => OutputExitExpectation::Assessed {
            code: facts.assessed_exit,
        },
        OutputExitPolicy::InputRejected => OutputExitExpectation::Assessed { code: 2 },
        OutputExitPolicy::ReportingFailureUnlessNonzero => OutputExitExpectation::Assessed {
            code: if facts.assessed_exit == 0 {
                1
            } else {
                facts.assessed_exit
            },
        },
        OutputExitPolicy::HostTermination => OutputExitExpectation::HostDefined,
    };
    let recovery = match rule.recovery {
        OutputRecoveryPolicy::None => OutputRecovery::None,
        OutputRecoveryPolicy::FixInput => OutputRecovery::FixInput,
        OutputRecoveryPolicy::InspectOriginal => OutputRecovery::InspectOriginal,
        OutputRecoveryPolicy::OriginalResultOrCompleteEventCursor if mode == OutputMode::Jsonl => {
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
        facts.last_complete_event_cursor.clone()
    } else {
        None
    };
    Ok(OutputDirective {
        mode,
        stdout,
        final_envelope,
        stderr,
        progress,
        exit,
        dispatch: rule.dispatch,
        recovery,
        effect_status: facts.effect_status,
        recovery_cursor,
    })
}
