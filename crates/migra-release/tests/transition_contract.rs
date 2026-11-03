//! Test-only, finite decision oracle for independently authored transition cases.
//! It checks contract consistency and is not the future release service.
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cases {
    selection: Vec<SelectionCase>,
    pin: Vec<PinCase>,
    retention: Vec<RetentionCase>,
    partial: Vec<PartialCase>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionCase {
    id: String,
    source: String,
    expected_revision: Option<String>,
    observed_revision: Option<String>,
    same_installation: bool,
    readable: bool,
    trusted: bool,
    acknowledgement: Ack,
    expected: SelectionExpectation,
}
#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum Ack {
    NotStarted,
    Confirmed,
    Unknown,
}
#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum SelectionExpectation {
    Committed,
    Unchanged,
    Conflict,
    Dependency,
    Unknown,
    Denied,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinCase {
    id: String,
    source: String,
    context: PinContext,
    matches: bool,
    reader_supported: bool,
    trust_allowed: bool,
    fixed_bytes_available: bool,
    expected_exit: u8,
}
#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum PinContext {
    General,
    Gate,
    Static,
    PinManagement,
    OriginalRun,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetentionCase {
    id: String,
    source: String,
    new_selection_confirmed: bool,
    pin_transition_unknown: bool,
    old_pin_released: bool,
    new_pin_retained: bool,
    pending_pin_retained: bool,
    valid: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialCase {
    id: String,
    source: String,
    installation: InstallationFact,
    activation: ActivationFact,
    expected_outcome: migra_contracts::CommandOutcome,
    expected_effect: migra_contracts::EffectStatus,
    expected_exit: u8,
}
#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum InstallationFact {
    Installed,
    Unknown,
    Staged,
}
#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ActivationFact {
    NotRequested,
    Activated,
    AlreadySelected,
    Conflict,
    Denied,
    Unknown,
}

fn cases() -> Cases {
    serde_json::from_str(include_str!("../fixtures/transition-cases.json")).unwrap()
}

#[test]
fn exact_selection_cas_requires_current_trust_and_preserves_unknown_acknowledgement() {
    for case in cases().selection {
        assert!(!case.source.is_empty());
        let actual = if case.acknowledgement == Ack::Unknown {
            SelectionExpectation::Unknown
        } else if !case.readable {
            SelectionExpectation::Dependency
        } else if !case.trusted {
            SelectionExpectation::Denied
        } else if case.expected_revision != case.observed_revision {
            SelectionExpectation::Conflict
        } else if case.same_installation {
            SelectionExpectation::Unchanged
        } else {
            SelectionExpectation::Committed
        };
        assert_eq!(actual, case.expected, "{}", case.id);
    }
}

#[test]
fn pin_context_and_original_runtime_are_not_replaced_by_current_checkout() {
    for case in cases().pin {
        assert!(!case.source.is_empty());
        let actual = if !case.reader_supported {
            2
        } else if !case.trust_allowed {
            3
        } else if !case.fixed_bytes_available {
            8
        } else if !case.matches && case.context == PinContext::Gate {
            5
        } else if !case.matches && case.context == PinContext::General {
            4
        } else {
            0
        };
        assert_eq!(actual, case.expected_exit, "{}", case.id);
    }
}

#[test]
fn selection_transition_does_not_drop_old_new_or_pending_pins_under_uncertainty() {
    for case in cases().retention {
        assert!(!case.source.is_empty());
        let valid = case.new_pin_retained
            && (!case.old_pin_released
                || (case.new_selection_confirmed && !case.pin_transition_unknown))
            && (!(case.pin_transition_unknown || !case.new_selection_confirmed)
                || case.pending_pin_retained);
        assert_eq!(valid, case.valid, "{}", case.id);
    }
}

#[test]
fn installation_success_and_activation_failure_remain_separate() {
    use migra_contracts::{CommandOutcome as O, EffectStatus as E};
    for case in cases().partial {
        assert!(!case.source.is_empty());
        let actual = if case.installation == InstallationFact::Unknown
            || case.activation == ActivationFact::Unknown
        {
            (O::Incomplete, E::Unknown, 6)
        } else if case.installation == InstallationFact::Staged {
            (O::Failed, E::Partial, 5)
        } else if case.activation == ActivationFact::Conflict {
            (O::Rejected, E::Partial, 4)
        } else if case.activation == ActivationFact::Denied {
            (O::Rejected, E::Partial, 3)
        } else {
            (O::Succeeded, E::Complete, 0)
        };
        assert_eq!(
            actual,
            (
                case.expected_outcome,
                case.expected_effect,
                case.expected_exit
            ),
            "{}",
            case.id
        );
    }
}

#[test]
fn case_ids_are_unique_and_fixtures_include_invalid_contract_mutations() {
    let values: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/transition-cases.json")).unwrap();
    let mut ids = std::collections::BTreeSet::new();
    let mut count = 0;
    for cases in values.as_object().unwrap().values() {
        for case in cases.as_array().unwrap() {
            count += 1;
            assert!(ids.insert(case["id"].as_str().unwrap()));
        }
    }
    assert_eq!(count, 33);
    assert!(cases().retention.iter().any(|case| !case.valid));
}
