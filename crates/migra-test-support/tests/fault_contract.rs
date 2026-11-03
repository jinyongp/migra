use migra_test_support::{Boundary, fixtures::*};

fn fixture() -> FaultManifest {
    let parsed = taplo::parser::parse(include_str!("../fixtures/fault-conformance.toml"));
    assert!(parsed.errors.is_empty());
    let dom = parsed.into_dom();
    assert!(dom.validate().is_ok());
    serde_json::from_value(serde_json::to_value(dom).unwrap()).unwrap()
}

// Test oracle for admission of a declared fault; no fault executes.
fn arm_result(case: &FaultOracleCase) -> FaultArmResult {
    if case.occurrence == 0 {
        return FaultArmResult::InvalidOccurrence;
    }
    if case.same_id_different_meaning {
        return FaultArmResult::Conflict;
    }
    if case.already_passed {
        return FaultArmResult::BoundaryPassed;
    }
    if case.atomic_effect_receipt && case.at == Boundary::AfterEffectBeforeReceipt {
        return FaultArmResult::Unsupported;
    }
    FaultArmResult::Armed
}

#[test]
fn deterministic_fault_cases_cover_legal_boundaries_conflicts_and_unsupported_gaps() {
    let cases = fixture().cases;
    assert_eq!(cases.len(), 10);
    let ids: std::collections::BTreeSet<_> = cases.iter().map(|case| &case.id).collect();
    assert_eq!(ids.len(), cases.len());
    for case in cases {
        assert_eq!(arm_result(&case), case.expected, "{}", case.id);
    }
}

#[test]
fn atomic_profile_rejects_a_fabricated_effect_receipt_gap() {
    let case = fixture()
        .cases
        .into_iter()
        .find(|case| case.id == "atomic-no-fake-gap")
        .unwrap();
    assert_eq!(arm_result(&case), FaultArmResult::Unsupported);
    let mut acknowledged = case;
    acknowledged.at = Boundary::AfterEffectReceiptCommit;
    assert_eq!(arm_result(&acknowledged), FaultArmResult::Armed);
}

#[test]
fn boundary_occurrence_uses_events_rather_than_sleep_or_wall_clock() {
    let case = fixture()
        .cases
        .into_iter()
        .find(|case| case.id == "nth-occurrence")
        .unwrap();
    let boundaries = [
        Boundary::BeforeAdmission,
        Boundary::BeforeDispatch,
        Boundary::AfterAdmissionCommit,
        Boundary::BeforeDispatch,
        Boundary::BeforeDispatch,
    ];
    let reached = boundaries
        .iter()
        .enumerate()
        .filter(|(_, boundary)| **boundary == case.at)
        .nth(case.occurrence as usize - 1)
        .map(|(index, _)| index);
    assert_eq!(reached, Some(4));
    assert_eq!(
        boundaries[..4]
            .iter()
            .filter(|boundary| **boundary == case.at)
            .count(),
        2
    );
}

#[test]
fn invalid_new_fault_meaning_never_becomes_an_armed_barrier() {
    let mut case = fixture().cases.remove(0);
    case.same_id_different_meaning = true;
    assert_eq!(arm_result(&case), FaultArmResult::Conflict);
    case.same_id_different_meaning = false;
    case.already_passed = true;
    assert_eq!(arm_result(&case), FaultArmResult::BoundaryPassed);
}
