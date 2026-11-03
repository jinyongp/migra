//! Independent safety examples and a deliberately test-only reference model.
//! No database, host process, worker, secret provider, or migration runs here.
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Suite {
    suite: String,
    cases: Vec<Case>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    scenario_id: String,
    source_ref: String,
    justification: String,
    input: Input,
    expected: Decision,
    forbidden_actions: Vec<Action>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Input {
    Admission {
        request_matches: bool,
        meaning_matches: bool,
        plan_exists: bool,
        original_activation: String,
    },
    Dispatch {
        original_effect: String,
        stage: DispatchStage,
        effect: EffectKnowledge,
        output: Output,
        boundary_evidence_verified: bool,
    },
    Session {
        original_effect: String,
        state: SessionState,
        guard: Guard,
        cancel_delivery: CancelDelivery,
        generation_matches: bool,
    },
    Ticket {
        original_activation: String,
        root_admissions: usize,
        resource_count: usize,
        target_matches: bool,
        profile_matches: bool,
        unit_matches: bool,
        attempt_matches: bool,
        authority_proof_verified: bool,
    },
    Bootstrap {
        original_request: String,
        ack_lost: bool,
        metadata_only: bool,
        absence_evidence_verified: bool,
        existing_management_unknown: bool,
    },
    Writer {
        original_attempt: String,
        response_lost: bool,
        output_publish_lost: bool,
        attempt_journal_present: bool,
    },
    Runner {
        original_request: String,
        ack_lost: bool,
        target_admission_verified: bool,
        closure_pins_verified: bool,
    },
    SecretRefresh {
        purpose: SecretPurpose,
        issuer_matches: bool,
        principal_matches: bool,
        audience_matches: bool,
        target_matches: bool,
        actions_match: bool,
        permission_current: bool,
    },
    Stdio {
        original_attempt: String,
        role: StdioRole,
        guarded_mapping_verified: bool,
        operation_started: bool,
        protocol_violation: bool,
    },
    Authority {
        original_request: String,
        result: AuthorityResult,
    },
    Cleanup {
        original_effect: String,
        event: CleanupEvent,
        previous_effect: EffectKnowledge,
        receipt_verified: bool,
    },
    Coverage {
        requested: Vec<String>,
        checked: Vec<String>,
        excluded: Vec<String>,
        unsupported: Vec<String>,
    },
    AtomicGroup {
        member_count: usize,
        same_transaction_resource: bool,
        same_session_profile: bool,
        probes_read_only: bool,
        assertions_known_satisfied: bool,
    },
}

macro_rules! enum_values {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
        #[serde(rename_all = "snake_case")]
        enum $name { $($variant),+ }
    };
}

enum_values!(DispatchStage {
    NotDispatched,
    Dispatched,
    Unknown
});
enum_values!(EffectKnowledge {
    NotInferred,
    NotStarted,
    Committed,
    RolledBack,
    Unknown
});
enum_values!(Output {
    Available,
    Unavailable,
    NotRequired,
    Unknown
});
enum_values!(SessionState {
    Open,
    Poisoned,
    Lost,
    Closing,
    Closed
});
enum_values!(Guard {
    Held,
    Lost,
    Unknown
});
enum_values!(CancelDelivery {
    NotSent,
    Attempted,
    Acknowledged
});
enum_values!(SecretPurpose {
    Authentication,
    Semantic
});
enum_values!(StdioRole { Writer, Executor });
enum_values!(AuthorityResult {
    Found,
    Absent,
    Missing,
    OutsideRetention,
    Indeterminate
});
enum_values!(CleanupEvent {
    Close,
    Drop,
    Eof,
    CancelAck,
    Timeout,
    ExitZero
});
enum_values!(Disposition {
    Rejected,
    ReplayOriginalActivation,
    AdmitMetadataOnly,
    ObserveOriginal,
    RecoverOriginalOutput,
    BlockFurtherDispatch,
    LookupOriginalBootstrap,
    LookupOriginalCompile,
    LookupOriginalRunner,
    RefreshSameAuthentication,
    RejectSecretRefresh,
    RejectUnsupportedMapping,
    RestoreOriginalAuthority,
    PreserveConfirmedEffect,
    PreserveUnknownEffect,
    CoverageComplete,
    CoverageIncomplete,
    CoverageInvalid,
    EligibleForCurrentValidation,
    AcceptedSubmissionOnly,
    WriterRoleOnly,
});
enum_values!(Action {
    Reject,
    ReplayOriginal,
    AdmitMetadata,
    LookupOriginal,
    RecoverOutput,
    BlockDispatch,
    RefreshAuthentication,
    PreserveEvidence,
    Revalidate,
    AcceptedNotCompleted,
    CompileRoleOnly,
    RestoreOriginalDependency,
    RedispatchEffect,
    RecreateAuthority,
    Recompile,
    ForegroundFallback,
    ReuseOldSession,
    CreateActivation,
    InferNoEffect,
    InferRollback,
    DispatchDependent,
});

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Decision {
    disposition: Disposition,
    identity: Option<String>,
    effect: EffectKnowledge,
    actions: Vec<Action>,
}

fn decision(
    disposition: Disposition,
    identity: Option<&str>,
    effect: EffectKnowledge,
    actions: &[Action],
) -> Decision {
    Decision {
        disposition,
        identity: identity.map(str::to_owned),
        effect,
        actions: actions.to_vec(),
    }
}

fn reject() -> Decision {
    decision(
        Disposition::Rejected,
        None,
        EffectKnowledge::NotInferred,
        &[Action::Reject, Action::BlockDispatch],
    )
}

fn lookup(disposition: Disposition, identity: &str) -> Decision {
    decision(
        disposition,
        Some(identity),
        EffectKnowledge::Unknown,
        &[Action::LookupOriginal, Action::BlockDispatch],
    )
}

// This reference table is test scaffolding, not the future core evaluator.
fn reference(input: &Input) -> Decision {
    use Action as A;
    use Disposition as D;
    use EffectKnowledge as E;
    match input {
        Input::Admission {
            request_matches,
            meaning_matches,
            plan_exists,
            original_activation,
        } => {
            if *request_matches && !meaning_matches {
                reject()
            } else if *plan_exists {
                decision(
                    D::ReplayOriginalActivation,
                    Some(original_activation),
                    E::NotInferred,
                    &[A::ReplayOriginal],
                )
            } else {
                decision(
                    D::AdmitMetadataOnly,
                    None,
                    E::NotInferred,
                    &[A::AdmitMetadata],
                )
            }
        }
        Input::Dispatch {
            original_effect,
            stage,
            effect,
            output,
            boundary_evidence_verified,
        } => match (stage, effect, output) {
            (DispatchStage::NotDispatched, E::NotStarted, Output::NotRequired)
                if *boundary_evidence_verified =>
            {
                decision(
                    D::Rejected,
                    Some(original_effect),
                    E::NotStarted,
                    &[A::Reject, A::BlockDispatch],
                )
            }
            (DispatchStage::Dispatched, E::Committed, Output::Unavailable | Output::Unknown)
                if *boundary_evidence_verified =>
            {
                decision(
                    D::RecoverOriginalOutput,
                    Some(original_effect),
                    E::Committed,
                    &[A::RecoverOutput, A::BlockDispatch],
                )
            }
            (DispatchStage::Dispatched, E::Committed | E::RolledBack, _)
                if *boundary_evidence_verified =>
            {
                decision(
                    D::PreserveConfirmedEffect,
                    Some(original_effect),
                    *effect,
                    &[A::PreserveEvidence],
                )
            }
            _ => lookup(D::ObserveOriginal, original_effect),
        },
        Input::Session {
            original_effect,
            state,
            guard,
            cancel_delivery,
            generation_matches,
        } => {
            if *state == SessionState::Open
                && *guard == Guard::Held
                && *cancel_delivery == CancelDelivery::NotSent
                && *generation_matches
            {
                decision(
                    D::EligibleForCurrentValidation,
                    Some(original_effect),
                    E::NotInferred,
                    &[A::Revalidate],
                )
            } else {
                decision(
                    D::BlockFurtherDispatch,
                    Some(original_effect),
                    E::Unknown,
                    &[A::BlockDispatch, A::LookupOriginal],
                )
            }
        }
        Input::Ticket {
            original_activation,
            root_admissions,
            resource_count,
            target_matches,
            profile_matches,
            unit_matches,
            attempt_matches,
            authority_proof_verified,
        } => {
            if *root_admissions == 1
                && *resource_count > 0
                && *target_matches
                && *profile_matches
                && *unit_matches
                && *attempt_matches
                && *authority_proof_verified
            {
                decision(
                    D::EligibleForCurrentValidation,
                    Some(original_activation),
                    E::NotInferred,
                    &[A::Revalidate],
                )
            } else {
                reject()
            }
        }
        Input::Bootstrap {
            original_request,
            ack_lost,
            metadata_only,
            absence_evidence_verified,
            existing_management_unknown,
        } => {
            if *ack_lost {
                lookup(D::LookupOriginalBootstrap, original_request)
            } else if !metadata_only || !absence_evidence_verified || *existing_management_unknown {
                reject()
            } else {
                decision(
                    D::EligibleForCurrentValidation,
                    Some(original_request),
                    E::NotInferred,
                    &[A::Revalidate],
                )
            }
        }
        Input::Writer {
            original_attempt,
            response_lost,
            output_publish_lost,
            attempt_journal_present,
        } => {
            if *response_lost || *output_publish_lost || !attempt_journal_present {
                lookup(D::LookupOriginalCompile, original_attempt)
            } else {
                decision(
                    D::EligibleForCurrentValidation,
                    Some(original_attempt),
                    E::NotInferred,
                    &[A::Revalidate],
                )
            }
        }
        Input::Runner {
            original_request,
            ack_lost,
            target_admission_verified,
            closure_pins_verified,
        } => {
            if *ack_lost {
                lookup(D::LookupOriginalRunner, original_request)
            } else if *target_admission_verified && *closure_pins_verified {
                decision(
                    D::AcceptedSubmissionOnly,
                    Some(original_request),
                    E::NotInferred,
                    &[A::AcceptedNotCompleted],
                )
            } else {
                reject()
            }
        }
        Input::SecretRefresh {
            purpose,
            issuer_matches,
            principal_matches,
            audience_matches,
            target_matches,
            actions_match,
            permission_current,
        } => {
            if *purpose == SecretPurpose::Authentication
                && *issuer_matches
                && *principal_matches
                && *audience_matches
                && *target_matches
                && *actions_match
                && *permission_current
            {
                decision(
                    D::RefreshSameAuthentication,
                    None,
                    E::NotInferred,
                    &[A::RefreshAuthentication],
                )
            } else {
                decision(
                    D::RejectSecretRefresh,
                    None,
                    E::NotInferred,
                    &[A::Reject, A::BlockDispatch],
                )
            }
        }
        Input::Stdio {
            original_attempt,
            role,
            guarded_mapping_verified,
            operation_started,
            protocol_violation,
        } => {
            if *operation_started
                && (*protocol_violation
                    || (*role == StdioRole::Executor && !guarded_mapping_verified))
            {
                lookup(D::ObserveOriginal, original_attempt)
            } else if *protocol_violation {
                reject()
            } else if *role == StdioRole::Executor && !guarded_mapping_verified {
                decision(
                    D::RejectUnsupportedMapping,
                    None,
                    E::NotInferred,
                    &[A::Reject, A::BlockDispatch],
                )
            } else if *role == StdioRole::Writer {
                decision(
                    D::WriterRoleOnly,
                    None,
                    E::NotInferred,
                    &[A::CompileRoleOnly],
                )
            } else {
                decision(
                    D::EligibleForCurrentValidation,
                    None,
                    E::NotInferred,
                    &[A::Revalidate],
                )
            }
        }
        Input::Authority {
            original_request,
            result,
        } => {
            if matches!(
                result,
                AuthorityResult::Missing | AuthorityResult::OutsideRetention
            ) {
                decision(
                    D::RestoreOriginalAuthority,
                    Some(original_request),
                    E::Unknown,
                    &[A::RestoreOriginalDependency, A::BlockDispatch],
                )
            } else {
                lookup(D::ObserveOriginal, original_request)
            }
        }
        Input::Cleanup {
            original_effect,
            event: _,
            previous_effect,
            receipt_verified,
        } => {
            if *receipt_verified && matches!(previous_effect, E::Committed | E::RolledBack) {
                decision(
                    D::PreserveConfirmedEffect,
                    Some(original_effect),
                    *previous_effect,
                    &[A::PreserveEvidence],
                )
            } else {
                decision(
                    D::PreserveUnknownEffect,
                    Some(original_effect),
                    E::Unknown,
                    &[A::PreserveEvidence, A::BlockDispatch],
                )
            }
        }
        Input::Coverage {
            requested,
            checked,
            excluded,
            unsupported,
        } => {
            let requested_set: BTreeSet<_> = requested.iter().collect();
            let checked_set: BTreeSet<_> = checked.iter().collect();
            let excluded_set: BTreeSet<_> = excluded.iter().collect();
            let unsupported_set: BTreeSet<_> = unsupported.iter().collect();
            let unique = requested_set.len() == requested.len()
                && checked_set.len() == checked.len()
                && excluded_set.len() == excluded.len()
                && unsupported_set.len() == unsupported.len();
            let subsets = [&checked_set, &excluded_set, &unsupported_set]
                .iter()
                .all(|set| set.is_subset(&requested_set));
            let disjoint = checked_set.is_disjoint(&excluded_set)
                && checked_set.is_disjoint(&unsupported_set)
                && excluded_set.is_disjoint(&unsupported_set);
            if !unique || !subsets || !disjoint {
                decision(D::CoverageInvalid, None, E::NotInferred, &[A::Reject])
            } else if checked_set == requested_set {
                decision(
                    D::CoverageComplete,
                    None,
                    E::NotInferred,
                    &[A::PreserveEvidence],
                )
            } else {
                decision(
                    D::CoverageIncomplete,
                    None,
                    E::NotInferred,
                    &[A::PreserveEvidence, A::BlockDispatch],
                )
            }
        }
        Input::AtomicGroup {
            member_count,
            same_transaction_resource,
            same_session_profile,
            probes_read_only,
            assertions_known_satisfied,
        } => {
            if *member_count > 0
                && *same_transaction_resource
                && *same_session_profile
                && *probes_read_only
                && *assertions_known_satisfied
            {
                decision(
                    D::EligibleForCurrentValidation,
                    None,
                    E::NotInferred,
                    &[A::Revalidate],
                )
            } else {
                reject()
            }
        }
    }
}

fn load() -> Suite {
    serde_json::from_str(include_str!("../fixtures/execution-safety-cases.json"))
        .expect("strict, hand-authored execution safety fixtures")
}

fn verify(case: &Case) -> Result<(), String> {
    let actual = reference(&case.input);
    if actual != case.expected {
        return Err(format!(
            "{}: expected {:?}, got {:?}",
            case.scenario_id, case.expected, actual
        ));
    }
    if case
        .forbidden_actions
        .iter()
        .any(|action| actual.actions.contains(action))
    {
        return Err(format!("{}: forbidden follow-up action", case.scenario_id));
    }
    Ok(())
}

#[test]
fn independent_examples_preserve_uncertainty_identity_and_effect_boundaries() {
    let suite = load();
    for case in &suite.cases {
        verify(case).unwrap_or_else(|error| panic!("{error}"));
    }
}

#[test]
fn scenario_ids_sources_and_required_safety_families_are_explicit() {
    let suite = load();
    assert_eq!(suite.suite, "migra.execution_safety.v1");
    let mut ids = BTreeSet::new();
    let mut families = BTreeSet::new();
    for case in &suite.cases {
        assert!(
            ids.insert(case.scenario_id.as_str()),
            "duplicate scenario id"
        );
        assert!(case.scenario_id.starts_with("EXS-"));
        assert!(case.source_ref.starts_with("execution-ports-v1:"));
        assert!(!case.justification.trim().is_empty());
        assert!(!case.forbidden_actions.is_empty());
        let family = match &case.input {
            Input::Admission { .. } => "admission",
            Input::Dispatch { .. } => "dispatch",
            Input::Session { .. } => "session",
            Input::Ticket { .. } => "ticket",
            Input::Bootstrap { .. } => "bootstrap",
            Input::Writer { .. } => "writer",
            Input::Runner { .. } => "runner",
            Input::SecretRefresh { .. } => "secret_refresh",
            Input::Stdio { .. } => "stdio",
            Input::Authority { .. } => "authority",
            Input::Cleanup { .. } => "cleanup",
            Input::Coverage { .. } => "coverage",
            Input::AtomicGroup { .. } => "atomic_group",
        };
        families.insert(family);
    }
    assert_eq!(
        families,
        BTreeSet::from([
            "admission",
            "dispatch",
            "session",
            "ticket",
            "bootstrap",
            "writer",
            "runner",
            "secret_refresh",
            "stdio",
            "authority",
            "cleanup",
            "coverage",
            "atomic_group",
        ])
    );
}

#[test]
fn unsafe_expected_actions_and_replacement_identities_are_rejected() {
    let suite = load();
    for case in &suite.cases {
        for action in &case.forbidden_actions {
            let mut mutant = case.clone();
            mutant.expected.actions.push(*action);
            assert!(
                verify(&mutant).is_err(),
                "{} accepted {action:?}",
                case.scenario_id
            );
        }
        if case.expected.identity.is_some() {
            let mut mutant = case.clone();
            mutant.expected.identity = Some("replacement-identity".to_owned());
            assert!(
                verify(&mutant).is_err(),
                "{} replaced original identity",
                case.scenario_id
            );
        }
    }
}

#[test]
fn commit_and_unknown_cannot_be_mutated_into_no_effect_or_rollback() {
    for case in load().cases {
        if matches!(
            case.expected.effect,
            EffectKnowledge::Committed | EffectKnowledge::Unknown
        ) {
            for replacement in [EffectKnowledge::NotStarted, EffectKnowledge::RolledBack] {
                let mut mutant = case.clone();
                mutant.expected.effect = replacement;
                assert!(
                    verify(&mutant).is_err(),
                    "{} lost effect knowledge",
                    case.scenario_id
                );
            }
        }
    }
}

#[test]
fn cleanup_event_kinds_are_covered_without_treating_them_as_transaction_receipts() {
    let mut events = BTreeSet::new();
    for case in load().cases {
        if let Input::Cleanup { event, .. } = case.input {
            events.insert(format!("{event:?}"));
        }
    }
    assert_eq!(
        events,
        BTreeSet::from(
            ["Close", "Drop", "Eof", "CancelAck", "Timeout", "ExitZero"].map(str::to_owned)
        )
    );
}

#[test]
fn strict_fixture_decoder_rejects_unknown_fields_states_and_untyped_facts() {
    let raw: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/execution-safety-cases.json")).unwrap();
    let mut unknown = raw.clone();
    unknown["cases"][0]["input"]["driver_error"] = "raw driver text".into();
    assert!(serde_json::from_value::<Suite>(unknown).is_err());
    let mut wrong_kind = raw.clone();
    wrong_kind["cases"][0]["input"]["kind"] = "automatic_retry".into();
    assert!(serde_json::from_value::<Suite>(wrong_kind).is_err());
    let mut wrong_type = raw;
    wrong_type["cases"][0]["input"]["request_matches"] = "true".into();
    assert!(serde_json::from_value::<Suite>(wrong_type).is_err());
}

#[test]
fn decisive_input_mutations_invalidate_the_original_expected_decision() {
    let mut mutated_families = BTreeSet::new();
    for case in load().cases {
        let mut mutant = case.clone();
        let changed = match &mut mutant.input {
            Input::Admission {
                request_matches: true,
                meaning_matches,
                ..
            } if *meaning_matches => {
                *meaning_matches = false;
                Some("admission")
            }
            Input::Ticket {
                authority_proof_verified,
                ..
            } if case.expected.disposition == Disposition::EligibleForCurrentValidation => {
                *authority_proof_verified = false;
                Some("ticket")
            }
            Input::Session {
                cancel_delivery, ..
            } if case.expected.disposition == Disposition::EligibleForCurrentValidation => {
                *cancel_delivery = CancelDelivery::Attempted;
                Some("session")
            }
            Input::SecretRefresh {
                principal_matches, ..
            } if case.expected.disposition == Disposition::RefreshSameAuthentication => {
                *principal_matches = false;
                Some("secret_refresh")
            }
            Input::Coverage {
                checked, requested, ..
            } if case.expected.disposition == Disposition::CoverageComplete
                && !requested.is_empty() =>
            {
                checked.pop();
                Some("coverage")
            }
            Input::AtomicGroup {
                same_transaction_resource,
                ..
            } if case.expected.disposition == Disposition::EligibleForCurrentValidation => {
                *same_transaction_resource = false;
                Some("atomic_group")
            }
            _ => None,
        };
        if let Some(family) = changed {
            mutated_families.insert(family);
            assert!(
                verify(&mutant).is_err(),
                "{} ignored decisive fact change",
                case.scenario_id
            );
        }
    }
    assert_eq!(
        mutated_families,
        BTreeSet::from([
            "admission",
            "ticket",
            "session",
            "secret_refresh",
            "coverage",
            "atomic_group"
        ])
    );
}
