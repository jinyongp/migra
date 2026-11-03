use std::collections::BTreeSet;

use migra_contracts::EffectStatus;
use migra_test_support::fixtures::*;

fn manifest() -> ConformanceManifest {
    let parsed = taplo::parser::parse(include_str!("../fixtures/layer-conformance.toml"));
    assert!(parsed.errors.is_empty(), "fixture TOML syntax");
    let dom = parsed.into_dom();
    assert!(dom.validate().is_ok(), "duplicate or invalid TOML keys");
    serde_json::from_value(serde_json::to_value(dom).unwrap()).unwrap()
}

fn selected<'a>(case: &'a OracleCase, selector: &Selector) -> Vec<&'a RecordedTrace> {
    case.trace
        .iter()
        .filter(|event| {
            event.kind == selector.kind
                && selector
                    .subject
                    .as_ref()
                    .is_none_or(|subject| event.subject == *subject)
        })
        .collect()
}

fn covered(case: &OracleCase, selector: &Selector) -> bool {
    case.probes.iter().any(|probe| {
        probe.complete
            && probe.selector.kind == selector.kind
            && (probe.selector.subject.is_none() || probe.selector.subject == selector.subject)
    })
}

fn contains_text(value: &serde_json::Value, canary: &str) -> bool {
    match value {
        serde_json::Value::String(text) => text.contains(canary),
        serde_json::Value::Array(items) => items.iter().any(|item| contains_text(item, canary)),
        serde_json::Value::Object(fields) => fields
            .iter()
            .any(|(key, value)| key.contains(canary) || contains_text(value, canary)),
        _ => false,
    }
}

// This interpreter belongs only to the test target. No provider is called or substituted.
fn check(case: &OracleCase, expectation: &RecordedExpectation) -> Result<(), &'static str> {
    use RecordedExpectation::*;
    match expectation {
        NoCall { selector } => {
            if !covered(case, selector) {
                return Err("missing trace coverage");
            }
            if !selected(case, selector).is_empty() {
                return Err("unexpected call");
            }
        }
        ExactlyCalls { selector, count } => {
            if !covered(case, selector) {
                return Err("missing trace coverage");
            }
            if selected(case, selector).len() as u64 != *count {
                return Err("wrong call count");
            }
        }
        SameIdentity { selector, expected } => {
            let events = selected(case, selector);
            if events.is_empty() {
                return Err("no identity observation");
            }
            if events
                .iter()
                .any(|event| event.identity.as_ref() != Some(expected))
            {
                return Err("identity changed or absent");
            }
        }
        Ordered { first, second } => {
            let first = selected(case, first);
            let second = selected(case, second);
            if first.is_empty() || second.is_empty() {
                return Err("missing ordering observation");
            }
            if first.iter().map(|event| event.sequence).max()
                >= second.iter().map(|event| event.sequence).min()
            {
                return Err("ordering barrier violated");
            }
        }
        OutcomeMatches { expected } => {
            if &case.observed != expected {
                return Err("semantic outcome changed");
            }
        }
        EvidencePreserved { reference } => {
            if !case
                .trace
                .iter()
                .any(|event| event.evidence.contains(reference))
            {
                return Err("evidence missing");
            }
        }
        NoSecret {
            canary_id,
            required_channels,
        } => {
            let canary = case
                .canaries
                .iter()
                .find(|canary| &canary.id == canary_id)
                .ok_or("unknown canary")?;
            if canary.synthetic_bytes.is_empty() {
                return Err("empty canary");
            }
            let required: BTreeSet<_> = required_channels.iter().copied().collect();
            if required.len() != required_channels.len() || required.is_empty() {
                return Err("invalid canary channel coverage");
            }
            if required
                .iter()
                .any(|channel| !case.output.iter().any(|output| &output.channel == channel))
            {
                return Err("missing public channel capture");
            }
            // Test all captured channels, including captures beyond the minimum requirement.
            let observable = serde_json::to_value((
                &case.observed,
                &case.trace,
                &case.artifacts,
                &case.output,
                &case.original_revision,
                &case.current_revision,
            ))
            .unwrap();
            if contains_text(&observable, &canary.synthetic_bytes) {
                return Err("synthetic secret leaked");
            }
        }
        RevisionConflictPreservesOriginal { original } => {
            if case.original_revision.as_ref() != Some(original)
                || case.current_revision.as_ref() != Some(original)
                || case.observed.disposition != Disposition::Conflict
            {
                return Err("conflict replaced original revision");
            }
        }
        FixedArtifact { field, expected } => {
            let artifacts: Vec<_> = case
                .artifacts
                .iter()
                .filter(|artifact| &artifact.field == field)
                .collect();
            if artifacts.len() != 1 || &artifacts[0].reference != expected {
                return Err("fixed artifact changed or ambiguous");
            }
        }
    }
    Ok(())
}

fn validate_trace(case: &OracleCase) -> Result<(), &'static str> {
    let mut previous = 0;
    for event in &case.trace {
        if event.sequence <= previous {
            return Err("nonmonotonic fixture sequence");
        }
        previous = event.sequence;
        if event.subject.is_empty() || event.subject.contains('*') {
            return Err("trace subject must be exact");
        }
    }
    if case.probes.iter().any(|probe| {
        probe
            .selector
            .subject
            .as_ref()
            .is_some_and(|subject| subject.is_empty() || subject.contains('*'))
    }) {
        return Err("probe subject must be exact");
    }
    Ok(())
}

fn corrupt(case: &mut OracleCase, expectation: &RecordedExpectation) {
    use RecordedExpectation::*;
    match expectation {
        NoCall { selector } | ExactlyCalls { selector, .. } => {
            case.trace.push(RecordedTrace {
                sequence: case.trace.last().map_or(1, |event| event.sequence + 1),
                kind: selector.kind,
                subject: selector
                    .subject
                    .clone()
                    .unwrap_or_else(|| "forbidden.call".into()),
                identity: None,
                evidence: vec![],
            });
        }
        SameIdentity { selector, .. } => {
            case.trace
                .iter_mut()
                .find(|event| {
                    event.kind == selector.kind
                        && selector
                            .subject
                            .as_ref()
                            .is_none_or(|subject| event.subject == *subject)
                })
                .unwrap()
                .identity = None;
        }
        Ordered { first, second } => {
            let last = selected(case, first)
                .iter()
                .map(|event| event.sequence)
                .max()
                .unwrap();
            case.trace
                .iter_mut()
                .find(|event| {
                    event.kind == second.kind
                        && second
                            .subject
                            .as_ref()
                            .is_none_or(|subject| event.subject == *subject)
                })
                .unwrap()
                .sequence = last;
        }
        OutcomeMatches { expected } => {
            case.observed.effect = if expected.effect == EffectStatus::Unknown {
                EffectStatus::None
            } else {
                EffectStatus::Unknown
            };
        }
        EvidencePreserved { reference } => {
            for event in &mut case.trace {
                event.evidence.retain(|item| item != reference);
            }
        }
        NoSecret { canary_id, .. } => {
            let bytes = case
                .canaries
                .iter()
                .find(|canary| &canary.id == canary_id)
                .unwrap()
                .synthetic_bytes
                .clone();
            case.output[0].text = bytes;
        }
        RevisionConflictPreservesOriginal { .. } => {
            case.current_revision = Some("raced-replacement".into())
        }
        FixedArtifact { field, .. } => {
            case.artifacts
                .iter_mut()
                .find(|artifact| &artifact.field == field)
                .unwrap()
                .reference = "mutable-latest".into();
        }
    }
}

#[test]
fn all_sixteen_layer_boundaries_have_independent_not_run_cases() {
    use LayerCase::*;
    let fixture = manifest();
    assert_eq!(fixture.suite, "layer-boundaries");
    assert_eq!(fixture.revision, 1);
    let actual: BTreeSet<_> = fixture.cases.iter().map(|case| case.id).collect();
    let expected = BTreeSet::from([
        Li01, Li02, Li03, Li04, Li05, Li06, Li07, Li08, Li09, Li10, Li11, Li12, Li13, Li14, Li15,
        Li16,
    ]);
    assert_eq!(actual, expected);
    assert_eq!(actual.len(), fixture.cases.len(), "duplicate layer case");
    for case in fixture.cases {
        assert_eq!(case.provider_status, ProviderStatus::NotRun);
        assert!(
            case.observed_at.is_none(),
            "synthetic fixture cannot claim observation time"
        );
        assert!(
            !case.gate_refs.is_empty()
                && !case.scenario.is_empty()
                && !case.expectations.is_empty()
        );
        validate_trace(&case).unwrap();
        for expectation in &case.expectations {
            assert_eq!(
                check(&case, expectation),
                Ok(()),
                "{:?}: {expectation:?}",
                case.id
            );
        }
    }
}

#[test]
fn every_declared_expectation_rejects_an_independent_adversarial_observation() {
    let fixture = manifest();
    let mut protected = BTreeSet::new();
    for case in fixture.cases {
        for expectation in &case.expectations {
            let mut changed = case.clone();
            corrupt(&mut changed, expectation);
            assert!(
                check(&changed, expectation).is_err(),
                "{:?}: {expectation:?}",
                case.id
            );
            protected.insert(case.id);
        }
    }
    assert_eq!(protected.len(), 16);
}

#[test]
fn absent_or_incomplete_probe_cannot_prove_zero_calls() {
    for case in manifest().cases {
        for expectation in &case.expectations {
            if matches!(
                expectation,
                RecordedExpectation::NoCall { .. } | RecordedExpectation::ExactlyCalls { .. }
            ) {
                let mut unobserved = case.clone();
                unobserved.probes.clear();
                assert_eq!(
                    check(&unobserved, expectation),
                    Err("missing trace coverage")
                );
                unobserved.probes = case.probes.clone();
                for probe in &mut unobserved.probes {
                    probe.complete = false;
                }
                assert_eq!(
                    check(&unobserved, expectation),
                    Err("missing trace coverage")
                );
            }
        }
    }
}

#[test]
fn exact_subject_probe_cannot_cover_a_kind_wide_absence_claim() {
    let mut case = manifest().cases.remove(0);
    case.probes = vec![ProbeCoverage {
        selector: Selector {
            kind: RecordedKind::Dispatch,
            subject: Some("one.subject".into()),
        },
        complete: true,
    }];
    let expectation = RecordedExpectation::NoCall {
        selector: Selector {
            kind: RecordedKind::Dispatch,
            subject: None,
        },
    };
    assert_eq!(check(&case, &expectation), Err("missing trace coverage"));
}

#[test]
fn every_secret_channel_is_required_and_checked_independently() {
    let case = manifest()
        .cases
        .into_iter()
        .find(|case| case.id == LayerCase::Li16)
        .unwrap();
    let expectation = case
        .expectations
        .iter()
        .find(|item| matches!(item, RecordedExpectation::NoSecret { .. }))
        .unwrap();
    for output in &case.output {
        let mut missing = case.clone();
        missing.output.retain(|item| item.channel != output.channel);
        assert_eq!(
            check(&missing, expectation),
            Err("missing public channel capture")
        );
        let mut leaked = case.clone();
        leaked
            .output
            .iter_mut()
            .find(|item| item.channel == output.channel)
            .unwrap()
            .text = case.canaries[0].synthetic_bytes.clone();
        assert_eq!(check(&leaked, expectation), Err("synthetic secret leaked"));
    }
}

#[test]
fn secret_canary_cannot_be_smuggled_into_trace_evidence_or_artifact_references() {
    let case = manifest()
        .cases
        .into_iter()
        .find(|case| case.id == LayerCase::Li16)
        .unwrap();
    let expectation = case
        .expectations
        .iter()
        .find(|item| matches!(item, RecordedExpectation::NoSecret { .. }))
        .unwrap();
    let canary = &case.canaries[0].synthetic_bytes;
    let mut trace_leak = case.clone();
    trace_leak.trace[0].evidence.push(canary.clone());
    assert_eq!(
        check(&trace_leak, expectation),
        Err("synthetic secret leaked")
    );
    let mut reference_leak = case.clone();
    reference_leak.artifacts.push(NamedArtifact {
        field: "output".into(),
        reference: canary.clone(),
    });
    assert_eq!(
        check(&reference_leak, expectation),
        Err("synthetic secret leaked")
    );
}

#[test]
fn each_identity_component_is_bound_to_the_original_attempt() {
    let case = manifest()
        .cases
        .into_iter()
        .find(|case| case.id == LayerCase::Li07)
        .unwrap();
    let expectation = case
        .expectations
        .iter()
        .find(|item| matches!(item, RecordedExpectation::SameIdentity { .. }))
        .unwrap();
    for component in ["request", "effect", "attempt", "session"] {
        let mut changed = case.clone();
        let identity = changed
            .trace
            .iter_mut()
            .find(|event| event.kind == RecordedKind::Cancellation)
            .unwrap()
            .identity
            .as_mut()
            .unwrap();
        let field = match component {
            "request" => &mut identity.request,
            "effect" => &mut identity.effect,
            "attempt" => &mut identity.attempt,
            "session" => &mut identity.session,
            _ => unreachable!(),
        };
        field.0 = "next-attempt".into();
        assert_eq!(
            check(&changed, expectation),
            Err("identity changed or absent"),
            "{component}"
        );
    }
}

#[test]
fn order_requires_both_nonempty_sides_and_strict_barrier() {
    let case = manifest()
        .cases
        .into_iter()
        .find(|case| case.id == LayerCase::Li04)
        .unwrap();
    let expectation = case
        .expectations
        .iter()
        .find(|item| matches!(item, RecordedExpectation::Ordered { .. }))
        .unwrap();
    for kind in [RecordedKind::Observation, RecordedKind::Dispatch] {
        let mut missing = case.clone();
        missing.trace.retain(|event| event.kind != kind);
        assert_eq!(
            check(&missing, expectation),
            Err("missing ordering observation")
        );
    }
    let mut repeated = case.clone();
    repeated.trace[1].sequence = repeated.trace[0].sequence;
    assert!(validate_trace(&repeated).is_err());
    assert!(check(&repeated, expectation).is_err());
}

#[test]
fn unknown_provider_status_cannot_be_added_as_passed_to_synthetic_cases() {
    let mut value = serde_json::to_value(manifest()).unwrap();
    value["cases"][0]["provider_status"] = "passed".into();
    assert!(serde_json::from_value::<ConformanceManifest>(value).is_err());
}

#[test]
fn fixture_wire_rejects_unknown_semantics() {
    let mut value = serde_json::to_value(manifest()).unwrap();
    value["cases"][0]["implicitly_allow_unknown"] = true.into();
    assert!(serde_json::from_value::<ConformanceManifest>(value).is_err());
    let mut value = serde_json::to_value(manifest()).unwrap();
    value["cases"][0]["observed"]["effect"] = "probably_done".into();
    assert!(serde_json::from_value::<ConformanceManifest>(value).is_err());
}
