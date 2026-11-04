//! Exact restoration of raw reports. Actual original-context/evidence validation
//! follows through ExecutionReportValidator; wire claims cannot supply that proof.
use super::execution_records::{id, reference, rev, target, timestamp};
use super::*;
use crate::execution as e;

fn references(values: &[w::ArtifactRef], budget: &mut ValueBudget) -> Result<Vec<c::ArtifactRef>> {
    values.iter().map(|v| reference(v, budget)).collect()
}
fn attempt(value: &e::AttemptRef, budget: &mut ValueBudget) -> Result<c::AttemptRef> {
    budget.node(0)?;
    Ok(c::AttemptRef {
        run_id: id(&value.run_id, budget)?,
        activation_id: id(&value.activation_id, budget)?,
        effect_id: id(&value.effect_id, budget)?,
        attempt_id: id(&value.attempt_id, budget)?,
        session_generation: id(&value.session_generation, budget)?,
    })
}
fn stamp(value: &e::ObservationStamp, budget: &mut ValueBudget) -> Result<c::ObservationStamp> {
    budget.node(0)?;
    Ok(c::ObservationStamp {
        observed_at: timestamp(&value.observed_at, budget)?,
        evidence: references(&value.evidence, budget)?,
    })
}
fn guard(value: &e::GuardState, budget: &mut ValueBudget) -> Result<c::GuardState> {
    budget.node(0)?;
    Ok(match value {
        e::GuardState::Held {
            session_generation,
            evidence,
        } => c::GuardState::Held {
            session_generation: id(session_generation, budget)?,
            evidence: references(evidence, budget)?,
        },
        e::GuardState::Lost { evidence } => c::GuardState::Lost {
            evidence: references(evidence, budget)?,
        },
        e::GuardState::Unknown { evidence } => c::GuardState::Unknown {
            evidence: references(evidence, budget)?,
        },
    })
}
fn changes(value: &d::ChangeKnowledge) -> c::ChangeKnowledge {
    match value {
        d::ChangeKnowledge::None => c::ChangeKnowledge::None,
        d::ChangeKnowledge::Partial => c::ChangeKnowledge::Partial,
        d::ChangeKnowledge::Complete => c::ChangeKnowledge::Complete,
        d::ChangeKnowledge::Unknown => c::ChangeKnowledge::Unknown,
    }
}
fn output<D>(
    value: &e::OutputState,
    budget: &mut ValueBudget,
    diagnostics: &mut D,
) -> Result<c::OutputState>
where
    D: FnMut(&[w::CommandDiagnostic]) -> Result<c::Diagnostics>,
{
    budget.node(0)?;
    Ok(match value {
        e::OutputState::Available {
            schema: format,
            value,
            receipt,
        } => {
            budget.text(&format.id)?;
            budget.text(&format.digest.0)?;
            budget.text(&value.digest.0)?;
            budget.text(&value.byte_length.0)?;
            c::OutputState::Available {
                schema: schema(format)?,
                value: blob(value)?,
                receipt: Box::new(reference(receipt, budget)?),
            }
        }
        e::OutputState::NotRequired => c::OutputState::NotRequired,
        e::OutputState::Unavailable {
            diagnostics: issued,
        } => c::OutputState::Unavailable {
            diagnostics: import_diagnostics(issued, budget, diagnostics)?,
        },
        e::OutputState::Unknown { evidence } => c::OutputState::Unknown {
            evidence: references(evidence, budget)?,
        },
    })
}
fn effect<D>(
    value: &e::EffectOutcome,
    budget: &mut ValueBudget,
    diagnostics: &mut D,
) -> Result<c::EffectOutcome>
where
    D: FnMut(&[w::CommandDiagnostic]) -> Result<c::Diagnostics>,
{
    budget.node(0)?;
    Ok(match value {
        e::EffectOutcome::NotStarted { evidence } => c::EffectOutcome::NotStarted {
            evidence: references(evidence, budget)?,
        },
        e::EffectOutcome::Running { job } => c::EffectOutcome::Running {
            job: job.as_ref().map(|v| reference(v, budget)).transpose()?,
        },
        e::EffectOutcome::Committed { receipt } => c::EffectOutcome::Committed {
            receipt: reference(receipt, budget)?,
        },
        e::EffectOutcome::RolledBack { receipt } => c::EffectOutcome::RolledBack {
            receipt: reference(receipt, budget)?,
        },
        e::EffectOutcome::Failed {
            receipt,
            diagnostics: issued,
        } => c::EffectOutcome::Failed {
            receipt: reference(receipt, budget)?,
            diagnostics: import_diagnostics(issued, budget, diagnostics)?,
        },
        e::EffectOutcome::StateSatisfied { evidence } => c::EffectOutcome::StateSatisfied {
            evidence: reference(evidence, budget)?,
        },
        e::EffectOutcome::Unknown { evidence } => c::EffectOutcome::Unknown {
            evidence: references(evidence, budget)?,
        },
    })
}
fn coverage(value: &e::Coverage, budget: &mut ValueBudget) -> Result<c::Coverage> {
    budget.node(0)?;
    let mut names = |values: &[d::Name]| -> Result<Vec<c::Name>> {
        values
            .iter()
            .map(|v| {
                budget.node(0)?;
                budget.text(&v.0)?;
                name(v)
            })
            .collect()
    };
    Ok(c::Coverage {
        requested: names(&value.requested)?,
        checked: names(&value.checked)?,
        excluded: names(&value.excluded)?,
        unsupported: names(&value.unsupported)?,
    })
}
pub fn dispatch_report<D>(
    value: &e::DispatchReport,
    request_domain: &str,
    reservation_domain: &str,
    unit_domain: &str,
    budget: &mut ValueBudget,
    diagnostics: &mut D,
) -> Result<c::DispatchReport>
where
    D: FnMut(&[w::CommandDiagnostic]) -> Result<c::Diagnostics>,
{
    budget.node(0)?;
    budget.text(&value.unit_digest.0)?;
    budget.text(&value.recovery.meaning_digest.0)?;
    let reservation = value
        .recovery
        .reservation
        .as_ref()
        .map(|v| -> Result<c::ReservationRecovery> {
            budget.node(0)?;
            budget.text(&v.meaning_digest.0)?;
            Ok(c::ReservationRecovery {
                request_id: id(&v.request_id, budget)?,
                meaning_digest: digest(&v.meaning_digest, reservation_domain)?,
            })
        })
        .transpose()?;
    let recovery = c::RecoveryKey {
        target: target(&value.recovery.target, budget)?,
        request_id: id(&value.recovery.request_id, budget)?,
        meaning_digest: digest(&value.recovery.meaning_digest, request_domain)?,
        plan: reference(&value.recovery.plan, budget)?,
        attempt: value
            .recovery
            .attempt
            .as_ref()
            .map(|v| attempt(v, budget))
            .transpose()?,
        reservation,
    };
    Ok(c::DispatchReport {
        attempt: attempt(&value.attempt, budget)?,
        unit_digest: digest(&value.unit_digest, unit_domain)?,
        stage: match value.stage {
            e::DispatchStage::NotDispatched => c::DispatchStage::NotDispatched,
            e::DispatchStage::Dispatched => c::DispatchStage::Dispatched,
            e::DispatchStage::Unknown => c::DispatchStage::Unknown,
        },
        effect: effect(&value.effect, budget, diagnostics)?,
        changes: changes(&value.changes),
        output: output(&value.output, budget, diagnostics)?,
        guard: guard(&value.guard, budget)?,
        continuation: match value.continuation {
            e::Continuation::ObserveOriginal => c::Continuation::ObserveOriginal,
            e::Continuation::RecoverOutput => c::Continuation::RecoverOutput,
            e::Continuation::ExplicitResume => c::Continuation::ExplicitResume,
            e::Continuation::StopConfirmed => c::Continuation::StopConfirmed,
            e::Continuation::NoFurtherDispatch => c::Continuation::NoFurtherDispatch,
        },
        authority_revision: value
            .authority_revision
            .as_ref()
            .map(|v| rev(v, budget))
            .transpose()?,
        effect_revision: value
            .effect_revision
            .as_ref()
            .map(|v| rev(v, budget))
            .transpose()?,
        stamp: stamp(&value.stamp, budget)?,
        diagnostics: import_diagnostics(&value.diagnostics, budget, diagnostics)?,
        recovery,
    })
}
pub fn effect_observation<D>(
    value: &e::EffectObservation,
    budget: &mut ValueBudget,
    diagnostics: &mut D,
) -> Result<c::EffectObservation>
where
    D: FnMut(&[w::CommandDiagnostic]) -> Result<c::Diagnostics>,
{
    budget.node(0)?;
    Ok(c::EffectObservation {
        attempt: attempt(&value.attempt, budget)?,
        effect: effect(&value.effect, budget, diagnostics)?,
        changes: changes(&value.changes),
        output: output(&value.output, budget, diagnostics)?,
        guard: guard(&value.guard, budget)?,
        authority_revision: value
            .authority_revision
            .as_ref()
            .map(|v| rev(v, budget))
            .transpose()?,
        effect_revision: value
            .effect_revision
            .as_ref()
            .map(|v| rev(v, budget))
            .transpose()?,
        coverage: coverage(&value.coverage, budget)?,
        stamp: stamp(&value.stamp, budget)?,
        diagnostics: import_diagnostics(&value.diagnostics, budget, diagnostics)?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        diagnostic_archive::DiagnosticArchive,
        diagnostics::{CodecDiagnosticSubject, DiagnosticCatalog},
    };
    use serde_json::{Value, json};
    const REQUEST: &str = "fixture/request";
    const RESERVATION: &str = "fixture/reservation";
    const UNIT: &str = "fixture/unit";
    fn budget() -> ValueBudget {
        ValueBudget {
            nodes: 8192,
            max_depth: 64,
            string_bytes: 1024 * 1024,
        }
    }
    fn reference() -> Value {
        json!({"kind":"migra.data","format_revision":1,"digest":w::codec::sha256(b"fixture"),"byte_length":"7"})
    }
    fn diagnostic() -> w::CommandDiagnostic {
        let catalog = DiagnosticCatalog::builtin().unwrap();
        catalog
            .codec_error(
                CodecErrorCode::DuplicateKey.into(),
                CodecDiagnosticSubject::UserRequest,
                w::Phase::BeforeDispatch,
                catalog.input_facts(
                    w::OpaqueId("original-invocation".into()),
                    w::Program::Migra,
                    vec!["apply".into()],
                ),
            )
            .unwrap()
            .diagnostics
            .remove(0)
    }
    fn attempt() -> Value {
        json!({"run_id":"run-original","activation_id":"activation-original","effect_id":"effect-original","attempt_id":"attempt-original","session_generation":"session-original"})
    }
    pub(crate) fn unknown_report() -> e::DispatchReport {
        let admission = crate::raw_core::execution_records::tests::admission();
        serde_json::from_value(json!({"attempt":attempt(),"unit_digest":w::codec::sha256(b"unit"),"stage":"unknown","effect":{"kind":"unknown","evidence":[]},"changes":"unknown","output":{"kind":"unknown","evidence":[]},"guard":{"kind":"unknown","evidence":[]},"continuation":"observe_original","stamp":{"observed_at":"2026-11-04T00:00:00Z","evidence":[]},"diagnostics":[diagnostic()],"recovery":{"target":admission.binding.target,"request_id":"request-original","meaning_digest":w::codec::sha256(b"request"),"plan":reference(),"attempt":attempt(),"reservation":{"request_id":"reservation-original","meaning_digest":w::codec::sha256(b"reservation")}}})).unwrap()
    }
    #[test]
    fn unknown_report_preserves_original_context_reservation_domains_and_full_diagnostics() {
        let archive = DiagnosticArchive::new(64, 1024 * 1024);
        let original = unknown_report();
        let restored = dispatch_report(
            &original,
            REQUEST,
            RESERVATION,
            UNIT,
            &mut budget(),
            &mut |records| archive.import(records),
        )
        .unwrap();
        let export = |records: &c::Diagnostics| {
            archive
                .export(records)
                .map_err(|_| semantic_json::SemanticBridgeError::Unrepresentable)
        };
        assert_eq!(
            semantic_json::dispatch_report(&restored, REQUEST, RESERVATION, UNIT, &export).unwrap(),
            original
        );
        assert_eq!(restored.recovery.meaning_digest.domain().as_str(), REQUEST);
        assert_eq!(
            restored
                .recovery
                .reservation
                .as_ref()
                .unwrap()
                .meaning_digest
                .domain()
                .as_str(),
            RESERVATION
        );
        assert!(
            semantic_json::dispatch_report(&restored, REQUEST, "other-reservation", UNIT, &export)
                .is_err()
        );
        assert!(
            semantic_json::dispatch_report(&restored, "other-request", RESERVATION, UNIT, &export)
                .is_err()
        );
        assert!(
            semantic_json::dispatch_report(&restored, REQUEST, RESERVATION, "other-unit", &export)
                .is_err()
        );
        assert!(
            semantic_json::dispatch_report(&restored, REQUEST, RESERVATION, UNIT, &|_| Ok(vec![]))
                .is_err()
        );
        assert!(
            dispatch_report(
                &original,
                REQUEST,
                RESERVATION,
                UNIT,
                &mut budget(),
                &mut |_| Ok(vec![])
            )
            .is_err()
        );
    }
    #[test]
    fn every_raw_effect_output_and_guard_variant_survives_without_promoting_a_receipt() {
        // Raw compatibility coverage only, not causal validity or authenticity.
        let issued = diagnostic();
        let archive = DiagnosticArchive::new(64, 1024 * 1024);
        let effects = [
            json!({"kind":"not_started","evidence":[reference()]}),
            json!({"kind":"running"}),
            json!({"kind":"running","job":reference()}),
            json!({"kind":"committed","receipt":reference()}),
            json!({"kind":"rolled_back","receipt":reference()}),
            json!({"kind":"failed","receipt":reference(),"diagnostics":[issued.clone()]}),
            json!({"kind":"state_satisfied","evidence":reference()}),
            json!({"kind":"unknown","evidence":[]}),
        ];
        let outputs = [
            json!({"kind":"not_required"}),
            json!({"kind":"available","schema":{"id":"fixture.output","revision":1,"digest":w::codec::sha256(b"schema")},"value":{"digest":w::codec::sha256(b"output"),"byte_length":"6"},"receipt":reference()}),
            json!({"kind":"unavailable","diagnostics":[issued.clone()]}),
            json!({"kind":"unknown","evidence":[reference()]}),
        ];
        let guards = [
            json!({"kind":"held","session_generation":"session-original","evidence":[reference()]}),
            json!({"kind":"lost","evidence":[reference()]}),
            json!({"kind":"unknown","evidence":[]}),
        ];
        for effect in effects {
            for output in &outputs {
                for guard in &guards {
                    let original: e::EffectObservation = serde_json::from_value(json!({"attempt":attempt(),"effect":effect,"changes":"partial","output":output,"guard":guard,"coverage":{"requested":["tables","indexes"],"checked":["tables"],"excluded":[],"unsupported":["indexes"]},"stamp":{"observed_at":"2026-11-04T00:00:00Z","evidence":[reference()]},"diagnostics":[issued.clone()],"authority_revision":"authority-19","effect_revision":"effect-7"})).unwrap();
                    let restored = effect_observation(&original, &mut budget(), &mut |records| {
                        archive.import(records)
                    })
                    .unwrap();
                    let projected = semantic_json::effect_observation(&restored, &|records| {
                        archive
                            .export(records)
                            .map_err(|_| semantic_json::SemanticBridgeError::Unrepresentable)
                    })
                    .unwrap();
                    assert_eq!(projected, original);
                }
            }
        }
    }
    #[test]
    fn malformed_stamp_and_exhausted_report_projection_budget_fail_closed() {
        let mut original = unknown_report();
        let archive = DiagnosticArchive::new(64, 1024 * 1024);
        let mut limits = budget();
        limits.nodes = 0;
        assert_eq!(
            dispatch_report(
                &original,
                REQUEST,
                RESERVATION,
                UNIT,
                &mut limits,
                &mut |v| archive.import(v)
            )
            .err()
            .unwrap()
            .code,
            CodecErrorCode::ResourceLimit
        );
        original.stamp.observed_at.0 = "2026-02-30T00:00:00Z".into();
        assert_eq!(
            dispatch_report(
                &original,
                REQUEST,
                RESERVATION,
                UNIT,
                &mut budget(),
                &mut |v| archive.import(v)
            )
            .err()
            .unwrap()
            .code,
            CodecErrorCode::InvalidValue
        );
    }
}
