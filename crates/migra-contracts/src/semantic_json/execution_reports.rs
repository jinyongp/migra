use super::*;
use crate::execution as e;
type Result<T> = std::result::Result<T, SemanticBridgeError>;
fn project<T: serde::de::DeserializeOwned, V: SemanticJson>(value: &V) -> Result<T> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
fn diagnostics<F>(original: &c::Diagnostics, export: &F) -> Result<Vec<crate::CommandDiagnostic>>
where
    F: Fn(&c::Diagnostics) -> Result<Vec<crate::CommandDiagnostic>>,
{
    let issued = export(original)?;
    if issued.len() != original.len()
        || issued.iter().zip(original).any(|(wire, core)| {
            wire.code.0 != core.code.as_str()
                || wire.message != core.message
                || !matches!(
                    (wire.severity, core.severity),
                    (crate::Severity::Error, c::Severity::Error)
                        | (crate::Severity::Warning, c::Severity::Warning)
                        | (crate::Severity::Info, c::Severity::Info)
                )
        })
    {
        return Err(SemanticBridgeError::Unrepresentable);
    }
    Ok(issued)
}
fn effect<F>(value: &c::EffectOutcome, export: &F) -> Result<e::EffectOutcome>
where
    F: Fn(&c::Diagnostics) -> Result<Vec<crate::CommandDiagnostic>>,
{
    Ok(match value {
        c::EffectOutcome::NotStarted { evidence } => e::EffectOutcome::NotStarted {
            evidence: project(evidence)?,
        },
        c::EffectOutcome::Running { job } => e::EffectOutcome::Running {
            job: job.as_ref().map(artifact_ref).transpose()?,
        },
        c::EffectOutcome::Committed { receipt } => e::EffectOutcome::Committed {
            receipt: artifact_ref(receipt)?,
        },
        c::EffectOutcome::RolledBack { receipt } => e::EffectOutcome::RolledBack {
            receipt: artifact_ref(receipt)?,
        },
        c::EffectOutcome::Failed {
            receipt,
            diagnostics: original,
        } => e::EffectOutcome::Failed {
            receipt: artifact_ref(receipt)?,
            diagnostics: diagnostics(original, export)?,
        },
        c::EffectOutcome::StateSatisfied { evidence } => e::EffectOutcome::StateSatisfied {
            evidence: artifact_ref(evidence)?,
        },
        c::EffectOutcome::Unknown { evidence } => e::EffectOutcome::Unknown {
            evidence: project(evidence)?,
        },
    })
}
fn output<F>(value: &c::OutputState, export: &F) -> Result<e::OutputState>
where
    F: Fn(&c::Diagnostics) -> Result<Vec<crate::CommandDiagnostic>>,
{
    Ok(match value {
        c::OutputState::Available {
            schema,
            value,
            receipt,
        } => e::OutputState::Available {
            schema: schema_ref(schema)?,
            value: project(value)?,
            receipt: artifact_ref(receipt)?,
        },
        c::OutputState::NotRequired => e::OutputState::NotRequired,
        c::OutputState::Unavailable {
            diagnostics: original,
        } => e::OutputState::Unavailable {
            diagnostics: diagnostics(original, export)?,
        },
        c::OutputState::Unknown { evidence } => e::OutputState::Unknown {
            evidence: project(evidence)?,
        },
    })
}
fn changes(value: c::ChangeKnowledge) -> crate::domain::ChangeKnowledge {
    match value {
        c::ChangeKnowledge::None => crate::domain::ChangeKnowledge::None,
        c::ChangeKnowledge::Partial => crate::domain::ChangeKnowledge::Partial,
        c::ChangeKnowledge::Complete => crate::domain::ChangeKnowledge::Complete,
        c::ChangeKnowledge::Unknown => crate::domain::ChangeKnowledge::Unknown,
    }
}
/// Export requires the original diagnostic archive; no generic reconstruction
/// of wire provenance from diagnostic code/message is supplied here.
pub fn dispatch_report<F>(
    value: &c::DispatchReport,
    request_domain: &str,
    reservation_domain: &str,
    unit_domain: &str,
    export: &F,
) -> Result<e::DispatchReport>
where
    F: Fn(&c::Diagnostics) -> Result<Vec<crate::CommandDiagnostic>>,
{
    digest(&value.unit_digest, unit_domain)?;
    digest(&value.recovery.meaning_digest, request_domain)?;
    if let Some(reservation) = &value.recovery.reservation {
        digest(&reservation.meaning_digest, reservation_domain)?;
    }
    Ok(e::DispatchReport {
        attempt: project(&value.attempt)?,
        unit_digest: digest(&value.unit_digest, unit_domain)?,
        stage: match value.stage {
            c::DispatchStage::NotDispatched => e::DispatchStage::NotDispatched,
            c::DispatchStage::Dispatched => e::DispatchStage::Dispatched,
            c::DispatchStage::Unknown => e::DispatchStage::Unknown,
        },
        effect: effect(&value.effect, export)?,
        changes: changes(value.changes),
        output: output(&value.output, export)?,
        guard: project(&value.guard)?,
        continuation: match value.continuation {
            c::Continuation::ObserveOriginal => e::Continuation::ObserveOriginal,
            c::Continuation::RecoverOutput => e::Continuation::RecoverOutput,
            c::Continuation::ExplicitResume => e::Continuation::ExplicitResume,
            c::Continuation::StopConfirmed => e::Continuation::StopConfirmed,
            c::Continuation::NoFurtherDispatch => e::Continuation::NoFurtherDispatch,
        },
        stamp: project(&value.stamp)?,
        diagnostics: diagnostics(&value.diagnostics, export)?,
        recovery: project(&value.recovery)?,
        authority_revision: value.authority_revision.as_ref().map(project).transpose()?,
        effect_revision: value.effect_revision.as_ref().map(project).transpose()?,
    })
}
pub fn effect_observation<F>(
    value: &c::EffectObservation,
    export: &F,
) -> Result<e::EffectObservation>
where
    F: Fn(&c::Diagnostics) -> Result<Vec<crate::CommandDiagnostic>>,
{
    Ok(e::EffectObservation {
        attempt: project(&value.attempt)?,
        effect: effect(&value.effect, export)?,
        changes: changes(value.changes),
        output: output(&value.output, export)?,
        guard: project(&value.guard)?,
        coverage: project(&value.coverage)?,
        stamp: project(&value.stamp)?,
        diagnostics: diagnostics(&value.diagnostics, export)?,
        authority_revision: value.authority_revision.as_ref().map(project).transpose()?,
        effect_revision: value.effect_revision.as_ref().map(project).transpose()?,
    })
}
