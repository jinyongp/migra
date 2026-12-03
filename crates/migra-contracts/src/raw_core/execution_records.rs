//! Restore only already strict-admitted, bounded execution record DTOs. Results
//! remain raw; provenance, physical identity and report validation are separate.
use super::*;
use crate::execution as e;

pub(super) fn id<T>(value: &w::OpaqueId, budget: &mut ValueBudget) -> Result<c::Id<T>> {
    budget.node(0)?;
    budget.text(&value.0)?;
    identity(value)
}
pub(super) fn rev(value: &w::Revision, budget: &mut ValueBudget) -> Result<c::Revision> {
    budget.node(0)?;
    budget.text(&value.0)?;
    revision(value)
}
pub(super) fn reference(
    value: &w::ArtifactRef,
    budget: &mut ValueBudget,
) -> Result<c::ArtifactRef> {
    budget.node(0)?;
    budget.text(&value.kind)?;
    budget.text(&value.digest.0)?;
    budget.text(&value.byte_length.0)?;
    artifact(value)
}
fn profile(
    value: &d::FixedRuntimeProfileRef,
    budget: &mut ValueBudget,
) -> Result<c::RuntimeProfileRef> {
    budget.node(0)?;
    Ok(c::RuntimeProfileRef {
        adapter_id: id(&value.adapter_id, budget)?,
        descriptor: reference(&value.descriptor, budget)?,
        profile_id: id(&value.profile_id, budget)?,
        runtime_manifest: reference(&value.runtime_manifest, budget)?,
    })
}
fn observed(
    value: &e::ObservedTargetIdentity,
    budget: &mut ValueBudget,
) -> Result<c::ObservedTargetIdentity> {
    budget.node(0)?;
    Ok(match value {
        e::ObservedTargetIdentity::Database {
            physical_target_id,
            target_incarnation,
            authority_presence,
        } => c::ObservedTargetIdentity::Database {
            physical_target_id: id(physical_target_id, budget)?,
            target_incarnation: target_incarnation
                .as_ref()
                .map(|v| id(v, budget))
                .transpose()?,
            authority_presence: match authority_presence {
                e::AuthorityPresence::Present => c::AuthorityPresence::Present,
                e::AuthorityPresence::Absent => c::AuthorityPresence::Absent,
                e::AuthorityPresence::Unknown => c::AuthorityPresence::Unknown,
            },
        },
        e::ObservedTargetIdentity::Storage {
            authority,
            namespace,
            revision,
        } => {
            budget.text(&namespace.0)?;
            c::ObservedTargetIdentity::Storage {
                authority: reference(authority, budget)?,
                namespace: name(namespace)?,
                revision: rev(revision, budget)?,
            }
        }
        e::ObservedTargetIdentity::Resource {
            identity_schema,
            identity,
            authority,
            revision,
        } => {
            budget.text(&identity_schema.id)?;
            budget.text(&identity_schema.digest.0)?;
            c::ObservedTargetIdentity::Resource {
                identity_schema: schema(identity_schema)?,
                identity: reference(identity, budget)?,
                authority: reference(authority, budget)?,
                revision: rev(revision, budget)?,
            }
        }
    })
}
fn inspection(
    value: &e::InspectionTarget,
    budget: &mut ValueBudget,
) -> Result<c::InspectionTarget> {
    budget.node(0)?;
    Ok(c::InspectionTarget {
        registered_target_id: id(&value.registered_target_id, budget)?,
        binding: reference(&value.binding, budget)?,
        binding_revision: rev(&value.binding_revision, budget)?,
        profile: profile(&value.profile, budget)?,
        expected_identity: value
            .expected_identity
            .as_ref()
            .map(|v| observed(v, budget))
            .transpose()?,
        requested_scope: value
            .requested_scope
            .as_ref()
            .map(|v| reference(v, budget))
            .transpose()?,
    })
}

pub fn inspection_target(
    value: &e::InspectionTarget,
    budget: &mut ValueBudget,
) -> Result<c::InspectionTarget> {
    inspection(value, budget)
}
pub(super) fn target(
    value: &e::TargetBinding,
    budget: &mut ValueBudget,
) -> Result<c::TargetBinding> {
    budget.node(0)?;
    budget.text(&value.resource_name.0)?;
    Ok(c::TargetBinding {
        binding: reference(&value.binding, budget)?,
        binding_revision: rev(&value.binding_revision, budget)?,
        identity: binding_identity(&value.identity, budget)?,
        resource_name: name(&value.resource_name)?,
        profile: profile(&value.profile, budget)?,
    })
}
fn binding(
    value: &e::ExecutionBinding,
    meaning_domain: &str,
    budget: &mut ValueBudget,
) -> Result<c::ExecutionBinding> {
    budget.node(0)?;
    budget.text(&value.meaning_digest.0)?;
    Ok(c::ExecutionBinding {
        target: target(&value.target, budget)?,
        candidate: reference(&value.candidate, budget)?,
        plan: reference(&value.plan, budget)?,
        request_id: id(&value.request_id, budget)?,
        meaning_digest: digest(&value.meaning_digest, meaning_domain)?,
    })
}
pub(super) fn timestamp(value: &d::Timestamp, budget: &mut ValueBudget) -> Result<c::Timestamp> {
    budget.node(0)?;
    budget.text(&value.0)?;
    StandardScalars.timestamp(value.0.clone()).map_err(invalid)
}
pub fn bootstrap_record(
    value: &e::BootstrapRecord,
    meaning_domain: &str,
    budget: &mut ValueBudget,
) -> Result<c::BootstrapRecord> {
    budget.node(0)?;
    budget.text(&value.binding.meaning_digest.0)?;
    let context = &value.binding.context;
    Ok(c::BootstrapRecord {
        binding: c::BootstrapBinding {
            target: inspection(&value.binding.target, budget)?,
            observed_physical_target_id: id(&value.binding.observed_physical_target_id, budget)?,
            intended_incarnation: id(&value.binding.intended_incarnation, budget)?,
            context: c::BootstrapContext {
                project_id: id(&context.project_id, budget)?,
                scope_id: id(&context.scope_id, budget)?,
                graph_id: context
                    .graph_id
                    .as_ref()
                    .map(|v| id(v, budget))
                    .transpose()?,
            },
            candidate: reference(&value.binding.candidate, budget)?,
            plan: reference(&value.binding.plan, budget)?,
            request_id: id(&value.binding.request_id, budget)?,
            meaning_digest: digest(&value.binding.meaning_digest, meaning_domain)?,
        },
        physical_target_id: id(&value.physical_target_id, budget)?,
        target_incarnation: id(&value.target_incarnation, budget)?,
        run_id: id(&value.run_id, budget)?,
        creation_receipt: reference(&value.creation_receipt, budget)?,
        authority_revision: rev(&value.authority_revision, budget)?,
        created_at: timestamp(&value.created_at, budget)?,
    })
}
pub fn admission_record(
    value: &e::AdmissionRecord,
    meaning_domain: &str,
    budget: &mut ValueBudget,
) -> Result<c::AdmissionRecord> {
    budget.node(0)?;
    Ok(c::AdmissionRecord {
        binding: binding(&value.binding, meaning_domain, budget)?,
        run_id: id(&value.run_id, budget)?,
        activation_id: id(&value.activation_id, budget)?,
        admission_revision: rev(&value.admission_revision, budget)?,
        receipt: reference(&value.receipt, budget)?,
        accepted_at: timestamp(&value.accepted_at, budget)?,
    })
}
pub fn effect_ticket(
    value: &e::EffectTicket,
    meaning_domain: &str,
    unit_domain: &str,
    budget: &mut ValueBudget,
) -> Result<c::EffectTicket> {
    budget.node(0)?;
    budget.text(&value.unit_digest.0)?;
    let mut segments = Vec::new();
    for segment in &value.qualified_step.0 {
        budget.node(0)?;
        budget.text(&segment.0)?;
        segments.push(name(segment)?);
    }
    let expected_effect_revision = match &value.expected_effect_revision {
        w::storage::ExpectedRevision::Absent {} => c::ExpectedRevision::Absent,
        w::storage::ExpectedRevision::Exact { revision } => c::ExpectedRevision::Exact {
            revision: rev(revision, budget)?,
        },
    };
    Ok(c::EffectTicket {
        admission: admission_record(&value.admission, meaning_domain, budget)?,
        target: target(&value.target, budget)?,
        attempt: c::AttemptRef {
            run_id: id(&value.attempt.run_id, budget)?,
            activation_id: id(&value.attempt.activation_id, budget)?,
            effect_id: id(&value.attempt.effect_id, budget)?,
            attempt_id: id(&value.attempt.attempt_id, budget)?,
            session_generation: id(&value.attempt.session_generation, budget)?,
        },
        qualified_step: StandardScalars.step_path(segments).map_err(invalid)?,
        unit_digest: digest(&value.unit_digest, unit_domain)?,
        expected_effect_revision,
        authority_proof: reference(&value.authority_proof, budget)?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{Value, json};
    const MEANING: &str = "fixture/execution-request-meaning";
    const UNIT: &str = "fixture/execution-unit";
    fn budget() -> ValueBudget {
        ValueBudget {
            nodes: 4096,
            max_depth: 64,
            string_bytes: 65536,
        }
    }
    fn reference(kind: &str) -> Value {
        json!({"kind":kind,"format_revision":1,"digest":w::codec::sha256(b"fixture"),"byte_length":"7"})
    }
    fn profile() -> Value {
        json!({"adapter_id":"postgres","descriptor":reference("migra.adapter"),"profile_id":"original-profile","runtime_manifest":reference("migra.release")})
    }
    fn target() -> Value {
        json!({"binding":reference("migra.binding_record"),"binding_revision":"binding-7","identity":{"kind":"storage","authority":reference("migra.data"),"namespace":"arbitrary tenant/東京","revision":"scope-4"},"resource_name":"db/main","profile":profile()})
    }
    pub(crate) fn admission() -> e::AdmissionRecord {
        serde_json::from_value(json!({
        "binding":{"target":target(),"candidate":reference("migra.candidate"),"plan":reference("migra.plan"),"request_id":"request-original","meaning_digest":w::codec::sha256(b"meaning")},
        "run_id":"run-original","activation_id":"activation-original","admission_revision":"admission-13","receipt":reference("migra.data"),"accepted_at":"2026-11-04T00:00:00Z"
    })).unwrap()
    }
    fn bootstrap(identity: Option<Value>, graph: bool) -> e::BootstrapRecord {
        let mut target = json!({"registered_target_id":"registered-original","binding":reference("migra.binding_record"),"binding_revision":"binding-2","profile":profile()});
        if let Some(identity) = identity {
            target["expected_identity"] = identity;
        }
        let mut context = json!({"project_id":"project-original","scope_id":"scope-original"});
        if graph {
            context["graph_id"] = json!("graph-original");
        }
        serde_json::from_value(json!({
            "binding":{"target":target,"observed_physical_target_id":"physical-original","intended_incarnation":"incarnation-original","context":context,"candidate":reference("migra.candidate"),"plan":reference("migra.plan"),"request_id":"bootstrap-original","meaning_digest":w::codec::sha256(b"bootstrap")},
            "physical_target_id":"physical-original","target_incarnation":"incarnation-original","run_id":"bootstrap-run-original","creation_receipt":reference("migra.data"),"authority_revision":"authority-1","created_at":"2026-11-04T00:00:00.123Z"
        })).unwrap()
    }
    #[test]
    fn bootstrap_restoration_preserves_all_identity_kinds_and_absent_fields() {
        for identity in [
            None,
            Some(
                json!({"kind":"database","physical_target_id":"physical-original","authority_presence":"unknown"}),
            ),
            Some(
                json!({"kind":"database","physical_target_id":"physical-original","target_incarnation":"incarnation-original","authority_presence":"present"}),
            ),
            Some(
                json!({"kind":"storage","authority":reference("migra.data"),"namespace":"arbitrary/東京","revision":"scope-2"}),
            ),
            Some(
                json!({"kind":"resource","identity_schema":{"id":"fixture.identity","revision":1,"digest":w::codec::sha256(b"schema")},"identity":reference("migra.data"),"authority":reference("migra.data"),"revision":"identity-4"}),
            ),
        ] {
            for graph in [false, true] {
                let original = bootstrap(identity.clone(), graph);
                let restored = bootstrap_record(&original, MEANING, &mut budget()).unwrap();
                assert_eq!(
                    semantic_json::bootstrap_record(&restored, MEANING).unwrap(),
                    original
                );
                assert_eq!(restored.binding.meaning_digest.domain().as_str(), MEANING);
                assert_eq!(restored.created_at.as_str(), "2026-11-04T00:00:00.123Z");
                assert!(semantic_json::bootstrap_record(&restored, "other-domain").is_err());
            }
        }
    }
    #[test]
    fn admission_and_tickets_preserve_original_attempt_target_and_digest_domains() {
        let original = admission();
        let restored = admission_record(&original, MEANING, &mut budget()).unwrap();
        assert_eq!(
            semantic_json::admission_record(&restored, MEANING).unwrap(),
            original
        );
        for expected in [
            json!({"kind":"absent"}),
            json!({"kind":"exact","revision":"effect-8"}),
        ] {
            let ticket: e::EffectTicket = serde_json::from_value(json!({
                "admission":original,"target":target(),"attempt":{"run_id":"run-original","activation_id":"activation-original","effect_id":"effect-original","attempt_id":"attempt-original","session_generation":"session-original"},
                "qualified_step":["root","batch/body","step"],"unit_digest":w::codec::sha256(b"unit"),"expected_effect_revision":expected,"authority_proof":reference("migra.data")
            })).unwrap();
            let restored = effect_ticket(&ticket, MEANING, UNIT, &mut budget()).unwrap();
            assert_eq!(
                semantic_json::effect_ticket(&restored, MEANING, UNIT).unwrap(),
                ticket
            );
            assert_eq!(restored.attempt.attempt_id.as_str(), "attempt-original");
            assert_eq!(restored.unit_digest.domain().as_str(), UNIT);
            assert!(semantic_json::effect_ticket(&restored, "other-meaning", UNIT).is_err());
            assert!(semantic_json::effect_ticket(&restored, MEANING, "other-unit").is_err());
        }
    }
    #[test]
    fn exhausted_projection_budgets_and_invalid_dates_do_not_restore_records() {
        let original = bootstrap(None, false);
        let mut limits = budget();
        limits.nodes = 0;
        assert_eq!(
            bootstrap_record(&original, MEANING, &mut limits)
                .err()
                .unwrap()
                .code,
            CodecErrorCode::ResourceLimit
        );
        let mut limits = budget();
        limits.string_bytes = 0;
        assert_eq!(
            bootstrap_record(&original, MEANING, &mut limits)
                .err()
                .unwrap()
                .code,
            CodecErrorCode::ResourceLimit
        );
        let mut value = admission();
        value.accepted_at.0 = "2026-02-30T00:00:00Z".into();
        assert!(admission_record(&value, MEANING, &mut budget()).is_err());
    }
}
