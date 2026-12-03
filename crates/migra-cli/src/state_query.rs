//! Explicit native observations and comparisons of fixed, typed state.
use crate::{
    build_artifacts as objects, environment_outcome::Progress,
    initialization_command::Publications, local_project::LocalProjectOwner, lock_command,
    plan_observation, plan_selection,
};
use migra_app::foundation::{CallContext, PortError, UseCaseContext};
use migra_contracts::{
    self as w, ArtifactRef, ConditionStatus, Nullable, OpaqueId,
    cli::{
        BoundSelectionView, CheckResult, DiffData, DiffInput, GateResult, InspectData,
        InspectInput, MeaningChange, MeaningDiff, SelectionResolved, StateRef, UncheckedLayer,
    },
    codec::CodecFailure,
    commands::CodecError,
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationFault, connection_policy::RegisteredConnectionPolicy,
    local_authorization::LocalAuthorizationFault,
};
use migra_store::management::LocalManagementStore;
use serde_json::Value;
use std::{collections::BTreeSet, sync::Arc};

const OBSERVATION: &str = "migra.target_observation";

pub(crate) async fn inspect<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    input: &InspectInput,
    publications: &Publications,
) -> Result<InspectData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let call = &context.call;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "inspect.scope");
    let registration = plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        &input.selection,
        publications,
    )
    .await?;
    let roots = host.roots();
    let target = w::raw_core::identity(&registration.selected.target).map_err(|_| invalid())?;
    let scope = w::raw_core::identity(&registration.selected.scope).map_err(|_| invalid())?;
    let policy = RegisteredConnectionPolicy::load(
        roots.state().clone(),
        stores.project_id(),
        &target,
        &scope,
        call,
    )
    .map_err(|code| publications.error(code, "inspect.connection-policy"))?;
    let profile = policy.document().target.profile.clone();
    let lock = lock_command::read_lock(registry, roots, stores, call, publications).await?;
    if !lock.document.profiles.contains(&profile) {
        return Err(publications.error(ErrorCode::Conflict, "inspect.locked-reader-profile"));
    }
    let scope = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(&registration.declaration.selector).map_err(|_| invalid())?,
        publications,
    )?;
    let observation = plan_observation::observe(
        Arc::new(policy),
        host.shared_policy_source(),
        stores.project_id(),
        &registration,
        scope.artifact(),
        &profile,
        None,
        call,
        publications,
    )
    .await?;
    let observation_time = observation.inspection.stamp.observed_at.as_str();
    let (physical_target_id, target_incarnation, authority_presence) =
        match &observation.inspection.actual_identity {
            c::IdentityObservation::Observed { value, .. } => match value.as_ref() {
                c::ObservedTargetIdentity::Database {
                    physical_target_id,
                    target_incarnation,
                    authority_presence,
                } => (
                    Some(OpaqueId(physical_target_id.as_str().into())),
                    target_incarnation
                        .as_ref()
                        .map(|id| OpaqueId(id.as_str().into())),
                    match authority_presence {
                        c::AuthorityPresence::Present => "present",
                        c::AuthorityPresence::Absent => "absent",
                        c::AuthorityPresence::Unknown => "unknown",
                    },
                ),
                _ => return Err(invalid()),
            },
            _ => (None, None, "unknown"),
        };
    let check_status = |check: &c::CheckResult| match check {
        c::CheckResult::Satisfied { .. } => ConditionStatus::Satisfied,
        c::CheckResult::Unsatisfied { .. } => ConditionStatus::Unsatisfied,
        c::CheckResult::Unknown { .. } | c::CheckResult::NotChecked { .. } => {
            ConditionStatus::Unknown
        }
    };
    let statuses = [
        ("identity", check_status(&observation.inspection.identity)),
        (
            "profile",
            check_status(&observation.inspection.profile_eligibility),
        ),
        ("scope", check_status(&observation.inspection.scope)),
    ];
    let covered = statuses
        .into_iter()
        .chain(
            input
                .coverage
                .iter()
                .filter(|label| !statuses.iter().any(|(covered, _)| label == covered))
                .map(|label| (label.as_str(), ConditionStatus::Unknown)),
        )
        .collect::<Vec<_>>();
    let state = {
        let mut state = serde_json::Map::new();
        state.insert(
            "authority_presence".into(),
            serde_json::json!(authority_presence),
        );
        if let Some(id) = &physical_target_id {
            state.insert("physical_target_id".into(), serde_json::json!(id));
        }
        if let Some(id) = &target_incarnation {
            state.insert("target_incarnation".into(), serde_json::json!(id));
        }
        if let Some(revision) = observation.authority_revision {
            state.insert(
                "authority_revision".into(),
                serde_json::json!(revision.to_string()),
            );
        }
        state.insert(
            "scope".into(),
            serde_json::to_value(&registration.declaration.selector).map_err(|_| invalid())?,
        );
        state.insert("facts".into(), Value::Object(observation.inspection.facts.iter().map(|fact| {
            let digest = w::semantic_json::digest(&fact.value.digest, "migra/blob/1/raw").map_err(|_| invalid())?;
            Ok((fact.name.as_str().into(), serde_json::json!({"digest":digest,"byte_length":fact.value.byte_length.to_string()})))
        }).collect::<Result<_, PortError>>()?));
        Value::Object(state)
    };
    let artifact = objects::freeze(
        registry,
        "migra.data",
        serde_json::json!({
            "kind": OBSERVATION, "version": 1, "project_id": stores.project_id().as_str(), "observed_at": observation_time,
            "target_id": registration.selected.target, "target_revision": registration.target.revision,
            "scope_id": registration.selected.scope, "scope_revision": registration.scope.revision,
            "graph_id": registration.selected.graph, "profile": profile,
            "policy": observation.policy, "checks": covered, "state": state,
        }),
        publications,
    )?;
    let operation = StandardScalars
        .identity(format!("inspect:{}", call.correlation_id.as_str()))
        .map_err(|_| invalid())?;
    let mut progress = Progress::default();
    for item in [&scope, &artifact] {
        objects::publish(
            stores,
            registry,
            &operation,
            item,
            call,
            publications,
            &mut progress,
        )
        .await?;
    }
    let checks = covered
        .into_iter()
        .map(|(label, status)| CheckResult {
            code: label.into(),
            status,
            subject_ref: registration.selected.target.0.clone(),
            evidence_refs: vec![artifact.artifact().clone()],
            diagnostics: vec![],
        })
        .collect::<Vec<_>>();
    let coverage = GateResult {
        checked_layers: checks
            .iter()
            .filter(|check| check.status != ConditionStatus::Unknown)
            .map(|check| check.code.clone())
            .collect(),
        unchecked_layers: checks
            .iter()
            .filter(|check| check.status == ConditionStatus::Unknown)
            .map(|check| UncheckedLayer {
                layer: check.code.clone(),
                reason: "The authorized reader did not establish this fact.".into(),
            })
            .collect(),
        checks,
    };
    let connection_revision = match &registration.target.record.state {
        w::cli::TargetState::Active {
            connection_revision,
            ..
        } => connection_revision.clone(),
        _ => return Err(invalid()),
    };
    let selected = registration.selected;
    let selection = SelectionResolved {
        requested: input.selection.clone(),
        sources: vec![],
        project_id: OpaqueId(stores.project_id().as_str().into()),
        environment_id: nullable(selected.environment.map(|(id, _)| id)),
        binding_id: nullable(selected.binding.as_ref().map(|(id, _)| id.clone())),
        binding_revision: nullable(selected.binding.map(|(_, revision)| revision)),
        goal_revision: Nullable::Null,
        target_ref: selected.target,
        target_binding_revision: registration.target.revision,
        adapter_id: profile.adapter_id.0,
        adapter_digest: profile.descriptor.digest,
        connection_revision,
        physical_target_id: nullable(physical_target_id),
        target_incarnation: nullable(target_incarnation),
        identity_evidence_ref: Nullable::Value(artifact.artifact().clone()),
        scope_id: selected.scope,
        scope_revision: registration.scope.revision,
        scope_digest: scope.artifact().digest.clone(),
        resolved_extent: Nullable::Value(scope.artifact().clone()),
        graph_id: Nullable::Value(selected.graph),
        graph_revision: Nullable::Null,
        graph_digest: Nullable::Null,
        goal_digest: nullable(selected.goal.as_ref().map(|item| item.digest.clone())),
        goal_ref: nullable(selected.goal),
    };
    Ok(InspectData {
        selection: BoundSelectionView::Database {
            selection: Box::new(selection),
        },
        observation_ref: artifact.artifact().clone(),
        observed_at: w::domain::Timestamp(observation_time.into()),
        gate: coverage,
    })
}

struct State {
    reference: ArtifactRef,
    document: Value,
    observation: bool,
}

pub(crate) fn live(input: &DiffInput) -> bool {
    matches!(input.left, StateRef::Live { .. }) || matches!(input.right, StateRef::Live { .. })
}

pub(crate) async fn diff<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    input: &DiffInput,
    publications: &Publications,
) -> Result<DiffData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let read = |state: StateRef| async move {
        let (reference, observation) = match state {
            StateRef::Artifact { r#ref } => (r#ref.clone(), false),
            StateRef::Observation { r#ref } => (r#ref.clone(), true),
            StateRef::Live {
                selection,
                coverage,
            } => (
                inspect(
                    registry,
                    host,
                    stores,
                    context,
                    &InspectInput {
                        selection: selection.clone(),
                        coverage: coverage.clone(),
                    },
                    publications,
                )
                .await?
                .observation_ref,
                true,
            ),
        };
        let bytes = objects::read(stores, &reference, &context.call, publications).await?;
        ProtocolCodec::new(registry)
            .verify_artifact(&reference, &bytes, objects::limits())
            .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "diff.state"))?;
        let document = w::codec::parse_json(&bytes, &objects::limits())
            .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "diff.state"))?;
        if observation
            && (document["kind"] != OBSERVATION
                || document["version"] != 1
                || document["project_id"] != stores.project_id().as_str())
        {
            return Err(publications.error(ErrorCode::Conflict, "diff.observation-scope"));
        }
        Ok(State {
            reference,
            document,
            observation,
        })
    };
    let left = read(input.left.clone()).await?;
    let right = read(input.right.clone()).await?;
    if left.observation != right.observation
        || left.reference.kind != right.reference.kind
        || left.reference.format_revision != right.reference.format_revision
    {
        return Err(publications.error(ErrorCode::InvalidInput, "diff.incomparable-state"));
    }
    let mut observations = Vec::new();
    let (before, after, complete) = if left.observation {
        if left.document["state"]["scope"] != right.document["state"]["scope"]
            || left.document["profile"] != right.document["profile"]
        {
            return Err(publications.error(ErrorCode::Conflict, "diff.observation-scope"));
        }
        observations.extend([left.reference.clone(), right.reference.clone()]);
        observations.dedup();
        let complete = [&left, &right].iter().all(|state| {
            state.document["checks"].as_array().is_some_and(|checks| {
                !checks.is_empty() && checks.iter().all(|check| check[1] == "satisfied")
            })
        });
        (&left.document["state"], &right.document["state"], complete)
    } else {
        (&left.document, &right.document, true)
    };
    let mut changes = Vec::new();
    if complete {
        compare(Some(before), Some(after), "", &mut changes)
            .map_err(|_| publications.error(ErrorCode::BudgetExceeded, "diff.change-count"))?;
    }
    let changes = changes
        .into_iter()
        .map(|(path, change)| MeaningDiff {
            path,
            change,
            before_ref: if change == MeaningChange::Added {
                Nullable::Null
            } else {
                Nullable::Value(left.reference.clone())
            },
            after_ref: if change == MeaningChange::Removed {
                Nullable::Null
            } else {
                Nullable::Value(right.reference.clone())
            },
            explanation: "Compared the corresponding field in the exact retained states.".into(),
        })
        .collect::<Vec<_>>();
    let coverage = GateResult {
        checks: vec![CheckResult {
            code: "comparable_coverage".into(),
            status: if complete {
                ConditionStatus::Satisfied
            } else {
                ConditionStatus::Unknown
            },
            subject_ref: left.reference.digest.0.clone(),
            evidence_refs: observations.clone(),
            diagnostics: vec![],
        }],
        checked_layers: vec!["fixed_state".into()],
        unchecked_layers: if complete {
            vec![]
        } else {
            vec![UncheckedLayer {
                layer: "target".into(),
                reason: "Some target facts remain unobserved.".into(),
            }]
        },
    };
    Ok(DiffData {
        left: input.left.clone(),
        right: input.right.clone(),
        observations,
        has_changes: !changes.is_empty(),
        changes,
        coverage,
    })
}

fn compare(
    before: Option<&Value>,
    after: Option<&Value>,
    path: &str,
    changes: &mut Vec<(String, MeaningChange)>,
) -> Result<(), ()> {
    if before == after {
        return Ok(());
    }
    if let (Some(Value::Object(before)), Some(Value::Object(after))) = (before, after) {
        let keys = before.keys().chain(after.keys()).collect::<BTreeSet<_>>();
        for key in keys {
            compare(
                before.get(key),
                after.get(key),
                &format!("{path}/{}", key.replace('~', "~0").replace('/', "~1")),
                changes,
            )?;
        }
        return Ok(());
    }
    if changes.len() >= 1024 {
        return Err(());
    }
    let change = match (before, after) {
        (None, Some(_)) => MeaningChange::Added,
        (Some(_), None) => MeaningChange::Removed,
        _ => MeaningChange::Replaced,
    };
    changes.push((path.into(), change));
    Ok(())
}

fn nullable<T>(value: Option<T>) -> Nullable<T> {
    value.map_or(Nullable::Null, Nullable::Value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_paths_are_sorted_escaped_and_bounded_without_exposing_values() {
        let before = serde_json::json!({"schema/one": {"removed": "private source text"}, "objects~": ["old"], "unchanged": true});
        let after = serde_json::json!({"schema/one": {"new": "private changed text"}, "objects~": ["new"], "unchanged": true});
        let mut changes = vec![];
        compare(Some(&before), Some(&after), "", &mut changes).unwrap();
        assert_eq!(
            changes,
            vec![
                ("/objects~0".into(), MeaningChange::Replaced),
                ("/schema~1one/new".into(), MeaningChange::Added),
                ("/schema~1one/removed".into(), MeaningChange::Removed)
            ]
        );
        let large = Value::Object(
            (0..1025)
                .map(|i| (i.to_string(), Value::Bool(true)))
                .collect(),
        );
        assert!(
            compare(
                Some(&serde_json::json!({})),
                Some(&large),
                "",
                &mut Vec::new()
            )
            .is_err()
        );
    }
}
