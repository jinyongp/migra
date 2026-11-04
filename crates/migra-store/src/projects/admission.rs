//! Parent/child request binding is checked before allocations, journal lookups
//! or retention reads. Validating only catalog keys would lose these app facts.
use super::*;

pub(super) fn validate(
    operation: &core::OperationId,
    project: &core::ProjectId,
    writes: &[ProjectRecordWrite],
    conditions: &[ProjectReadCondition],
    call: &CallContext,
) -> Result<(), &'static str> {
    let cap = call
        .budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == "store.entries")
        .map(|(_, limit)| *limit)
        .unwrap_or(0)
        .min(4096) as usize;
    if writes.is_empty() || writes.len() > cap || conditions.len() > cap {
        return Err("A project batch requires nonempty writes within the declared entry budget.");
    }
    let mut entries = writes.len().saturating_add(conditions.len());
    for write in writes {
        if &write.operation_id != operation || &write.project_id != project {
            return Err("Every project write must belong to the original operation and project.");
        }
        if write.ctx.correlation_id != call.correlation_id
            || write.ctx.deadline != call.deadline
            || write.ctx.budget != call.budget
        {
            return Err("Every project write must retain the original call context.");
        }
        entries = entries
            .saturating_add(write.references.len())
            .saturating_add(write.runtime_pin_ids.len());
        if entries > cap {
            return Err("Project reference and pin counts exceed the declared entry budget.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_core::{ScalarSemantics, StandardScalars};
    fn call() -> CallContext {
        CallContext {
            correlation_id: StandardScalars.identity("invocation".into()).unwrap(),
            deadline: None,
            budget: core::ResourceBudget {
                limits: [(StandardScalars.name("store.entries".into()).unwrap(), 2)].into(),
            },
        }
    }
    fn write(call: CallContext) -> ProjectRecordWrite {
        let digest = StandardScalars
            .digest(
                StandardScalars
                    .name("migra/data/1/jcs-rfc8785-v1".into())
                    .unwrap(),
                core::DigestAlgorithm::Sha256,
                [0; 32],
            )
            .unwrap();
        ProjectRecordWrite {
            operation_id: StandardScalars.identity("operation".into()).unwrap(),
            project_id: StandardScalars.identity("project".into()).unwrap(),
            key: ProjectRecordKey::Draft {
                id: wire::OpaqueId("draft".into()),
            },
            schema: core::SchemaRef {
                id: StandardScalars.name("migra.draft".into()).unwrap(),
                revision: StandardScalars.positive_int(1).unwrap(),
                digest: digest.clone(),
            },
            payload: core::ArtifactRef {
                kind: StandardScalars.name("migra.draft".into()).unwrap(),
                format_revision: StandardScalars.positive_int(1).unwrap(),
                digest,
                byte_length: 0,
            },
            references: vec![],
            expected: core::ExpectedRevision::Absent,
            runtime_pin_ids: vec![],
            ctx: call,
        }
    }
    #[test]
    fn foreign_operation_project_and_each_context_component_reject_before_catalog_access() {
        let parent = call();
        let original = write(parent.clone());
        for field in 0..5 {
            let mut changed = write(parent.clone());
            match field {
                0 => {
                    changed.operation_id =
                        StandardScalars.identity("other-operation".into()).unwrap()
                }
                1 => changed.project_id = StandardScalars.identity("other-project".into()).unwrap(),
                2 => {
                    changed.ctx.correlation_id =
                        StandardScalars.identity("other-invocation".into()).unwrap()
                }
                3 => changed.ctx.deadline = Some(std::time::Instant::now()),
                _ => changed.ctx.budget.limits.clear(),
            }
            assert!(
                validate(
                    &original.operation_id,
                    &original.project_id,
                    &[changed],
                    &[],
                    &parent
                )
                .is_err()
            );
        }
        assert!(
            validate(
                &original.operation_id,
                &original.project_id,
                &[write(parent.clone())],
                &[],
                &parent
            )
            .is_ok()
        );
    }
    #[test]
    fn empty_and_oversized_metadata_reject_without_cloning_or_traversing_references() {
        let parent = call();
        let original = write(parent.clone());
        assert!(
            validate(
                &original.operation_id,
                &original.project_id,
                &[],
                &[],
                &parent
            )
            .is_err()
        );
        let mut oversized = write(parent.clone());
        oversized.runtime_pin_ids = (0..3)
            .map(|i| StandardScalars.identity(format!("pin-{i}")).unwrap())
            .collect();
        assert!(
            validate(
                &original.operation_id,
                &original.project_id,
                &[oversized],
                &[],
                &parent
            )
            .is_err()
        );
        let writes: Vec<_> = (0..2)
            .map(|_| {
                let mut item = write(parent.clone());
                item.runtime_pin_ids
                    .push(StandardScalars.identity("shared-pin".into()).unwrap());
                item
            })
            .collect();
        assert!(
            validate(
                &original.operation_id,
                &original.project_id,
                &writes,
                &[],
                &parent
            )
            .is_err()
        );
        let mut no_budget = parent.clone();
        no_budget.budget.limits.clear();
        assert!(
            validate(
                &original.operation_id,
                &original.project_id,
                &[write(no_budget.clone())],
                &[],
                &no_budget
            )
            .is_err()
        );
    }
}
