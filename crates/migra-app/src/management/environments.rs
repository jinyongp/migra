//! Environment changes over fixed, schema-admitted record observations. These
//! are draft writes, not authorization or committed state. The use case must
//! publish exact documents and apply every read condition/write atomically with
//! its original request completion. Names are never paths, roles or profiles.
use crate::foundation::ManagementContext;
use migra_contracts::{
    ArtifactRef, OpaqueId, Revision,
    cli::{
        EnvironmentRecord, EnvironmentRecordKind, EnvironmentState, FormatRevisionOne,
        RemovalPayload,
    },
    storage::{
        EnvironmentNameIndexRecord, EnvironmentNameKind, ExpectedRevision, ProjectReadCondition,
        ProjectRecordKey, UniqueIndexState,
    },
};

pub struct EnvironmentLimits {
    pub max_name_bytes: usize,
    pub max_bindings: usize,
}
pub struct EnvironmentObservation {
    pub record: EnvironmentRecord,
    pub revision: Revision,
    pub payload: ArtifactRef,
    pub name_index: EnvironmentNameIndexRecord,
    pub name_index_revision: Revision,
}
pub struct NameObservation {
    pub record: EnvironmentNameIndexRecord,
    pub revision: Revision,
}
pub struct NameWrite {
    pub record: EnvironmentNameIndexRecord,
    pub expected: ExpectedRevision,
}
pub struct EnvironmentChange {
    pub result: EnvironmentRecord,
    /// None means no environment document write, while read conditions still
    /// fence an unchanged result in the final request-completion transaction.
    pub expected: Option<ExpectedRevision>,
    pub names: Vec<NameWrite>,
    pub reads: Vec<ProjectReadCondition>,
}
pub enum EnvironmentChangeFailure {
    InvalidName,
    BudgetExceeded,
    InvalidObservation,
    RevisionConflict {
        expected: Revision,
        observed: Revision,
    },
    NameInUse {
        original: Box<NameObservation>,
    },
    ActiveBindings {
        binding_ids: Vec<OpaqueId>,
    },
    AlreadyRemoved {
        original: Box<RemovalPayload>,
    },
    InvalidRemoval,
}
impl EnvironmentLimits {
    fn name(&self, name: &str) -> Result<(), EnvironmentChangeFailure> {
        if self.max_name_bytes == 0
            || self.max_name_bytes > 1_048_576
            || self.max_bindings > 65_536
            || name.len() > self.max_name_bytes
        {
            return Err(EnvironmentChangeFailure::BudgetExceeded);
        }
        if name.is_empty() || name.contains('\0') {
            return Err(EnvironmentChangeFailure::InvalidName);
        }
        Ok(())
    }
    fn admit(
        &self,
        observed: &EnvironmentObservation,
        expected: &Revision,
    ) -> Result<(), EnvironmentChangeFailure> {
        if &observed.revision != expected {
            return Err(EnvironmentChangeFailure::RevisionConflict {
                expected: expected.clone(),
                observed: observed.revision.clone(),
            });
        }
        let (name, binding_ids) = match &observed.record.state {
            EnvironmentState::Active { name, binding_ids } => (name, binding_ids),
            EnvironmentState::Removed { removal } => {
                return Err(EnvironmentChangeFailure::AlreadyRemoved {
                    original: Box::new(removal.clone()),
                });
            }
        };
        self.name(name)?;
        if binding_ids.len() > self.max_bindings {
            return Err(EnvironmentChangeFailure::BudgetExceeded);
        }
        if observed.record.format_revision.0 != 1
            || observed.name_index.format_version != 1
            || observed.record.id != observed.name_index.environment_id
            || *name != observed.name_index.name
            || !matches!(observed.name_index.state, UniqueIndexState::Bound {})
        {
            return Err(EnvironmentChangeFailure::InvalidObservation);
        }
        Ok(())
    }
}
fn claim_name(
    name: &str,
    id: &OpaqueId,
    observed: Option<NameObservation>,
) -> Result<NameWrite, EnvironmentChangeFailure> {
    let expected = match observed {
        None => ExpectedRevision::Absent {},
        Some(original) => {
            if original.record.name != name || original.record.format_version != 1 {
                return Err(EnvironmentChangeFailure::InvalidObservation);
            }
            if matches!(original.record.state, UniqueIndexState::Bound {}) {
                return Err(EnvironmentChangeFailure::NameInUse {
                    original: Box::new(original),
                });
            }
            ExpectedRevision::Exact {
                revision: original.revision,
            }
        }
    };
    Ok(NameWrite {
        record: EnvironmentNameIndexRecord {
            kind: EnvironmentNameKind::EnvironmentName,
            format_version: 1,
            name: name.into(),
            environment_id: id.clone(),
            state: UniqueIndexState::Bound {},
        },
        expected,
    })
}
fn reads(observed: &EnvironmentObservation) -> Vec<ProjectReadCondition> {
    vec![
        ProjectReadCondition {
            key: ProjectRecordKey::Environment {
                id: observed.record.id.clone(),
            },
            expected: ExpectedRevision::Exact {
                revision: observed.revision.clone(),
            },
        },
        ProjectReadCondition {
            key: ProjectRecordKey::EnvironmentName {
                name: observed.name_index.name.clone(),
            },
            expected: ExpectedRevision::Exact {
                revision: observed.name_index_revision.clone(),
            },
        },
    ]
}
pub fn create(
    id: migra_core::EnvironmentId,
    name: String,
    observed_name: Option<NameObservation>,
    limits: &EnvironmentLimits,
) -> Result<EnvironmentChange, EnvironmentChangeFailure> {
    limits.name(&name)?;
    let id = OpaqueId(id.as_str().into());
    let index = claim_name(&name, &id, observed_name)?;
    Ok(EnvironmentChange {
        result: EnvironmentRecord {
            kind: EnvironmentRecordKind::EnvironmentRecord,
            format_revision: FormatRevisionOne(1),
            id,
            state: EnvironmentState::Active {
                name,
                binding_ids: vec![],
            },
        },
        expected: Some(ExpectedRevision::Absent {}),
        names: vec![index],
        reads: vec![],
    })
}
pub fn rename(
    mut observed: EnvironmentObservation,
    expected: Revision,
    name: String,
    observed_name: Option<NameObservation>,
    context: &ManagementContext,
    limits: &EnvironmentLimits,
) -> Result<EnvironmentChange, EnvironmentChangeFailure> {
    limits.admit(&observed, &expected)?;
    limits.name(&name)?;
    let reads = reads(&observed);
    if observed.name_index.name == name {
        return Ok(EnvironmentChange {
            result: observed.record,
            expected: None,
            names: vec![],
            reads,
        });
    }
    let claimed = claim_name(&name, &observed.record.id, observed_name)?;
    observed.name_index.state = UniqueIndexState::Released {
        operation_id: OpaqueId(context.operation_id.as_str().into()),
    };
    if let EnvironmentState::Active { name: original, .. } = &mut observed.record.state {
        *original = name;
    }
    Ok(EnvironmentChange {
        result: observed.record,
        expected: Some(ExpectedRevision::Exact { revision: expected }),
        names: vec![
            NameWrite {
                record: observed.name_index,
                expected: ExpectedRevision::Exact {
                    revision: observed.name_index_revision,
                },
            },
            claimed,
        ],
        reads,
    })
}
pub fn remove(
    mut observed: EnvironmentObservation,
    expected: Revision,
    removal: RemovalPayload,
    context: &ManagementContext,
    limits: &EnvironmentLimits,
) -> Result<EnvironmentChange, EnvironmentChangeFailure> {
    limits.admit(&observed, &expected)?;
    if let EnvironmentState::Active { binding_ids, .. } = &observed.record.state {
        if !binding_ids.is_empty() {
            return Err(EnvironmentChangeFailure::ActiveBindings {
                binding_ids: binding_ids.clone(),
            });
        }
    }
    if removal.previous != observed.payload
        || removal.request_id.0 != context.request_id.as_str()
        || removal.operation_id.0 != context.operation_id.as_str()
        || removal.evidence_refs.is_empty()
    {
        return Err(EnvironmentChangeFailure::InvalidRemoval);
    }
    let reads = reads(&observed);
    observed.name_index.state = UniqueIndexState::Released {
        operation_id: removal.operation_id.clone(),
    };
    observed.record.state = EnvironmentState::Removed { removal };
    Ok(EnvironmentChange {
        result: observed.record,
        expected: Some(ExpectedRevision::Exact { revision: expected }),
        names: vec![NameWrite {
            record: observed.name_index,
            expected: ExpectedRevision::Exact {
                revision: observed.name_index_revision,
            },
        }],
        reads,
    })
}

#[cfg(test)]
mod tests;
