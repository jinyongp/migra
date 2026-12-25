//! Row laws inside one already authorized catalog transaction. Evidence content
//! is validated by the calling use case; reference presence is never authority.
use crate::*;
use migra_contracts::{
    OpaqueId,
    storage::{
        PIN_TRANSITION_RULES, PinAcquireRequestBody, PinOwner, PinPhase, PinRecord, PinState,
        ResourceSubject,
    },
};

/// Reads and writes must share the same SQLite transaction and authority view.
/// The referrer and pin queries include every matching live record in that view.
/// Any returned error poisons that transaction; the backend must roll it back.
pub trait TransactionRecords {
    fn get(&self, key: &CatalogKey) -> Result<Option<CatalogRecord>, CatalogError>;
    fn set(&mut self, record: CatalogRecord) -> Result<(), CatalogError>;
    fn live_pins(&self, subject: &ResourceSubject) -> Result<Vec<PinRecord>, CatalogError>;
    fn live_referrers(
        &self,
        subject: &ResourceSubject,
    ) -> Result<Vec<ResourceRecord>, CatalogError>;
    fn tombstones_for(
        &self,
        subject: &ResourceSubject,
    ) -> Result<Vec<TombstoneRecord>, CatalogError>;
}

#[cfg(test)]
mod tests;

fn deletion_pending(
    records: &impl TransactionRecords,
    subject: &ResourceSubject,
) -> Result<bool, CatalogError> {
    Ok(records.tombstones_for(subject)?.iter().any(|t| {
        matches!(
            t.state,
            TombstoneState::Prepared {} | TombstoneState::DeleteUnknown { .. }
        )
    }))
}

fn error(
    code: CatalogErrorCode,
    message: &str,
    key: Option<CatalogKey>,
    revision: Option<Revision>,
) -> CatalogError {
    CatalogError {
        code,
        message: message.into(),
        record_key: key.map(Box::new),
        observed_revision: revision,
        phase: CatalogPhase::TransactionOpen,
        retry: CatalogRetry::Never,
    }
}
fn invalid(message: &str) -> CatalogError {
    error(CatalogErrorCode::Invalid, message, None, None)
}
fn conflict(message: &str) -> CatalogError {
    error(CatalogErrorCode::Conflict, message, None, None)
}
fn check_revision(
    expected: &ExpectedRevision,
    current: Option<&CatalogRecord>,
    key: &CatalogKey,
) -> Result<(), CatalogError> {
    let matches = match (expected, current) {
        (ExpectedRevision::Absent {}, None) => true,
        (ExpectedRevision::Exact { revision }, Some(current)) => *revision == current.revision,
        _ => false,
    };
    if !matches {
        return Err(error(
            CatalogErrorCode::Conflict,
            "The expected catalog record revision changed.",
            Some(key.clone()),
            current.map(|r| r.revision.clone()),
        ));
    }
    Ok(())
}
fn fresh(revision: &Revision, current: Option<&CatalogRecord>) -> Result<(), CatalogError> {
    if revision.0.is_empty()
        || revision.0.chars().any(char::is_control)
        || current.is_some_and(|r| r.revision == *revision)
    {
        return Err(invalid(
            "A mutation requires a fresh valid catalog revision.",
        ));
    }
    Ok(())
}
fn resource(
    records: &impl TransactionRecords,
    subject: &ResourceSubject,
) -> Result<ResourceRecord, CatalogError> {
    match records.get(&CatalogKey::Resource {
        subject: subject.clone(),
    })? {
        Some(CatalogRecord {
            body: CatalogBody::Resource { value },
            revision,
            ..
        }) if value.subject == *subject && value.revision == revision => Ok(value),
        None => Err(error(
            CatalogErrorCode::Missing,
            "The original resource is not registered.",
            None,
            None,
        )),
        _ => Err(error(
            CatalogErrorCode::Corrupt,
            "The resource record has the wrong body or identity.",
            None,
            None,
        )),
    }
}

/// Check the retained transitive closure under the same writer transaction as
/// a new publication/pin. A tombstone on any member must win this race too.
fn available_members(
    records: &impl TransactionRecords,
    root: &ResourceSubject,
    members: &[ResourceSubject],
) -> Result<(), CatalogError> {
    const LIMIT: usize = 4096;
    let mut seen = std::collections::HashSet::new();
    let key = |subject: &ResourceSubject| {
        migra_contracts::storage_codec::resource_identity(subject)
            .map(|identity| identity.bytes)
            .map_err(|_| invalid("A retention member has an invalid identity."))
    };
    if members.len() > LIMIT {
        return Err(error(
            CatalogErrorCode::BudgetExceeded,
            "The retention closure exceeds its traversal bound.",
            None,
            None,
        ));
    }
    for member in members {
        if !seen.insert(key(member)?) {
            return Err(invalid("Retention members cannot repeat."));
        }
    }
    seen.clear();
    let mut pending = members.to_vec();
    while let Some(subject) = pending.pop() {
        if subject == *root {
            return Err(invalid(
                "A materialization cannot retain itself as a dependency.",
            ));
        }
        if !seen.insert(key(&subject)?) {
            continue;
        }
        if seen.len() > LIMIT {
            return Err(error(
                CatalogErrorCode::BudgetExceeded,
                "The retention closure exceeds its traversal bound.",
                None,
                None,
            ));
        }
        let deleting = deletion_pending(records, &subject)?;
        if subject.installed() && !deleting {
            let row = records.get(&CatalogKey::Resource {
                subject: subject.clone(),
            })?;
            if !row.is_some_and(|row| row.available()) {
                continue;
            }
        }
        let member = resource(records, &subject)?;
        if !matches!(member.state, ResourceState::Available {}) || deleting {
            return Err(conflict(
                "A required retention member is unavailable or already fenced for deletion.",
            ));
        }
        if pending.len().saturating_add(member.closure_members.len()) > LIMIT {
            return Err(error(
                CatalogErrorCode::BudgetExceeded,
                "The retention closure exceeds its traversal bound.",
                None,
                None,
            ));
        }
        pending.extend(member.closure_members);
    }
    Ok(())
}
fn pin_phase(state: &PinState) -> PinPhase {
    match state {
        PinState::Pending { .. } => PinPhase::Pending,
        PinState::Active { .. } => PinPhase::Active,
        PinState::Held { .. } => PinPhase::Held,
        PinState::Released { .. } => PinPhase::Released,
    }
}
fn pin_evidence(state: &PinState) -> bool {
    match state {
        PinState::Pending { .. } => false,
        PinState::Active { binding_evidence } => !binding_evidence.is_empty(),
        PinState::Held {
            reason_code,
            evidence,
        } => {
            !reason_code.is_empty()
                && !reason_code.chars().any(char::is_control)
                && !evidence.is_empty()
        }
        PinState::Released { release_evidence } => !release_evidence.is_empty(),
    }
}

pub fn check(
    records: &impl TransactionRecords,
    condition: &CatalogReadCondition,
) -> Result<(), CatalogError> {
    check_revision(
        &condition.expected,
        records.get(&condition.key)?.as_ref(),
        &condition.key,
    )
}

/// Generic puts cannot bypass pin/publication/tombstone or operation-journal laws.
pub fn put(
    records: &mut impl TransactionRecords,
    put: CatalogPut,
    next_revision: Revision,
) -> Result<(), CatalogError> {
    if !matches!(
        put.key,
        CatalogKey::Project { .. } | CatalogKey::Installation { .. } | CatalogKey::Selection { .. }
    ) || !matches!(put.body, CatalogBody::Content { .. })
    {
        return Err(invalid(
            "Protected records require their dedicated catalog command.",
        ));
    }
    let current = records.get(&put.key)?;
    check_revision(&put.expected, current.as_ref(), &put.key)?;
    if current.as_ref().is_some_and(|r| r.body == put.body) {
        return Ok(());
    }
    fresh(&next_revision, current.as_ref())?;
    records.set(CatalogRecord {
        key: put.key,
        body: put.body,
        revision: next_revision,
    })
}

pub fn pin(
    records: &mut impl TransactionRecords,
    command: PinCommand,
    next_revision: Revision,
) -> Result<(), CatalogError> {
    match command {
        PinCommand::Acquire { request } => acquire_pin(records, request, next_revision),
        PinCommand::Transition { request } => {
            let key = CatalogKey::Pin {
                id: request.pin_id.clone(),
            };
            let current = records.get(&key)?;
            check_revision(
                &ExpectedRevision::Exact {
                    revision: request.expected,
                },
                current.as_ref(),
                &key,
            )?;
            let Some(CatalogRecord {
                body: CatalogBody::Pin { mut value },
                revision: record_revision,
                ..
            }) = current.clone()
            else {
                return Err(error(
                    CatalogErrorCode::Corrupt,
                    "The pin record has the wrong body.",
                    Some(key),
                    None,
                ));
            };
            if value.id != request.pin_id || value.revision != record_revision {
                return Err(error(
                    CatalogErrorCode::Corrupt,
                    "The pin identity or revision differs from its record.",
                    Some(key),
                    None,
                ));
            }
            if value.state == request.next {
                return Ok(());
            }
            let from = pin_phase(&value.state);
            let to = pin_phase(&request.next);
            if !PIN_TRANSITION_RULES
                .iter()
                .any(|r| r.from == from && r.to == to)
                || !pin_evidence(&request.next)
            {
                return Err(conflict(
                    "The pin transition requires the original obligation evidence and an allowed state edge.",
                ));
            }
            if matches!(request.next, PinState::Active { .. })
                && !matches!(
                    resource(records, &value.subject)?.state,
                    ResourceState::Available {}
                )
            {
                return Err(conflict(
                    "An active binding requires an available original resource.",
                ));
            }
            fresh(&next_revision, current.as_ref())?;
            value.state = request.next;
            value.revision = next_revision.clone();
            value.transition_operation_id = request.operation_id;
            // Later transitions can cite the same materialization proof. Keep
            // the first occurrence so the persisted set still fits PinRecord.
            for evidence in request.evidence_refs {
                if !value.evidence_refs.contains(&evidence) {
                    value.evidence_refs.push(evidence);
                }
            }
            records.set(CatalogRecord {
                key,
                body: CatalogBody::Pin { value },
                revision: next_revision,
            })
        }
    }
}

fn acquire_pin(
    records: &mut impl TransactionRecords,
    request: PinAcquireRequestBody,
    next_revision: Revision,
) -> Result<(), CatalogError> {
    if !matches!(request.expected, ExpectedRevision::Absent {}) {
        return Err(conflict(
            "A pin identity can only be acquired once; released pins never restart.",
        ));
    }
    let key = CatalogKey::Pin {
        id: request.pin_id.clone(),
    };
    let current = records.get(&key)?;
    check_revision(&request.expected, current.as_ref(), &key)?;
    let target = resource(records, &request.subject)?;
    if matches!(
        target.state,
        ResourceState::Deleted { .. } | ResourceState::NotMaterialized { .. }
    ) {
        return Err(conflict(
            "A deleted or unmaterialized resource cannot acquire a pin.",
        ));
    }
    if deletion_pending(records, &request.subject)? {
        return Err(conflict("An original deletion fence blocks new pins."));
    }
    available_members(records, &request.subject, &target.closure_members)?;
    if let (
        ResourceState::Reserved {
            operation_id: reserved,
        },
        PinOwner::Publication {
            operation_id: owner,
        },
    ) = (&target.state, &request.owner)
        && reserved != owner
    {
        return Err(conflict(
            "A publication pin belongs to its original reservation operation.",
        ));
    }
    fresh(&next_revision, current.as_ref())?;
    let value = PinRecord {
        id: request.pin_id,
        subject: request.subject,
        owner: request.owner,
        state: PinState::Pending {
            operation_id: request.operation_id.clone(),
        },
        revision: next_revision.clone(),
        transition_operation_id: request.operation_id,
        evidence_refs: request.evidence_refs,
    };
    records.set(CatalogRecord {
        key,
        body: CatalogBody::Pin { value },
        revision: next_revision,
    })
}

pub fn resource_command(
    records: &mut impl TransactionRecords,
    command: ResourceCommand,
    operation_id: OpaqueId,
    next_revision: Revision,
) -> Result<(), CatalogError> {
    match command {
        ResourceCommand::BeginPublication {
            subject,
            original_operation_id,
            expected,
            closure_members,
            publication_pin,
        } => {
            let key = CatalogKey::Resource {
                subject: subject.clone(),
            };
            let current = records.get(&key)?;
            check_revision(&expected, current.as_ref(), &key)?;
            if let Some(current) = &current {
                let CatalogBody::Resource { value } = &current.body else {
                    return Err(error(
                        CatalogErrorCode::Corrupt,
                        "The resource body is invalid.",
                        Some(key),
                        None,
                    ));
                };
                if value.subject != subject || value.revision != current.revision {
                    return Err(error(
                        CatalogErrorCode::Corrupt,
                        "The resource identity or revision differs from its record.",
                        Some(key),
                        None,
                    ));
                }
                if !matches!(
                    value.state,
                    ResourceState::NotMaterialized { .. } | ResourceState::Deleted { .. }
                ) {
                    return Err(conflict(
                        "A live resource cannot start another publication.",
                    ));
                }
            }
            if deletion_pending(records, &subject)? {
                return Err(conflict(
                    "An unresolved original deletion blocks publication.",
                ));
            }
            available_members(records, &subject, &closure_members)?;
            if publication_pin.subject != subject
                || publication_pin.operation_id != operation_id
                || publication_pin.owner
                    != (PinOwner::Publication {
                        operation_id: original_operation_id.clone(),
                    })
                || !matches!(publication_pin.expected, ExpectedRevision::Absent {})
            {
                return Err(invalid(
                    "Publication and its new pin must retain the same original operation and resource.",
                ));
            }
            let pin_key = CatalogKey::Pin {
                id: publication_pin.pin_id.clone(),
            };
            check_revision(
                &publication_pin.expected,
                records.get(&pin_key)?.as_ref(),
                &pin_key,
            )?;
            fresh(&next_revision, current.as_ref())?;
            let value = ResourceRecord {
                subject: subject.clone(),
                revision: next_revision.clone(),
                materialization_generation: next_revision.clone(),
                closure_members,
                state: ResourceState::Reserved {
                    operation_id: original_operation_id,
                },
                materialization_evidence: vec![],
            };
            records.set(CatalogRecord {
                key,
                body: CatalogBody::Resource { value },
                revision: next_revision.clone(),
            })?;
            acquire_pin(records, *publication_pin, next_revision)
        }
        ResourceCommand::ConfirmPublication {
            subject,
            original_operation_id,
            expected,
            materialization_evidence,
        } => {
            if materialization_evidence.is_empty() {
                return Err(invalid(
                    "Publication confirmation requires durable materialization evidence.",
                ));
            }
            let key = CatalogKey::Resource {
                subject: subject.clone(),
            };
            let current = records.get(&key)?;
            check_revision(
                &ExpectedRevision::Exact { revision: expected },
                current.as_ref(),
                &key,
            )?;
            let mut value = resource(records, &subject)?;
            if !matches!(value.state,ResourceState::Reserved { operation_id:ref owner } if *owner==original_operation_id)
            {
                return Err(conflict(
                    "Only the original reserved publication can be confirmed.",
                ));
            }
            fresh(&next_revision, current.as_ref())?;
            value.state = ResourceState::Available {};
            available_members(records, &subject, &value.closure_members)?;
            value.revision = next_revision.clone();
            value.materialization_evidence = materialization_evidence;
            records.set(CatalogRecord {
                key,
                body: CatalogBody::Resource { value },
                revision: next_revision,
            })
        }
        ResourceCommand::AbortPublication {
            subject,
            expected,
            original_operation_id,
            no_publication_evidence,
        } => {
            if no_publication_evidence.is_empty() {
                return Err(invalid(
                    "Aborting publication requires evidence of original non-publication.",
                ));
            }
            let key = CatalogKey::Resource {
                subject: subject.clone(),
            };
            let current = records.get(&key)?;
            check_revision(
                &ExpectedRevision::Exact { revision: expected },
                current.as_ref(),
                &key,
            )?;
            let mut value = resource(records, &subject)?;
            if !matches!(value.state,ResourceState::Reserved { ref operation_id } if *operation_id==original_operation_id)
            {
                return Err(conflict(
                    "The original publication reservation does not match.",
                ));
            }
            fresh(&next_revision, current.as_ref())?;
            value.state = ResourceState::NotMaterialized {
                operation_id: original_operation_id,
                evidence: no_publication_evidence,
            };
            value.revision = next_revision.clone();
            records.set(CatalogRecord {
                key,
                body: CatalogBody::Resource { value },
                revision: next_revision,
            })
        }
    }
}

pub fn tombstone(
    records: &mut impl TransactionRecords,
    command: TombstoneCommand,
    current_generation: &Revision,
    next_revision: Revision,
) -> Result<(), CatalogError> {
    match command {
        TombstoneCommand::Prepare {
            record,
            expected_generation,
        } => {
            if *current_generation != expected_generation {
                return Err(conflict("The prune catalog generation changed."));
            }
            if record.retention_evidence.is_empty() {
                return Err(invalid("Pruning requires the original retention evidence."));
            }
            let key = CatalogKey::Tombstone {
                id: record.id.clone(),
            };
            let current = records.get(&key)?;
            check_revision(&ExpectedRevision::Absent {}, current.as_ref(), &key)?;
            let target = resource(records, &record.subject)?;
            if target.revision != record.expected_resource_revision
                || !matches!(
                    target.state,
                    ResourceState::Available {} | ResourceState::NotMaterialized { .. }
                )
            {
                return Err(conflict(
                    "The original resource is reserved, fenced or changed.",
                ));
            }
            if !records.live_pins(&record.subject)?.is_empty()
                || !records.live_referrers(&record.subject)?.is_empty()
            {
                return Err(conflict(
                    "A live pin or retained closure still protects this resource.",
                ));
            }
            if deletion_pending(records, &record.subject)? {
                return Err(conflict(
                    "Another original deletion already fences this resource.",
                ));
            }
            fresh(&next_revision, None)?;
            // The tombstone fences new pins/publications before native deletion.
            // It does not yet claim that the original bytes were deleted.
            let value = TombstoneRecord {
                id: record.id,
                prune_id: record.prune_id,
                subject: record.subject,
                expected_resource_revision: record.expected_resource_revision,
                state: TombstoneState::Prepared {},
                revision: next_revision.clone(),
                retention_evidence: record.retention_evidence,
            };
            records.set(CatalogRecord {
                key,
                body: CatalogBody::Tombstone { value },
                revision: next_revision,
            })
        }
        TombstoneCommand::Resolve { id, expected, next } => {
            let key = CatalogKey::Tombstone { id: id.clone() };
            let current = records.get(&key)?;
            check_revision(
                &ExpectedRevision::Exact { revision: expected },
                current.as_ref(),
                &key,
            )?;
            let Some(CatalogRecord {
                body: CatalogBody::Tombstone { mut value },
                revision: record_revision,
                ..
            }) = current.clone()
            else {
                return Err(error(
                    CatalogErrorCode::Corrupt,
                    "The tombstone body is invalid.",
                    Some(key),
                    None,
                ));
            };
            if value.id != id || value.revision != record_revision {
                return Err(error(
                    CatalogErrorCode::Corrupt,
                    "The tombstone identity or revision differs from its record.",
                    Some(key),
                    None,
                ));
            }
            if value.state == next {
                return Ok(());
            }
            if matches!(
                value.state,
                TombstoneState::Deleted { .. } | TombstoneState::Missing { .. }
            ) {
                return Err(conflict(
                    "A settled tombstone cannot be reopened or relabelled.",
                ));
            }
            let evidence = match &next {
                TombstoneState::Prepared {} => {
                    return Err(conflict("A deletion attempt cannot return to prepared."));
                }
                TombstoneState::DeleteUnknown { evidence }
                | TombstoneState::Deleted { evidence }
                | TombstoneState::Missing { evidence } => evidence,
            };
            if evidence.is_empty() {
                return Err(invalid(
                    "Deletion observation requires original native evidence.",
                ));
            }
            fresh(&next_revision, current.as_ref())?;
            if matches!(
                next,
                TombstoneState::Deleted { .. } | TombstoneState::Missing { .. }
            ) {
                let mut target = resource(records, &value.subject)?;
                if target.revision != value.expected_resource_revision
                    || !matches!(
                        target.state,
                        ResourceState::Available {} | ResourceState::NotMaterialized { .. }
                    )
                {
                    return Err(conflict(
                        "The original materialization changed before deletion settled.",
                    ));
                }
                target.state = ResourceState::Deleted {
                    tombstone_id: id.clone(),
                };
                target.revision = next_revision.clone();
                records.set(CatalogRecord {
                    key: CatalogKey::Resource {
                        subject: target.subject.clone(),
                    },
                    body: CatalogBody::Resource { value: target },
                    revision: next_revision.clone(),
                })?;
            }
            value.state = next;
            value.revision = next_revision.clone();
            records.set(CatalogRecord {
                key,
                body: CatalogBody::Tombstone { value },
                revision: next_revision,
            })
        }
    }
}
