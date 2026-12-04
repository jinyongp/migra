use super::*;
use crate::transitions::{self, TransactionRecords};
use migra_contracts::storage::{PinRecord, ResourceSubject};

pub struct SqliteTransaction<'view> {
    tx: rusqlite::Transaction<'view>,
    view: &'view CatalogViewKind,
    incarnation: &'view str,
    healthy: &'view Cell<bool>,
    access: &'view dyn AccessGuard,
    ctx: CatalogContext,
    budget: Budget,
    base_generation: Revision,
    next_counter: u64,
    ordinal: u64,
    changed: BTreeMap<Vec<u8>, CatalogRecord>,
    observed: BTreeMap<Vec<u8>, CatalogKey>,
    commands: BTreeMap<Vec<u8>, Vec<u8>>,
    poisoned: Option<CatalogError>,
    store_result: Option<migra_contracts::storage::CatalogResultTemplate>,
}

pub(super) fn begin(
    view: &mut SqliteView,
    expected: Option<Revision>,
    ctx: CatalogContext,
) -> Result<SqliteTransaction<'_>, CatalogError> {
    let budget = Budget::new(&ctx)?;
    let tx = view
        .connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
    let base_generation = generation(&tx, &view.incarnation)?;
    if expected.is_some_and(|expected| expected != base_generation) {
        return Err(rows::stale(base_generation));
    }
    let current: u64 = meta(&tx, "generation")?;
    let next_counter = current
        .checked_add(1)
        .filter(|v| *v <= 9_007_199_254_740_991)
        .ok_or_else(|| {
            failure(
                CatalogErrorCode::UnsupportedProfile,
                CatalogPhase::BeforeTransaction,
                "The catalog generation space is exhausted.",
            )
        })?;
    Ok(SqliteTransaction {
        tx,
        view: &view.view,
        incarnation: &view.incarnation,
        healthy: &view.healthy,
        access: &*view.access,
        ctx,
        budget,
        base_generation,
        next_counter,
        ordinal: 0,
        changed: BTreeMap::new(),
        observed: BTreeMap::new(),
        commands: BTreeMap::new(),
        poisoned: None,
        store_result: None,
    })
}

impl SqliteTransaction<'_> {
    fn mutate<T: Serialize>(
        &mut self,
        key: CatalogKey,
        command: &T,
        apply: impl FnOnce(&mut Self, Revision) -> Result<(), CatalogError>,
    ) -> Result<(), CatalogError> {
        if let Some(error) = &self.poisoned {
            return Err(error.clone());
        }
        let result = (|| {
            self.budget.charge(0, 0)?;
            let command_key = key.clone();
            let key = rows::key_bytes(&key)?;
            let bytes = encode(command)?;
            self.budget.charge(0, bytes.len() as u64)?;
            if let Some(previous) = self.commands.get(&key) {
                if *previous == bytes {
                    return Ok(());
                }
                return Err(failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::TransactionOpen,
                    "The transaction contains conflicting mutations of one key.",
                ));
            }
            self.commands.insert(key.clone(), bytes);
            self.ordinal += 1;
            let revision = Revision(format!(
                "catalog:{}:{}:r:{}",
                self.incarnation, self.next_counter, self.ordinal
            ));
            apply(self, revision)?;
            self.observed.insert(key, command_key);
            Ok(())
        })();
        if let Err(error) = &result {
            self.poisoned = Some(error.clone());
        }
        result
    }

    fn reject(
        self,
        error: CatalogError,
        operation: OpaqueId,
    ) -> CatalogCommitOutcome<CatalogCommit> {
        match self.tx.rollback() {
            Ok(()) => CatalogCommitOutcome::Rejected { error },
            Err(_) => {
                self.healthy.set(false);
                CatalogCommitOutcome::Unknown {
                    reconcile_key: operation.0.clone(),
                    operation_id: operation,
                }
            }
        }
    }
}

// The low-level setter must never be callable on the public transaction. All
// external mutations go through poisoning, deduplication and the row laws.
struct Records<'borrow, 'view> {
    owner: &'borrow mut SqliteTransaction<'view>,
}

impl TransactionRecords for Records<'_, '_> {
    fn get(&self, key: &CatalogKey) -> Result<Option<CatalogRecord>, CatalogError> {
        rows::get(&self.owner.tx, key, self.owner.view, &self.owner.budget)
    }
    fn set(&mut self, record: CatalogRecord) -> Result<(), CatalogError> {
        if matches!(record.key, CatalogKey::Operation { .. }) {
            return Err(failure(
                CatalogErrorCode::Invalid,
                CatalogPhase::TransactionOpen,
                "Only the commit path may append an operation journal record.",
            ));
        }
        rows::set(&self.owner.tx, &record, self.owner.view, &self.owner.budget)?;
        self.owner
            .changed
            .insert(rows::key_bytes(&record.key)?, record);
        Ok(())
    }
    fn live_pins(&self, subject: &ResourceSubject) -> Result<Vec<PinRecord>, CatalogError> {
        rows::pins(rows::related(
            &self.owner.tx,
            subject,
            "pin",
            self.owner.view,
            &self.owner.budget,
        )?)
    }
    fn live_referrers(
        &self,
        subject: &ResourceSubject,
    ) -> Result<Vec<ResourceRecord>, CatalogError> {
        // Content references also retain resources, but cannot be represented as
        // ResourceRecord. Deny pruning while such an authoritative ref exists.
        if !rows::related(
            &self.owner.tx,
            subject,
            "content",
            self.owner.view,
            &self.owner.budget,
        )?
        .is_empty()
        {
            return Err(failure(
                CatalogErrorCode::Conflict,
                CatalogPhase::TransactionOpen,
                "The resource is retained by an authoritative catalog record.",
            ));
        }
        rows::related(
            &self.owner.tx,
            subject,
            "reference",
            self.owner.view,
            &self.owner.budget,
        )?
        .into_iter()
        .map(|r| match r.body {
            CatalogBody::Resource { value } => Ok(value),
            _ => Err(failure(
                CatalogErrorCode::Corrupt,
                CatalogPhase::Recovery,
                "The resource reference index has the wrong record kind.",
            )),
        })
        .collect()
    }
    fn tombstones_for(
        &self,
        subject: &ResourceSubject,
    ) -> Result<Vec<TombstoneRecord>, CatalogError> {
        rows::related(
            &self.owner.tx,
            subject,
            "tombstone",
            self.owner.view,
            &self.owner.budget,
        )?
        .into_iter()
        .map(|r| match r.body {
            CatalogBody::Tombstone { value } => Ok(value),
            _ => Err(failure(
                CatalogErrorCode::Corrupt,
                CatalogPhase::Recovery,
                "The tombstone index has the wrong record kind.",
            )),
        })
        .collect()
    }
}

impl CatalogTransaction for SqliteTransaction<'_> {
    fn set_store_result(
        &mut self,
        result: migra_contracts::storage::CatalogResultTemplate,
    ) -> Result<(), CatalogError> {
        if let Some(error) = &self.poisoned {
            return Err(error.clone());
        }
        let checked = (|| {
            self.budget.charge(0, encode(&result)?.len() as u64)?;
            if self
                .store_result
                .as_ref()
                .is_some_and(|previous| previous != &result)
            {
                return Err(failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::TransactionOpen,
                    "The transaction contains conflicting storage results.",
                ));
            }
            self.store_result = Some(result);
            Ok(())
        })();
        if let Err(error) = &checked {
            self.poisoned = Some(error.clone());
        }
        checked
    }
    fn check(&mut self, condition: CatalogReadCondition) -> Result<(), CatalogError> {
        if let Some(error) = &self.poisoned {
            return Err(error.clone());
        }
        let result = transitions::check(&Records { owner: self }, &condition);
        if let Err(error) = &result {
            self.poisoned = Some(error.clone());
        } else if !matches!(condition.expected, ExpectedRevision::Absent {}) {
            self.observed
                .insert(rows::key_bytes(&condition.key)?, condition.key);
        }
        result
    }
    fn put(&mut self, put: CatalogPut) -> Result<(), CatalogError> {
        let command = put.clone();
        self.mutate(put.key.clone(), &command, |this, revision| {
            transitions::put(&mut Records { owner: this }, put, revision)
        })
    }
    fn pin(&mut self, command: PinCommand) -> Result<(), CatalogError> {
        let id = match &command {
            PinCommand::Acquire { request } => request.pin_id.clone(),
            PinCommand::Transition { request } => request.pin_id.clone(),
        };
        let bytes = command.clone();
        self.mutate(CatalogKey::Pin { id }, &bytes, |this, revision| {
            let declared = match &command {
                PinCommand::Acquire { request } => &request.operation_id,
                PinCommand::Transition { request } => &request.operation_id,
            };
            if declared.0 != this.ctx.operation_id.as_str() {
                return Err(failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::TransactionOpen,
                    "The pin command does not belong to the original catalog operation.",
                ));
            }
            transitions::pin(&mut Records { owner: this }, command, revision)
        })
    }
    fn resource(&mut self, command: ResourceCommand) -> Result<(), CatalogError> {
        let subject = match &command {
            ResourceCommand::BeginPublication { subject, .. }
            | ResourceCommand::ConfirmPublication { subject, .. }
            | ResourceCommand::AbortPublication { subject, .. } => subject.clone(),
        };
        let bytes = command.clone();
        self.mutate(
            CatalogKey::Resource { subject },
            &bytes,
            |this, revision| {
                let operation = OpaqueId(this.ctx.operation_id.as_str().into());
                transitions::resource_command(
                    &mut Records { owner: this },
                    command,
                    operation,
                    revision,
                )
            },
        )
    }
    fn tombstone(&mut self, command: TombstoneCommand) -> Result<(), CatalogError> {
        let id = match &command {
            TombstoneCommand::Prepare { record, .. } => record.id.clone(),
            TombstoneCommand::Resolve { id, .. } => id.clone(),
        };
        let bytes = command.clone();
        self.mutate(CatalogKey::Tombstone { id }, &bytes, |this, revision| {
            let generation = this.base_generation.clone();
            transitions::tombstone(&mut Records { owner: this }, command, &generation, revision)
        })
    }

    fn commit(
        mut self,
        operation_id: OperationId,
        payload_digest: Digest,
        result_ref: Option<ArtifactRef>,
    ) -> CatalogCommitOutcome<CatalogCommit> {
        let operation = OpaqueId(self.ctx.operation_id.as_str().into());
        if operation_id != self.ctx.operation_id
            || payload_digest.0.len() != 71
            || !payload_digest.0.starts_with("sha256:")
            || !payload_digest.0[7..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return self.reject(
                failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::TransactionOpen,
                    "The catalog commit identity or meaning digest is invalid.",
                ),
                operation,
            );
        }
        let key = CatalogKey::Operation {
            id: operation.clone(),
        };
        match rows::get(&self.tx, &key, self.view, &self.budget) {
            Ok(Some(CatalogRecord {
                body: CatalogBody::Operation { value },
                ..
            })) => {
                let CatalogOperationObservation::Committed {
                    commit,
                    payload_digest: original,
                } = value
                else {
                    return self.reject(
                        failure(
                            CatalogErrorCode::Corrupt,
                            CatalogPhase::Recovery,
                            "The catalog journal has an incompatible operation state.",
                        ),
                        operation,
                    );
                };
                if original != payload_digest {
                    return self.reject(
                        failure(
                            CatalogErrorCode::Conflict,
                            CatalogPhase::TransactionOpen,
                            "The original catalog operation has a different meaning digest.",
                        ),
                        operation,
                    );
                }
                return match self.tx.rollback() {
                    Ok(()) if self.access.recheck(&self.ctx).is_ok() => {
                        CatalogCommitOutcome::Unchanged {
                            revision: commit.generation.clone(),
                            value: *commit,
                        }
                    }
                    _ => {
                        self.healthy.set(false);
                        CatalogCommitOutcome::Unknown {
                            operation_id: operation.clone(),
                            reconcile_key: operation.0,
                        }
                    }
                };
            }
            Ok(Some(_)) => {
                return self.reject(
                    failure(
                        CatalogErrorCode::Corrupt,
                        CatalogPhase::Recovery,
                        "The catalog journal has an incompatible operation state.",
                    ),
                    operation,
                );
            }
            Err(error) => return self.reject(error, operation),
            Ok(None) => {}
        }
        if let Some(error) = self.poisoned.clone() {
            return self.reject(error, operation);
        }
        if let Err(error) = self.access.recheck(&self.ctx) {
            return self.reject(error, operation);
        }
        let next = Revision(format!(
            "catalog:{}:{}",
            self.incarnation, self.next_counter
        ));
        let observed = self
            .observed
            .values()
            .map(|key| {
                rows::get(&self.tx, key, self.view, &self.budget)?.ok_or_else(|| {
                    failure(
                        CatalogErrorCode::Corrupt,
                        CatalogPhase::TransactionOpen,
                        "A successful mutation has no final record snapshot.",
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>();
        let observed = match observed {
            Ok(observed) => observed,
            Err(error) => return self.reject(error, operation),
        };
        let mut commit = CatalogCommit {
            generation: next.clone(),
            changed: self.changed.values().cloned().collect(),
            observed,
            store_result: None,
            result_ref,
        };
        if let Some(template) = self.store_result.take() {
            commit.store_result = match crate::results::bind(template, &commit) {
                Ok(result) => Some(Box::new(result)),
                Err(error) => return self.reject(error, operation),
            };
        }
        let unchanged = self.changed.is_empty();
        let record = CatalogRecord {
            key,
            revision: Revision(format!("{}:journal", next.0)),
            body: CatalogBody::Operation {
                value: CatalogOperationObservation::Committed {
                    commit: Box::new(commit.clone()),
                    payload_digest,
                },
            },
        };
        if let Err(error) = rows::set(&self.tx, &record, self.view, &self.budget)
            .and_then(|_| write_meta(&self.tx, "generation", &self.next_counter))
            .and_then(|_| self.budget.live())
        {
            return self.reject(error, operation);
        }
        let committed = self.tx.commit();
        if committed.is_ok() && self.access.recheck(&self.ctx).is_err() {
            self.healthy.set(false);
            return CatalogCommitOutcome::Unknown {
                operation_id: operation.clone(),
                reconcile_key: operation.0,
            };
        }
        match committed {
            Ok(()) if unchanged => CatalogCommitOutcome::Unchanged {
                value: commit,
                revision: next,
            },
            Ok(()) => CatalogCommitOutcome::Committed {
                value: commit,
                revision: next,
            },
            Err(_) => {
                self.healthy.set(false);
                CatalogCommitOutcome::Unknown {
                    operation_id: operation.clone(),
                    reconcile_key: operation.0,
                }
            }
        }
    }

    fn rollback(self) -> CatalogRollback {
        match self.tx.rollback() {
            Ok(()) => CatalogRollback::Confirmed {},
            Err(_) => {
                self.healthy.set(false);
                CatalogRollback::Unknown {
                    operation_id: Some(OpaqueId(self.ctx.operation_id.as_str().into())),
                }
            }
        }
    }
}
