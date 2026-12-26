use super::*;
use migra_sqlite_schema::journal::{Effect, Lookup, Run, Terminal};
use serde::Serialize;

pub(super) struct Adapter<'a> {
    pub prepared: &'a Prepared,
    pub fixed: Option<Fixed<'a>>,
}

pub(super) struct Fixed<'a> {
    pub observation: &'a x::SqlitePlanObservation,
    pub reference: &'a w::ArtifactRef,
    pub candidate: &'a w::ArtifactRef,
    pub run: &'a x::RetainedRun,
    pub operation: Option<&'a Operation>,
    pub bootstrap: Option<&'a w::ArtifactRef>,
    pub adoption: Option<&'a Adoption>,
    pub absence: Option<&'a w::ArtifactRef>,
    pub known_authority: Option<i64>,
    /// A fixed migration file of an adopted external tool.
    pub external_file: Option<&'a super::external_file::Loaded>,
    /// What the run that creates the authority leaves with it.
    pub evidence: Vec<Statement>,
}

/// The fixed baseline a version 2 bootstrap compares inside its transaction.
pub(super) struct Adoption {
    pub evidence: w::ArtifactRef,
    pub catalog: catalog::Catalog,
    pub ledgers: Vec<FixedLedger>,
}

/// One adopted ledger: its request, the schema rows of the table and the
/// objects attached to it, and its rows in the spelling the guard compares.
pub(crate) struct FixedLedger {
    /// What creates the table when the adoption starts an empty database.
    pub create: Option<String>,
    pub spec: migra_sqlite_schema::ledger::Spec,
    pub objects: Vec<catalog::Entry>,
    pub rows: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reservation {
    request: OpaqueId,
    meaning: w::Digest,
    run: OpaqueId,
    activation: OpaqueId,
    effect: OpaqueId,
    attempt: OpaqueId,
    step: d::StepPath,
    unit: w::Digest,
}

impl Reservation {
    fn new(
        request: &c::RequestId,
        meaning: &c::Digest,
        intent: &AtomicEffectIntent,
    ) -> Option<Self> {
        let attempt = &intent.attempt;
        let step = serde_json::from_value(
            serde_json::to_value(
                intent
                    .qualified_step
                    .segments()
                    .iter()
                    .map(|name| name.as_str())
                    .collect::<Vec<_>>(),
            )
            .ok()?,
        )
        .ok()?;
        Some(Self {
            request: OpaqueId(request.as_str().into()),
            meaning: w::semantic_json::digest(meaning, MEANING).ok()?,
            run: OpaqueId(attempt.run_id.as_str().into()),
            activation: OpaqueId(attempt.activation_id.as_str().into()),
            effect: OpaqueId(attempt.effect_id.as_str().into()),
            attempt: OpaqueId(attempt.attempt_id.as_str().into()),
            step,
            unit: w::semantic_json::digest(&intent.unit_digest, UNIT).ok()?,
        })
    }

    fn intent(&self) -> Option<AtomicEffectIntent> {
        Some(AtomicEffectIntent {
            attempt: AtomicAttempt {
                run_id: w::raw_core::identity(&self.run).ok()?,
                activation_id: w::raw_core::identity(&self.activation).ok()?,
                effect_id: w::raw_core::identity(&self.effect).ok()?,
                attempt_id: w::raw_core::identity(&self.attempt).ok()?,
            },
            qualified_step: step(&self.step)?,
            unit_digest: w::raw_core::digest(&self.unit, UNIT).ok()?,
        })
    }
}

pub(super) fn step(value: &d::StepPath) -> Option<c::StepPath> {
    StandardScalars
        .step_path(
            value
                .0
                .iter()
                .map(w::raw_core::name)
                .collect::<Result<_, _>>()
                .ok()?,
        )
        .ok()
}

fn budget() -> w::raw_core::ValueBudget {
    w::raw_core::ValueBudget {
        nodes: 4096,
        max_depth: 32,
        string_bytes: 512 * 1024,
    }
}

pub(super) fn reference(kind: &str, value: &impl Serialize) -> Option<w::ArtifactRef> {
    let value = serde_json::to_value(value).ok()?;
    let domain = format!("migra/{}/1/jcs-rfc8785-v1", kind.strip_prefix("migra.")?);
    let bytes = w::codec::canonical_json(&domain, &value).ok()?;
    Some(w::ArtifactRef {
        kind: kind.into(),
        format_revision: 1,
        digest: bytes.digest,
        byte_length: w::UInt64Decimal(bytes.bytes.len().to_string()),
    })
}

fn evidence(value: &impl Serialize) -> Option<c::ArtifactRef> {
    w::raw_core::artifact(&reference("migra.data", value)?).ok()
}

pub(super) fn receipt(
    run: &x::RetainedRun,
    authority: i64,
    bootstrap: Option<w::ArtifactRef>,
) -> x::PlanRunReceipt {
    x::PlanRunReceipt {
        kind: x::PlanRunReceiptKind::Receipt,
        format_revision: 1,
        request_id: run.request_id.clone(),
        meaning_digest: run.meaning_digest.clone(),
        plan: run.plan.clone(),
        runtime: run.runtime.clone(),
        run_id: run.run_id.clone(),
        attempt_id: run.attempt_id.clone(),
        effect_id: run.effect_id.clone(),
        authority_revision: Some(w::UInt64Decimal(authority.to_string())),
        authority_bootstrap: bootstrap,
    }
}

/// The authority revision and the digest of the receipt that `row` committed.
pub(super) fn committed_receipt(row: &journal::Committed) -> Option<(i64, w::Digest)> {
    let Terminal::Committed { receipt } = serde_json::from_str(&row.result).ok()? else {
        return None;
    };
    let mut receipt: x::PlanRunReceipt = serde_json::from_str(&receipt).ok()?;
    let revision: i64 = row.result_revision.parse().ok()?;
    receipt.authority_revision = Some(w::UInt64Decimal(revision.to_string()));
    Some((
        revision,
        reference("migra.plan_run_receipt", &receipt)?.digest,
    ))
}

impl Adapter<'_> {
    fn invalid(&self) -> PortError {
        corrupt(&self.prepared.publications)
    }
    fn conflict(&self, reason: &'static str) -> PortError {
        conflict(&self.prepared.publications, reason)
    }

    fn stamp(&self) -> Result<ObservationStamp, PortError> {
        start_stamp(&self.prepared.publications)
    }

    async fn rows(
        &self,
        lookup: Lookup<'_>,
        connection: &mut Connection<'_>,
    ) -> Result<(Head, Vec<Run>), PortError> {
        let mut result = connection
            .query(vec![journal::head(), journal::lookup(lookup)], false)
            .await
            .map_err(|failure| self.prepared.fault(failure))?
            .into_iter();
        let head = self
            .prepared
            .head(result.next())
            .ok_or_else(|| self.invalid())?;
        let rows = journal::decode(result.next().ok_or_else(|| self.invalid())?)
            .map_err(|_| self.invalid())?;
        Ok((head, rows))
    }

    pub(super) async fn one(
        &self,
        lookup: Lookup<'_>,
        connection: &mut Connection<'_>,
    ) -> Result<(Head, Option<Run>), PortError> {
        let (head, mut rows) = self.rows(lookup, connection).await?;
        if rows.len() > 1 {
            return Err(self.invalid());
        }
        Ok((head, rows.pop()))
    }

    fn admission(&self, row: &Run) -> Result<AdmissionRecord, PortError> {
        let stored: x::AdmissionRecord =
            serde_json::from_str(&row.admission).map_err(|_| self.invalid())?;
        let mut record = w::raw_core::admission_record(&stored, MEANING, &mut budget())
            .map_err(|_| self.invalid())?;
        self.prepared
            .validate_history_target(&record.binding.target)?;
        if record.run_id.as_str() != row.id {
            return Err(self.invalid());
        }
        record.admission_revision =
            revision(row.admission_revision.parse().map_err(|_| self.invalid())?);
        Ok(record)
    }

    fn ticket(&self, row: &Run) -> Result<AtomicEffectTicket, PortError> {
        let stored: Reservation =
            serde_json::from_str(row.reservation.as_deref().ok_or_else(|| self.invalid())?)
                .map_err(|_| self.invalid())?;
        let admission = self.admission(row)?;
        let intent = stored.intent().ok_or_else(|| self.invalid())?;
        if intent.attempt.run_id != admission.run_id
            || intent.attempt.activation_id != admission.activation_id
        {
            return Err(self.invalid());
        }
        Ok(AtomicEffectTicket {
            admission,
            intent,
            reservation_request_id: w::raw_core::identity(&stored.request)
                .map_err(|_| self.invalid())?,
            reservation_meaning_digest: w::raw_core::digest(&stored.meaning, MEANING)
                .map_err(|_| self.invalid())?,
            reservation_revision: revision(
                row.reservation_revision
                    .as_deref()
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(|| self.invalid())?,
            ),
            reservation_receipt: evidence(&stored).ok_or_else(|| self.invalid())?,
        })
    }

    pub(super) fn terminal(&self, row: &Run) -> Result<Option<AtomicAuthorityItem>, PortError> {
        let Some(result) = &row.result else {
            return Ok(None);
        };
        let ticket = self.ticket(row)?;
        let authority = row
            .result_revision
            .as_deref()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| self.invalid())?;
        let schema = row
            .result_schema
            .as_deref()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| self.invalid())?;
        let versions = revisions(Revisions { authority, schema });
        let result: Terminal = serde_json::from_str(result).map_err(|_| self.invalid())?;
        match result {
            Terminal::Committed { receipt } => {
                let mut original: x::PlanRunReceipt =
                    serde_json::from_str(&receipt).map_err(|_| self.invalid())?;
                let plan = w::raw_core::artifact(&original.plan).map_err(|_| self.invalid())?;
                let digest = w::raw_core::digest(&original.meaning_digest, MEANING)
                    .map_err(|_| self.invalid())?;
                if plan != ticket.admission.binding.plan
                    || original.request_id.0 != ticket.admission.binding.request_id.as_str()
                    || digest != ticket.admission.binding.meaning_digest
                    || original.run_id.0 != row.id
                    || original.attempt_id.0 != ticket.intent.attempt.attempt_id.as_str()
                    || original.effect_id.as_ref().map(|id| id.0.as_str())
                        != Some(ticket.intent.attempt.effect_id.as_str())
                    || original.authority_bootstrap.is_some()
                {
                    return Err(self.invalid());
                }
                original.authority_revision = Some(w::UInt64Decimal(authority.to_string()));
                let reference =
                    reference("migra.plan_run_receipt", &original).ok_or_else(|| self.invalid())?;
                Ok(Some(AtomicAuthorityItem::Committed(Box::new(
                    AtomicCommitReceipt {
                        attempt: ticket.intent.attempt,
                        receipt: w::raw_core::artifact(&reference).map_err(|_| self.invalid())?,
                        revisions: versions,
                    },
                ))))
            }
            Terminal::Rejected { receipt } => Ok(Some(AtomicAuthorityItem::Rejected(Box::new(
                AtomicNoEffectReceipt {
                    attempt: ticket.intent.attempt,
                    receipt: w::raw_core::artifact(
                        &serde_json::from_str(&receipt).map_err(|_| self.invalid())?,
                    )
                    .map_err(|_| self.invalid())?,
                    revisions: versions,
                    error: self.conflict("apply.transaction-rejected"),
                },
            )))),
        }
    }

    fn snapshot(
        &self,
        head: &Head,
        row: &Run,
        reserve: bool,
    ) -> Result<AtomicAdmissionSnapshot, PortError> {
        let original = if reserve {
            AtomicAdmissionRecord::Reservation(Box::new(self.ticket(row)?))
        } else {
            let admission = self.admission(row)?;
            let run_revision = admission.admission_revision.clone();
            AtomicAdmissionRecord::Run {
                admission: Box::new(admission),
                run_revision,
            }
        };
        Ok(AtomicAdmissionSnapshot {
            original,
            observed_revisions: revisions(head.revisions().ok_or_else(|| self.invalid())?),
            stamp: self.stamp()?,
        })
    }

    async fn accept(
        &self,
        request: AtomicAdmissionRequest<'_>,
    ) -> Result<AtomicAdmissionOutcome, PortError> {
        let AtomicAdmissionRequest {
            call,
            binding,
            expected_authority_revision,
            action,
        } = request;
        self.prepared.validate_target(&binding.target)?;
        let mut connection = self.prepared.connect(
            call,
            CredentialTarget::Resolved {
                target: binding.target.clone(),
            },
            Access::Admit,
        )?;
        let Some(fixed) = &self.fixed else {
            return Err(self.invalid());
        };
        if w::raw_core::artifact(&fixed.run.plan).map_err(|_| self.invalid())? != binding.plan
            || w::raw_core::artifact(fixed.candidate).map_err(|_| self.invalid())?
                != binding.candidate
            || fixed.run.request_id.0 != binding.request_id.as_str()
        {
            return Err(self.invalid());
        }
        let expected: i64 = expected_authority_revision
            .as_str()
            .parse()
            .map_err(|_| self.invalid())?;
        let minimum = fixed.known_authority.unwrap_or(1);
        if expected < minimum {
            return Err(self.conflict("atomic.history-regressed"));
        }
        let owner = serde_json::to_string(&self.prepared.owner).map_err(|_| self.invalid())?;
        let request_id = binding.request_id.as_str();
        let meaning = w::semantic_json::digest(&binding.meaning_digest, MEANING)
            .map_err(|_| self.invalid())?;
        let (sql, lookup, recovery, aliased, reserved) = match &action {
            AtomicAdmissionAction::New {
                run_id,
                activation_id,
            } => {
                if fixed.run.run_id.0 != run_id.as_str() {
                    return Err(self.invalid());
                }
                if let (head, Some(original)) = self
                    .one(Lookup::Request(request_id), &mut connection)
                    .await?
                {
                    if original.meaning.as_deref() != Some(&meaning.0)
                        || self.admission(&original)?.binding.plan != binding.plan
                    {
                        return Err(self.conflict("apply.request-meaning"));
                    }
                    return self
                        .snapshot(&head, &original, false)
                        .map(AtomicAdmissionOutcome::Existing);
                }
                let plan = &fixed.run.plan.digest.0;
                let original = self.one(Lookup::Plan(plan), &mut connection).await?.1;
                let alias = original.is_some();
                let sql = if let Some(original) = original {
                    journal::alias(&owner, minimum, request_id, &meaning.0, &original.id)
                } else {
                    let accepted = self.stamp()?.observed_at;
                    let next = expected.checked_add(1).ok_or_else(|| self.invalid())?;
                    let record = AdmissionRecord { binding: binding.clone(), run_id: run_id.clone(),
                        activation_id: activation_id.clone(), admission_revision: revision(next),
                        receipt: evidence(&json!({"request_id":request_id,"plan":fixed.run.plan,"run_id":run_id.as_str()})).ok_or_else(|| self.invalid())?,
                        accepted_at: accepted,
                    };
                    let record = w::semantic_json::admission_record(&record, MEANING)
                        .map_err(|_| self.invalid())?;
                    journal::admit(
                        &owner,
                        expected,
                        run_id.as_str(),
                        plan,
                        serde_json::to_string(&record).map_err(|_| self.invalid())?,
                        request_id,
                        &meaning.0,
                    )
                };
                (
                    sql,
                    Lookup::Request(request_id),
                    AtomicRecoverySubject::Admission,
                    alias,
                    false,
                )
            }
            AtomicAdmissionAction::ReserveEffect {
                expected_run_revision,
                reservation_request_id,
                reservation_meaning_digest,
                intent,
            } => {
                let (head, original) = self
                    .one(Lookup::Request(request_id), &mut connection)
                    .await?;
                let original = original.ok_or_else(|| self.conflict("run.original-authority"))?;
                let admission = self.admission(&original)?;
                if admission.binding != *binding
                    || admission.run_id != intent.attempt.run_id
                    || admission.activation_id != intent.attempt.activation_id
                    || fixed.run.effect_id.as_ref().map(|id| id.0.as_str())
                        != Some(intent.attempt.effect_id.as_str())
                    || fixed.run.attempt_id.0 != intent.attempt.attempt_id.as_str()
                {
                    return Err(self.conflict("run.original-identity"));
                }
                let wire =
                    Reservation::new(reservation_request_id, reservation_meaning_digest, intent)
                        .ok_or_else(|| self.invalid())?;
                let reservation = serde_json::to_string(&wire).map_err(|_| self.invalid())?;
                if let Some(stored) = &original.reservation {
                    if stored != &reservation {
                        return Err(self.conflict("run.original-identity"));
                    }
                    return self
                        .snapshot(&head, &original, true)
                        .map(AtomicAdmissionOutcome::Existing);
                }
                let rev = expected_run_revision
                    .as_str()
                    .parse()
                    .map_err(|_| self.invalid())?;
                let sql = journal::reserve(
                    &owner,
                    expected,
                    &original.id,
                    rev,
                    reservation_request_id.as_str(),
                    reservation,
                );
                (
                    sql,
                    Lookup::Reservation(reservation_request_id.as_str()),
                    AtomicRecoverySubject::Reservation {
                        request_id: reservation_request_id.clone(),
                        meaning_digest: reservation_meaning_digest.clone(),
                    },
                    false,
                    true,
                )
            }
        };
        let outcome = connection.query(sql, true).await;
        if let Ok((head, Some(row))) = self.one(lookup, &mut connection).await {
            if reserved {
                let AtomicAdmissionAction::ReserveEffect {
                    intent,
                    reservation_request_id,
                    reservation_meaning_digest,
                    ..
                } = &action
                else {
                    return Err(self.invalid());
                };
                let ticket = self.ticket(&row)?;
                if ticket.intent != **intent
                    || ticket.reservation_request_id != *reservation_request_id
                    || ticket.reservation_meaning_digest != *reservation_meaning_digest
                {
                    return Err(self.conflict("run.original-identity"));
                }
            } else if row.meaning.as_deref() != Some(&meaning.0)
                || self.admission(&row)?.binding.plan != binding.plan
            {
                return Err(self.conflict("apply.request-meaning"));
            }
            let result = self.snapshot(&head, &row, reserved)?;
            return Ok(if aliased || outcome.is_err() {
                AtomicAdmissionOutcome::Existing(result)
            } else {
                AtomicAdmissionOutcome::New(result)
            });
        }
        match outcome {
            Err(Failure::RolledBack) => Err(self.conflict("apply.guard-precondition")),
            Err(Failure::Busy) => Err(self.conflict("apply.guard-busy")),
            Err(
                failure @ (Failure::Denied
                | Failure::Limit
                | Failure::SignIn
                | Failure::BeforeDispatch),
            ) => Err(self.prepared.fault(failure)),
            _ => Ok(AtomicAdmissionOutcome::Unknown {
                recovery: Box::new(AtomicRecoveryKey {
                    binding: binding.clone(),
                    original: recovery,
                }),
                evidence: vec![],
            }),
        }
    }

    async fn effect(
        &self,
        request: AtomicDispatchRequest<'_>,
    ) -> Result<AtomicDispatchOutcome, PortError> {
        let ticket = request.ticket;
        let fixed = self.fixed.as_ref().ok_or_else(|| self.invalid())?;
        let unit = request.unit;
        self.prepared.validate_target(&unit.target)?;
        let mut connection = self.prepared.connect(
            request.call,
            CredentialTarget::Resolved {
                target: unit.target.clone(),
            },
            Access::Dispatch,
        )?;
        let UnitTemplate::Fixed {
            unit: ExecutionUnit::Single { operation },
            effect_id,
        } = &unit.template
        else {
            return Err(self.invalid());
        };
        let observation = w::raw_core::artifact(fixed.reference).map_err(|_| self.invalid())?;
        if &observation != request.observation
            || operation.view().validation_evidence != request.observation
            || ticket.admission.binding.target != unit.target
            || ticket.intent.qualified_step != unit.step
            || ticket.intent.unit_digest != unit.template_digest
            || &ticket.intent.attempt.effect_id != effect_id
        {
            return Err(self.conflict("run.original-identity"));
        }
        let id = ticket.admission.run_id.as_str();
        let (_, row) = self.one(Lookup::Run(id), &mut connection).await?;
        let row = row.ok_or_else(|| self.conflict("run.original-authority"))?;
        let original = self.ticket(&row)?;
        if original.admission != ticket.admission
            || original.intent != ticket.intent
            || original.reservation_revision != ticket.reservation_revision
            || original.reservation_receipt != ticket.reservation_receipt
            || original.reservation_request_id != ticket.reservation_request_id
            || original.reservation_meaning_digest != ticket.reservation_meaning_digest
        {
            return Err(self.conflict("run.original-identity"));
        }
        if let Some(result) = self.terminal(&row)? {
            return self.outcome(result, true);
        }
        let schema = fixed
            .observation
            .schema_revision
            .0
            .parse()
            .map_err(|_| self.invalid())?;
        let reservation = row.reservation.as_deref().ok_or_else(|| self.invalid())?;
        let owner = serde_json::to_string(&self.prepared.owner).map_err(|_| self.invalid())?;
        let fence = Effect {
            owner: &owner,
            run: id,
            reservation,
            minimum_authority: fixed.known_authority.unwrap_or(1),
            reservation_revision: ticket
                .reservation_revision
                .as_str()
                .parse()
                .map_err(|_| self.invalid())?,
        };
        let terminal = serde_json::to_string(&Terminal::Committed {
            receipt: serde_json::to_string(&receipt(fixed.run, 0, None))
                .map_err(|_| self.invalid())?,
        })
        .map_err(|_| self.invalid())?;
        // A fixed file runs with its checks in the same batch; it is never
        // split, so a batch over the limits is refused as no effect.
        let sql = if let Some(file) = fixed.external_file {
            let (before, body) = file.batch().ok_or_else(|| self.invalid())?;
            fence.apply_body(schema, before, body, terminal)
        } else {
            let statement = fixed
                .operation
                .and_then(Operation::statement)
                .ok_or_else(|| self.invalid())?;
            let witness = fixed
                .observation
                .witness
                .as_ref()
                .ok_or_else(|| self.invalid())?;
            fence.apply(schema, witness, statement, terminal)
        };
        let reject = fence.reject(self.no_effect(id, ticket.reservation_revision.as_str())?);
        let submission = connection.query(sql, true).await;
        if matches!(
            submission,
            Err(Failure::Indeterminate | Failure::InvalidResult)
        ) {
            return Ok(unknown(ticket));
        }
        if submission.is_err() {
            let _ = connection.query(reject, true).await;
        }
        // Only a verified terminal record can settle a submitted effect. A
        // policy or receipt read failure cannot turn it into BeforeDispatch.
        if let Ok((_, Some(row))) = self.one(Lookup::Run(id), &mut connection).await
            && let Ok(Some(result)) = self.terminal(&row)
            && let Ok(outcome) = self.outcome(result, submission.is_err())
        {
            return Ok(outcome);
        }
        Ok(unknown(ticket))
    }

    fn no_effect(&self, run: &str, reservation: &str) -> Result<String, PortError> {
        let failure = reference(
            "migra.data",
            &json!({"result":"no_effect","run":run,"reservation":reservation}),
        )
        .ok_or_else(|| self.invalid())?;
        serde_json::to_string(&Terminal::Rejected {
            receipt: serde_json::to_string(&failure).map_err(|_| self.invalid())?,
        })
        .map_err(|_| self.invalid())
    }

    /// Settle an effect whose submission got no answer as no effect, unless
    /// the run already has a result. D1 answers a failed statement of a
    /// fixed file the same way as a lost request; the batch is atomic, so a
    /// run without a result changed nothing, and the recorded result fences
    /// out any late copy of the batch.
    pub(super) async fn fence_absent(
        &self,
        call: AtomicCall<'_>,
        target: TargetBinding,
        run: &str,
    ) -> Result<(), PortError> {
        let fixed = self.fixed.as_ref().ok_or_else(|| self.invalid())?;
        let mut connection = self.prepared.connect(
            call,
            CredentialTarget::Resolved { target },
            Access::Dispatch,
        )?;
        let (_, row) = self.one(Lookup::Run(run), &mut connection).await?;
        let Some(row) = row.filter(|row| row.result.is_none()) else {
            return Ok(());
        };
        let ticket = self.ticket(&row)?;
        let owner = serde_json::to_string(&self.prepared.owner).map_err(|_| self.invalid())?;
        let fence = Effect {
            owner: &owner,
            run,
            reservation: row.reservation.as_deref().ok_or_else(|| self.invalid())?,
            minimum_authority: fixed.known_authority.unwrap_or(1),
            reservation_revision: ticket
                .reservation_revision
                .as_str()
                .parse()
                .map_err(|_| self.invalid())?,
        };
        let reject = fence.reject(self.no_effect(run, ticket.reservation_revision.as_str())?);
        // The outcome is read back by the caller.
        let _ = connection.query(reject, true).await;
        Ok(())
    }

    fn outcome(
        &self,
        item: AtomicAuthorityItem,
        replayed: bool,
    ) -> Result<AtomicDispatchOutcome, PortError> {
        match item {
            AtomicAuthorityItem::Committed(original) => {
                Ok(AtomicDispatchOutcome::Committed { original, replayed })
            }
            AtomicAuthorityItem::Rejected(original) => Ok(AtomicDispatchOutcome::Rejected(
                AtomicDispatchRejection::NoEffect(original),
            )),
            _ => Err(self.invalid()),
        }
    }
}

fn unknown(ticket: &AtomicEffectTicket) -> AtomicDispatchOutcome {
    AtomicDispatchOutcome::Unknown {
        recovery: Box::new(AtomicRecoveryKey {
            binding: ticket.admission.binding.clone(),
            original: AtomicRecoverySubject::Dispatch(ticket.intent.attempt.clone()),
        }),
        evidence: vec![],
    }
}

impl TargetInspector for Adapter<'_> {
    fn inspect<'a>(
        &'a self,
        request: InspectRequest<'a>,
    ) -> PortFuture<'a, Result<Inspection, PortError>> {
        Box::pin(async move {
            if request.target.binding
                != w::raw_core::artifact(&self.prepared.policy.target_binding)
                    .map_err(|_| self.invalid())?
                || request.target.binding_revision
                    != w::raw_core::revision(&self.prepared.policy.target_revision)
                        .map_err(|_| self.invalid())?
                || request.target.profile
                    != w::raw_core::runtime_profile(&self.prepared.policy.profile)
                        .map_err(|_| self.invalid())?
            {
                return Err(self.conflict("target.registration-changed"));
            }
            let mut connection = self.prepared.connect(
                AtomicCall {
                    ctx: request.ctx,
                    auth: request.auth,
                    actor: request.actor,
                    credential: request.credential,
                },
                CredentialTarget::Unresolved {
                    target: request.target.clone(),
                },
                Access::Observe,
            )?;
            let snapshot = connection.snapshot(None).await?;
            let stamp = self.stamp()?;
            let authority_presence = if snapshot.head.is_some() {
                AuthorityPresence::Present
            } else {
                AuthorityPresence::Absent
            };
            let actual = ObservedTargetIdentity::Database {
                physical_target_id: StandardScalars
                    .identity(self.prepared.owner.physical.clone())
                    .map_err(|_| self.invalid())?,
                target_incarnation: snapshot
                    .head
                    .as_ref()
                    .map(|_| StandardScalars.identity(self.prepared.owner.incarnation.clone()))
                    .transpose()
                    .map_err(|_| self.invalid())?,
                authority_presence,
            };
            let check = CheckResult::Satisfied {
                stamp: stamp.clone(),
            };
            let identity = if request
                .target
                .expected_identity
                .as_ref()
                .is_none_or(|expected| expected == &actual)
            {
                check.clone()
            } else {
                CheckResult::Unsatisfied {
                    stamp: stamp.clone(),
                    diagnostics: self.conflict("target.identity-mismatch").diagnostics,
                }
            };
            Ok(Inspection {
                target: request.target,
                actual_identity: IdentityObservation::Observed {
                    value: Box::new(actual),
                    stamp: stamp.clone(),
                },
                identity,
                profile_eligibility: check.clone(),
                scope: check,
                facts: vec![],
                coverage: Coverage {
                    requested: request.requested_facts.clone(),
                    checked: vec![],
                    excluded: vec![],
                    unsupported: request.requested_facts,
                },
                stamp,
            })
        })
    }
}

impl AuthorityBootstrapper for Adapter<'_> {
    fn initialize_authority<'a>(
        &'a self,
        request: AuthorityBootstrapRequest<'a>,
    ) -> PortFuture<'a, BootstrapReport> {
        Box::pin(async move {
            self.bootstrap(request)
                .await
                .unwrap_or_else(|error| BootstrapReport::Rejected { error })
        })
    }
}

impl Adapter<'_> {
    async fn bootstrap(
        &self,
        request: AuthorityBootstrapRequest<'_>,
    ) -> Result<BootstrapReport, PortError> {
        let fixed = self.fixed.as_ref().ok_or_else(|| self.invalid())?;
        let binding = request.binding;
        let bootstrap = fixed.bootstrap.ok_or_else(|| self.invalid())?;
        let expected_absence = fixed.absence.ok_or_else(|| self.invalid())?;
        let adoption = fixed.adoption;
        let premise = adoption
            .map(|adoption| w::raw_core::artifact(&adoption.evidence))
            .transpose()
            .map_err(|_| self.invalid())?;
        if request.adoption != premise
            || !self.prepared.policy.initialize
            || !fixed.observation.initialize_authority
            || binding.plan != w::raw_core::artifact(&fixed.run.plan).map_err(|_| self.invalid())?
            || binding.request_id.as_str() != fixed.run.request_id.0
            || binding.observed_physical_target_id.as_str() != self.prepared.owner.physical
            || binding.intended_incarnation.as_str() != self.prepared.owner.incarnation
            || binding.context.project_id.as_str() != self.prepared.owner.project
            || binding.context.scope_id.as_str() != self.prepared.owner.scope
            || binding.context.graph_id.as_ref().map(|id| id.as_str())
                != Some(&self.prepared.owner.graph)
            || request.bootstrap_manifest
                != w::raw_core::artifact(bootstrap).map_err(|_| self.invalid())?
            || request.expected_absence_evidence
                != w::raw_core::artifact(expected_absence).map_err(|_| self.invalid())?
            || !matches!(request.expected_authority, c::ExpectedRevision::Absent)
        {
            return Err(self.conflict("baseline.original-binding"));
        }
        let stamp = self.stamp()?;
        let mut connection = self.prepared.connect(
            AtomicCall {
                ctx: request.ctx,
                auth: request.auth,
                actor: request.actor,
                credential: request.credential,
            },
            CredentialTarget::Unresolved {
                target: binding.target.clone(),
            },
            Access::Initialize,
        )?;
        let snapshot = connection.snapshot(None).await?;
        read::check_authority(
            fixed.known_authority,
            snapshot.head.as_ref(),
            &self.prepared.publications,
        )?;
        if let Some(head) = snapshot.head {
            let record = self.bootstrap_record(&head)?;
            if record.binding != binding {
                return Err(self.conflict("baseline.authority-present"));
            }
            return Ok(BootstrapReport::Existing {
                creation_receipt: record.creation_receipt.clone(),
                record,
                stamp,
                replayed: true,
            });
        }
        let drift = || {
            self.prepared
                .publications
                .error(ErrorCode::Conflict, "adoption.schema-drift")
        };
        match adoption {
            Some(adoption) => {
                let ledgers: Vec<_> = adoption
                    .ledgers
                    .iter()
                    .map(|ledger| ledger.spec.table.clone())
                    .collect();
                if connection.catalog().await?.business(&ledgers) != adoption.catalog {
                    return Err(drift());
                }
            }
            None => {
                if self
                    .prepared
                    .user_objects(&snapshot.objects)
                    .next()
                    .is_some()
                {
                    return Err(self.conflict("target.not-empty"));
                }
            }
        }
        let physical_target_id = binding.observed_physical_target_id.clone();
        let target_incarnation = binding.intended_incarnation.clone();
        let reference = reference(
            "migra.plan_run_receipt",
            &receipt(fixed.run, 1, Some(bootstrap.clone())),
        )
        .ok_or_else(|| self.invalid())?;
        let creation_receipt = w::raw_core::artifact(&reference).map_err(|_| self.invalid())?;
        let record = BootstrapRecord {
            binding,
            physical_target_id,
            target_incarnation,
            run_id: w::raw_core::identity(&fixed.run.run_id).map_err(|_| self.invalid())?,
            creation_receipt: creation_receipt.clone(),
            authority_revision: revision(1),
            created_at: stamp.observed_at.clone(),
        };
        let wire =
            w::semantic_json::bootstrap_record(&record, MEANING).map_err(|_| self.invalid())?;
        let owner = serde_json::to_string(&self.prepared.owner).map_err(|_| self.invalid())?;
        let wire = serde_json::to_string(&wire).map_err(|_| self.invalid())?;
        let sql = match adoption {
            // The schema read above may be stale; the guard decides.
            Some(adoption) => {
                let tables: Vec<_> = adoption
                    .ledgers
                    .iter()
                    .map(|ledger| ledger.spec.table.clone())
                    .collect();
                let mut conditions = vec![
                    self.prepared
                        .schema_guard(&adoption.catalog.objects, &tables)?,
                ];
                for ledger in &adoption.ledgers {
                    conditions.extend(self.prepared.ledger_guards(ledger)?);
                }
                let created = (adoption.ledgers.iter())
                    .filter_map(|ledger| ledger.create.clone())
                    .map(Statement::sql)
                    .collect();
                journal::adopt(owner, wire, created, conditions)
            }
            None => journal::bootstrap(owner, wire, self.prepared.is_d1()),
        };
        let mut sql = sql;
        sql.extend(fixed.evidence.iter().cloned());
        match connection.query(sql, true).await {
            Err(Failure::RolledBack) if adoption.is_some() => Err(drift()),
            // Refused before dispatch: nothing was sent.
            Err(Failure::Limit) if adoption.is_some() => Err(self
                .prepared
                .publications
                .error(ErrorCode::BudgetExceeded, "adoption.schema-guard-limit")),
            Ok(_) => Ok(BootstrapReport::Confirmed {
                record,
                creation_receipt,
                authority_revision: revision(1),
                stamp,
            }),
            Err(Failure::Indeterminate | Failure::InvalidResult) => Ok(BootstrapReport::Unknown {
                recovery: BootstrapRecoveryKey {
                    target: record.binding.target,
                    physical_target_id: record.physical_target_id,
                    intended_incarnation: record.target_incarnation,
                    request_id: record.binding.request_id,
                    meaning_digest: record.binding.meaning_digest,
                    plan: record.binding.plan,
                },
                evidence: vec![],
            }),
            Err(failure) => Err(self.prepared.fault(failure)),
        }
    }

    pub(super) fn bootstrap_record(&self, head: &Head) -> Result<BootstrapRecord, PortError> {
        let wire = serde_json::from_str(&head.bootstrap).map_err(|_| self.invalid())?;
        w::raw_core::bootstrap_record(&wire, MEANING, &mut budget()).map_err(|_| self.invalid())
    }
}

impl AtomicTargetAdapter for Adapter<'_> {
    fn admit<'a>(
        &'a self,
        request: AtomicAdmissionRequest<'a>,
    ) -> PortFuture<'a, AtomicAdmissionOutcome> {
        Box::pin(async move {
            self.accept(request)
                .await
                .unwrap_or_else(AtomicAdmissionOutcome::Rejected)
        })
    }
    fn dispatch_atomic<'a>(
        &'a self,
        request: AtomicDispatchRequest<'a>,
    ) -> PortFuture<'a, AtomicDispatchOutcome> {
        Box::pin(async move {
            let ticket = request.ticket;
            // A ticket may already have been submitted by the original caller.
            self.effect(request)
                .await
                .unwrap_or_else(|_| unknown(ticket))
        })
    }
    fn observe<'a>(
        &'a self,
        query: AtomicAuthorityQuery<'a>,
    ) -> PortFuture<'a, Result<AtomicAuthorityObservation, PortError>> {
        Box::pin(async move {
            let stamp = self.stamp()?;
            if let AuthorityLookupTarget::Resolved { target } = &query.target {
                self.prepared.validate_target(target)?;
            }
            let mut connection = self.prepared.connect(
                query.call,
                observation_target(&query.target),
                Access::Observe,
            )?;
            let snapshot = connection.snapshot(None).await?;
            let Some(head) = snapshot.head else {
                return Ok(AtomicAuthorityObservation::AuthorityMissing { stamp });
            };
            let current = head.revisions().ok_or_else(|| self.invalid())?;
            if let AuthorityLookupTarget::Bootstrap { recovery } = query.target {
                let record = self.bootstrap_record(&head)?;
                let revisions = revisions(current);
                if record.binding.target != recovery.target
                    || record.physical_target_id != recovery.physical_target_id
                    || record.target_incarnation != recovery.intended_incarnation
                    || record.binding.plan != recovery.plan
                    || record.binding.request_id != recovery.request_id
                    || record.binding.meaning_digest != recovery.meaning_digest
                {
                    return Ok(AtomicAuthorityObservation::Absent { revisions, stamp });
                }
                return Ok(AtomicAuthorityObservation::Found {
                    revisions,
                    items: vec![AtomicAuthorityItem::Bootstrap(Box::new(record))],
                    stamp,
                    next_cursor: None,
                });
            }
            let mut next_cursor = None;
            let lookup = match &query.lookup {
                AuthorityLookup::Request { request_id, .. } => Lookup::Request(request_id.as_str()),
                AuthorityLookup::Reservation { request_id, .. } => {
                    Lookup::Reservation(request_id.as_str())
                }
                AuthorityLookup::Plan { plan } => {
                    let digest = w::semantic_json::artifact_ref(plan)
                        .map_err(|_| self.invalid())?
                        .digest
                        .0;
                    let (head, rows) = self.rows(Lookup::Plan(&digest), &mut connection).await?;
                    return self.project_rows(head, rows, &query.lookup, stamp, None);
                }
                AuthorityLookup::Run { run_id } | AuthorityLookup::Effect { run_id, .. } => {
                    Lookup::Run(run_id.as_str())
                }
                AuthorityLookup::History { limit, cursor } => {
                    let after = if let Some(cursor) = cursor {
                        let (revision, after) =
                            cursor.split_once(':').ok_or_else(|| self.invalid())?;
                        if revision.parse::<i64>() != Ok(current.authority) {
                            return Err(error(
                                &self.prepared.publications,
                                ErrorCode::CursorExpired,
                            ));
                        }
                        after
                    } else {
                        ""
                    };
                    let fetch = std::num::NonZeroU32::new(limit.get().min(100) + 1)
                        .expect("positive bound");
                    let (head, mut rows) = self
                        .rows(
                            Lookup::History {
                                after,
                                limit: fetch,
                                cutoff: current.authority,
                            },
                            &mut connection,
                        )
                        .await?;
                    if head.revisions() != Some(current) {
                        return Err(error(&self.prepared.publications, ErrorCode::CursorExpired));
                    }
                    if rows.len() == fetch.get() as usize {
                        rows.pop();
                        next_cursor = rows
                            .last()
                            .map(|last| format!("{}:{}", current.authority, last.id));
                    }
                    return self.project_rows(head, rows, &query.lookup, stamp, next_cursor);
                }
            };
            let (head, rows) = self.rows(lookup, &mut connection).await?;
            self.project_rows(head, rows, &query.lookup, stamp, next_cursor)
        })
    }
}

impl Adapter<'_> {
    fn project_rows(
        &self,
        head: Head,
        rows: Vec<Run>,
        lookup: &AuthorityLookup,
        stamp: ObservationStamp,
        next_cursor: Option<String>,
    ) -> Result<AtomicAuthorityObservation, PortError> {
        let revisions = revisions(head.revisions().ok_or_else(|| self.invalid())?);
        let mut items = Vec::new();
        for row in rows {
            if let AuthorityLookup::Request { meaning_digest, .. } = lookup {
                let expected = w::semantic_json::digest(meaning_digest, MEANING)
                    .map_err(|_| self.invalid())?;
                if row.meaning.as_deref() != Some(&expected.0) {
                    return Err(self.conflict("apply.request-meaning"));
                }
            }
            let admission = self.admission(&row)?;
            let run_revision = admission.admission_revision.clone();
            items.push(AtomicAuthorityItem::Admission(AtomicAdmissionRecord::Run {
                admission: Box::new(admission),
                run_revision,
            }));
            if row.reservation.is_some() {
                let ticket = self.ticket(&row)?;
                match lookup {
                    AuthorityLookup::Reservation { meaning_digest, .. }
                        if &ticket.reservation_meaning_digest != meaning_digest =>
                    {
                        return Err(self.conflict("run.original-identity"));
                    }
                    AuthorityLookup::Effect { effect_id, .. }
                        if &ticket.intent.attempt.effect_id != effect_id =>
                    {
                        return Err(self.conflict("run.original-identity"));
                    }
                    _ => {}
                }
                items.push(AtomicAuthorityItem::Admission(
                    AtomicAdmissionRecord::Reservation(Box::new(ticket)),
                ));
            }
            items.extend(self.terminal(&row)?);
        }
        if items.is_empty() {
            Ok(AtomicAuthorityObservation::Absent { revisions, stamp })
        } else {
            Ok(AtomicAuthorityObservation::Found {
                revisions,
                items,
                stamp,
                next_cursor,
            })
        }
    }
}
