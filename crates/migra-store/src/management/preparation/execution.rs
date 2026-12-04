//! Publication, live project retention and one final business/request batch.
//! Every submitted outcome remains in the report, including a stopped workflow.
use super::*;
use crate::bridge;
use migra_app::{
    foundation::MutationOutcome,
    management::{
        commit::{ManagementCommit, ManagementCommitFailure, ManagementCommitOutcome},
        publication::{FrozenRecord, RecordPublicationOutcome, RecordPublicationPlan},
    },
    storage::{PinAcquireRequest, PinTransitionRequest, StoreOperationObservation},
};
use w::{
    management_result::{
        ManagementRecordKey, ManagementResourceSnapshot, ManagementResultCommand,
        ManagementRevisionSource,
    },
    protocol::ProtocolCodec,
};

pub enum ManagementExecution {
    Unprepared(PreparationObservation),
    Started(Box<ManagementExecutionReport>),
}
pub struct ManagementExecutionReport {
    pub prepared: FrozenManagementPreparation,
    pub publications: Vec<RecordPublicationOutcome>,
    pub acquisition: Option<MutationOutcome<PinRecord>>,
    pub activation: Option<MutationOutcome<PinRecord>>,
    pub observed_pin: Option<Result<Option<PinRecord>, PortError>>,
    pub commit: Option<Result<ManagementCommitOutcome, ManagementCommitFailure>>,
    pub stop: Option<ManagementExecutionStop>,
}
pub enum ManagementExecutionStop {
    Authority(PreparationFailure),
    Publication { index: usize },
    PublicationObservation { index: usize, error: PortError },
    Acquisition,
    PinObservation,
    Activation,
    Commit,
}
pub enum ManagementOutputFailure {
    Codec(CodecError),
    InconsistentOutcome,
}
impl ManagementExecutionReport {
    /// Project only the authenticated original batch and frozen completion;
    /// current mutable rows never supply output for a completed request.
    pub fn output<F: Fn(CodecFailure) -> CodecError>(
        &self,
        codec: &ManagementResultCodec<'_, F>,
        expected: ExpectedManagementResult<'_>,
    ) -> Result<Option<w::cli::CommandData>, ManagementOutputFailure> {
        let (batch, replayed) = match self.commit.as_ref() {
            Some(Ok(ManagementCommitOutcome::Submitted(MutationOutcome::Committed {
                value,
                revision,
            }))) if value.revision.0 == revision.as_str() => (value, false),
            Some(Ok(ManagementCommitOutcome::Submitted(MutationOutcome::Unchanged {
                value,
                revision,
            }))) if value.revision.0 == revision.as_str() => (value, true),
            Some(Ok(ManagementCommitOutcome::Original(original))) => match original.as_ref() {
                StoreOperationObservation::Committed {
                    result: StoreOperationResult::ProjectBatchWritten { batch },
                    revision,
                } if batch.revision.0 == revision.as_str() => (batch, true),
                StoreOperationObservation::Committed { .. } => {
                    return Err(ManagementOutputFailure::InconsistentOutcome);
                }
                _ => return Ok(None),
            },
            Some(Ok(ManagementCommitOutcome::Submitted(
                MutationOutcome::Committed { .. } | MutationOutcome::Unchanged { .. },
            ))) => {
                return Err(ManagementOutputFailure::InconsistentOutcome);
            }
            _ => return Ok(None),
        };
        codec
            .bind(
                self.prepared.result(),
                expected,
                self.prepared.completion().record(),
                batch,
                replayed,
            )
            .map(Some)
            .map_err(ManagementOutputFailure::Codec)
    }
}
struct Publication<'a> {
    record: &'a dyn FrozenRecord,
    closure: StoredClosure,
    upload: c::OperationId,
    publish: c::OperationId,
}
fn publication_confirmed(outcome: &RecordPublicationOutcome, expected: &Publication<'_>) -> bool {
    let check = |value: &ArtifactPublication, revision: &c::Revision| {
        value.artifact == *expected.record.artifact()
            && value.closure == expected.closure
            && value.catalog_revision.0 == revision.as_str()
    };
    match outcome {
        RecordPublicationOutcome::Original(StoreOperationObservation::Committed {
            result: StoreOperationResult::ArtifactPublished { publication },
            revision,
        }) => check(publication, revision),
        RecordPublicationOutcome::ArtifactSubmitted {
            original:
                MutationOutcome::Committed { value, revision }
                | MutationOutcome::Unchanged { value, revision },
            ..
        } => check(value, revision),
        _ => false,
    }
}
fn limit(call: &CallContext, name: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(key, _)| key.as_str() == name)
        .map_or(0, |(_, value)| *value)
}
fn publication<'a>(
    parent: &c::OperationId,
    record: &'a dyn FrozenRecord,
    references: &[ResourceSubject],
    call: &CallContext,
) -> Result<Publication<'a>, CodecFailure> {
    if references.len() as u64 > limit(call, "store.entries").min(4096) {
        return Err(w::commands::CodecErrorCode::ResourceLimit.into());
    }
    let mut closure = StoredClosure {
        root: record.artifact().clone(),
        artifacts: vec![],
        blobs: vec![w::BlobRef {
            digest: w::codec::sha256(record.bytes()),
            byte_length: w::UInt64Decimal(record.bytes().len().to_string()),
        }],
        runtimes: vec![],
        protected_dependencies: vec![],
        digest: w::codec::sha256(b""),
    };
    for reference in references {
        match reference {
            ResourceSubject::Artifact { artifact } => {
                if !closure.artifacts.contains(artifact) {
                    closure.artifacts.push(artifact.clone());
                }
            }
            ResourceSubject::Blob { blob } => {
                if !closure.blobs.contains(blob) {
                    closure.blobs.push(blob.clone());
                }
            }
            ResourceSubject::RuntimeBytes { requirement } => {
                if !closure.runtimes.contains(requirement) {
                    closure.runtimes.push(requirement.clone());
                }
            }
            ResourceSubject::Runtime { .. } | ResourceSubject::Closure { .. } => {
                return Err(w::commands::CodecErrorCode::UnsupportedContract.into());
            }
        }
    }
    let closure = w::storage_codec::seal_stored_closure(closure)
        .map_err(|cause| CodecFailure::from(cause.code))?;
    // Full artifact identity and original phase form stable operation IDs. No
    // newly allocated identity, current clock or filesystem path enters replay.
    let operation = |phase: &str| {
        let value = w::codec::canonical_json("migra/management-publication/1/jcs-rfc8785-v1", &serde_json::json!({"operation":parent.as_str(), "artifact":record.artifact(), "phase":phase})).map_err(|cause| CodecFailure::from(cause.code))?;
        w::raw_core::identity(&w::OpaqueId(format!("management:{}", &value.digest.0[7..])))
    };
    Ok(Publication {
        record,
        closure,
        upload: operation("upload")?,
        publish: operation("publish")?,
    })
}
fn live_pin(pin: &PinRecord, id: &c::PinId, owner: &PinOwner, subject: &ResourceSubject) -> bool {
    pin.id.0 == id.as_str()
        && pin.owner == *owner
        && pin.subject == *subject
        && w::raw_core::revision(&pin.revision).is_ok()
        && matches!(pin.state, PinState::Active { .. } | PinState::Held { .. })
}
impl<V: CatalogView + Send, E: StoreDiagnostics> ManagementPreparationJournal<V, E> {
    /// Always restores the actual confirmed first selection before publication.
    /// The caller supplies already opened ports for these exact native owners.
    pub async fn execute_prepared<F: Fn(CodecFailure) -> CodecError>(
        &self,
        context: &UseCaseContext,
        authorization: &dyn AuthorizationPort,
        expected: &ExpectedManagementResult<'_>,
        codec: &ManagementResultCodec<'_, F>,
        stores: &super::super::LocalManagementStore,
        limits: CodecLimits,
    ) -> Result<ManagementExecution, PreparationFailure> {
        use PreparationFailure as F;
        self.authorize(context, authorization, expected.command)
            .await?;
        if stores.project_id() != &self.project_id {
            return Err(F::WrongProject);
        }
        if stores.authority() != &self.project.authority {
            return Err(F::WrongAuthority);
        }
        let owner = stores.project_owner().cloned().ok_or(F::WrongAuthority)?;
        if !matches!(&owner, PinOwner::ProjectLock { project_id, .. } if project_id.0 == self.project_id.as_str())
        {
            return Err(F::WrongProject);
        }
        let observed = self.observe(expected, codec, limits.clone(), &context.call)?;
        let PreparationObservation::Prepared {
            original: prepared, ..
        } = observed
        else {
            return Ok(ManagementExecution::Unprepared(observed));
        };
        // Completed/rejected/unresolved original commits precede current
        // publication and retention. A replay must not create new effects or
        // fail merely because the original resources were later released.
        let commit_id = w::raw_core::identity(&prepared.result().record().commit_operation_id)
            .map_err(F::Scalar)?;
        let original_commit = stores
            .projects
            .resolve_operation(commit_id, context.call.clone())
            .await
            .map_err(F::Port)?;
        if !matches!(original_commit, StoreOperationObservation::NotRecorded) {
            let confirmed = matches!(
                &original_commit,
                StoreOperationObservation::Committed {
                    result: StoreOperationResult::ProjectBatchWritten { .. },
                    ..
                }
            );
            return Ok(ManagementExecution::Started(Box::new(
                ManagementExecutionReport {
                    prepared,
                    publications: vec![],
                    acquisition: None,
                    activation: None,
                    observed_pin: None,
                    commit: Some(Ok(ManagementCommitOutcome::Original(Box::new(
                        original_commit,
                    )))),
                    stop: if confirmed {
                        None
                    } else {
                        Some(ManagementExecutionStop::Commit)
                    },
                },
            )));
        }
        let artifact = prepared.completion().artifact().clone();
        let subject = ResourceSubject::Artifact {
            artifact: artifact.clone(),
        };
        let pin_id = bridge::child(expected.operation_id, "management-result-pin");
        let pin_id: c::PinId =
            w::raw_core::identity(&w::OpaqueId(pin_id.as_str().into())).map_err(F::Scalar)?;
        let result_evidence =
            w::raw_core::artifact(prepared.result().artifact()).map_err(F::Scalar)?;
        let completion_evidence = w::raw_core::artifact(&artifact).map_err(F::Scalar)?;
        let registry = codec.registry();
        let protocol = ProtocolCodec::new(registry);
        // Admit the complete bounded publication plan before any new upload.
        let mut plans = vec![];
        for (document, write) in prepared
            .documents()
            .iter()
            .zip(&prepared.result().record().writes)
        {
            plans.push(
                publication(
                    expected.operation_id,
                    document,
                    &write.references,
                    &context.call,
                )
                .map_err(F::Scalar)?,
            );
        }
        let references = protocol
            .artifact_references(
                prepared.result().artifact(),
                prepared.result().bytes(),
                limits.clone(),
            )
            .map_err(F::Codec)?;
        plans.push(
            publication(
                expected.operation_id,
                prepared.result(),
                &references,
                &context.call,
            )
            .map_err(F::Scalar)?,
        );
        plans.push(
            publication(
                expected.operation_id,
                prepared.completion(),
                prepared.completion().references(),
                &context.call,
            )
            .map_err(F::Scalar)?,
        );
        let mut remaining = limit(&context.call, "store.write_bytes");
        for plan in &plans {
            remaining = remaining
                .checked_sub(plan.record.bytes().len() as u64)
                .ok_or_else(|| F::Scalar(w::commands::CodecErrorCode::ResourceLimit.into()))?;
        }
        let mut publications = Vec::new();
        let mut stop = None;
        for (index, plan) in plans.iter().enumerate() {
            if let Err(cause) = self
                .authorize(context, authorization, expected.command)
                .await
            {
                stop = Some(ManagementExecutionStop::Authority(cause));
                break;
            }
            let expected_resource = match stores.publication_expected(&plan.closure, &context.call)
            {
                Ok(value) => value,
                Err(error) => {
                    stop = Some(ManagementExecutionStop::PublicationObservation { index, error });
                    break;
                }
            };
            let outcome = RecordPublicationPlan {
                upload_operation: plan.upload.clone(),
                publication_operation: plan.publish.clone(),
                record: plan.record,
                closure: plan.closure.clone(),
            }
            .execute_expected(stores.artifacts.as_ref(), &context.call, expected_resource)
            .await;
            let confirmed = publication_confirmed(&outcome, plan);
            publications.push(outcome);
            if !confirmed {
                stop = Some(ManagementExecutionStop::Publication { index });
                break;
            }
        }
        drop(plans);
        let mut report = ManagementExecutionReport {
            prepared,
            publications,
            acquisition: None,
            activation: None,
            observed_pin: None,
            commit: None,
            stop,
        };
        if report.stop.is_some() {
            return Ok(ManagementExecution::Started(Box::new(report)));
        }
        if let Err(cause) = self
            .authorize(context, authorization, expected.command)
            .await
        {
            report.stop = Some(ManagementExecutionStop::Authority(cause));
            return Ok(ManagementExecution::Started(Box::new(report)));
        }
        let acquisition = stores
            .pins
            .acquire(PinAcquireRequest {
                operation_id: bridge::child(expected.operation_id, "management-result-acquire"),
                pin_id: pin_id.clone(),
                subject: subject.clone(),
                owner: owner.clone(),
                expected: c::ExpectedRevision::Absent,
                evidence_refs: vec![result_evidence],
                ctx: context.call.clone(),
            })
            .await;
        let acquired = matches!(&acquisition, MutationOutcome::Committed { value, revision } | MutationOutcome::Unchanged { value, revision } if value.id.0 == pin_id.as_str() && value.owner == owner && value.subject == subject && value.revision.0 == revision.as_str());
        report.acquisition = Some(acquisition);
        if !acquired {
            report.stop = Some(ManagementExecutionStop::Acquisition);
            return Ok(ManagementExecution::Started(Box::new(report)));
        }
        let observed = stores.pins.read(pin_id.clone(), context.call.clone()).await;
        let pending = match &observed {
            Ok(Some(pin))
                if pin.id.0 == pin_id.as_str() && pin.owner == owner && pin.subject == subject =>
            {
                if live_pin(pin, &pin_id, &owner, &subject) {
                    None
                } else if matches!(&pin.state, PinState::Pending { operation_id } if operation_id.0 == bridge::child(expected.operation_id, "management-result-acquire").as_str())
                {
                    match w::raw_core::revision(&pin.revision) {
                        Ok(revision) => Some(revision),
                        Err(_) => {
                            report.stop = Some(ManagementExecutionStop::PinObservation);
                            None
                        }
                    }
                } else {
                    report.stop = Some(ManagementExecutionStop::PinObservation);
                    None
                }
            }
            _ => {
                report.stop = Some(ManagementExecutionStop::PinObservation);
                None
            }
        };
        report.observed_pin = Some(observed);
        if report.stop.is_some() {
            return Ok(ManagementExecution::Started(Box::new(report)));
        }
        if let Some(revision) = pending {
            if let Err(cause) = self
                .authorize(context, authorization, expected.command)
                .await
            {
                report.stop = Some(ManagementExecutionStop::Authority(cause));
                return Ok(ManagementExecution::Started(Box::new(report)));
            }
            let outcome = stores
                .pins
                .transition(PinTransitionRequest {
                    operation_id: bridge::child(
                        expected.operation_id,
                        "management-result-activate",
                    ),
                    pin_id: pin_id.clone(),
                    expected: revision,
                    next: PinState::Active {
                        binding_evidence: vec![artifact.clone()],
                    },
                    evidence_refs: vec![completion_evidence],
                    ctx: context.call.clone(),
                })
                .await;
            let active = matches!(&outcome, MutationOutcome::Committed { value, revision } | MutationOutcome::Unchanged { value, revision } if live_pin(value, &pin_id, &owner, &subject) && value.revision.0 == revision.as_str());
            report.activation = Some(outcome);
            if !active {
                report.stop = Some(ManagementExecutionStop::Activation);
                return Ok(ManagementExecution::Started(Box::new(report)));
            }
        }
        // The project provider rechecks current pin/resource rows under the
        // native runtime writer fence while committing all business rows and
        // the original request completion in one project transaction.
        let pins = vec![vec![pin_id]; report.prepared.result().record().writes.len() + 1];
        let plan = report.prepared.result().record();
        let expected_generation = if matches!(
            plan.command,
            ManagementResultCommand::TargetUpdate | ManagementResultCommand::TargetRemove
        ) && !plan.writes.is_empty()
        {
            let ManagementRevisionSource::Written {
                key: ManagementRecordKey::Target { id },
            } = &plan.revision
            else {
                return Err(F::WrongProject);
            };
            let target = w::OpaqueId(id.0.clone());
            let scan_error = |code, message| {
                F::Port(self.project.invalid(
                    code,
                    message,
                    Some(expected.operation_id.clone()),
                    &context.call,
                ))
            };
            let retained_scopes = match &plan.resource {
                w::Nullable::Value(ManagementResourceSnapshot::Target {
                    scope_snapshots, ..
                }) => scope_snapshots
                    .iter()
                    .map(|scope| scope.id.clone())
                    .collect::<Vec<_>>(),
                _ => vec![],
            };
            let generation = migra_app::management::target_lifecycle::reference_safe_generation(
                stores.projects.as_ref(),
                stores.artifacts.as_ref(),
                registry,
                &self.project_id,
                &target,
                &retained_scopes,
                &context.call,
            )
            .await
            .map_err(|failure| match failure {
                migra_app::management::record_read::RecordReadFailure::Port(error) => {
                    F::Port(error)
                }
                migra_app::management::record_read::RecordReadFailure::BudgetExceeded => {
                    scan_error(
                        w::storage::CatalogErrorCode::BudgetExceeded,
                        "The target reference scan exceeded its budget.",
                    )
                }
                migra_app::management::record_read::RecordReadFailure::ObservationChanged => {
                    scan_error(
                        w::storage::CatalogErrorCode::Conflict,
                        "The project changed during target impact inspection.",
                    )
                }
                _ => scan_error(
                    w::storage::CatalogErrorCode::StorageUnavailable,
                    "The target reference scan could not be completed.",
                ),
            })?;
            Some(generation.ok_or_else(|| {
                scan_error(
                    w::storage::CatalogErrorCode::Conflict,
                    "An active environment binding still requires the target scope.",
                )
            })?)
        } else {
            None
        };
        let outcome = ManagementCommit {
            project: stores.projects.as_ref(),
            authorization,
            expected_generation,
        }
        .execute(
            context,
            codec,
            report.prepared.result(),
            ExpectedManagementResult {
                project_id: expected.project_id,
                request_id: expected.request_id,
                operation_id: expected.operation_id,
                meaning_digest: expected.meaning_digest,
                command: expected.command,
                input_closure: expected.input_closure,
            },
            report.prepared.completion(),
            pins,
        )
        .await;
        let committed = match &outcome {
            Ok(ManagementCommitOutcome::Submitted(
                MutationOutcome::Committed { .. } | MutationOutcome::Unchanged { .. },
            )) => true,
            Ok(ManagementCommitOutcome::Original(original)) => matches!(
                original.as_ref(),
                StoreOperationObservation::Committed {
                    result: StoreOperationResult::ProjectBatchWritten { .. },
                    ..
                }
            ),
            _ => false,
        };
        report.stop = if committed {
            None
        } else {
            Some(ManagementExecutionStop::Commit)
        };
        report.commit = Some(outcome);
        Ok(ManagementExecution::Started(Box::new(report)))
    }
}

#[cfg(test)]
mod tests;
