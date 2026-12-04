//! Original bounded deletion: complete proposal scan, immutable request intent,
//! transactional tombstone fencing, checked native removal and journaled result.
use crate::{
    admission::ArtifactAdmission,
    artifacts::LocalArtifacts,
    bridge,
    catalog::{self, CatalogChanges},
    diagnostics::StoreDiagnostics,
    objects::{ObjectRemovalStatus, PreparedObjectRemoval},
    retention::{RetentionAssessment, RetentionBlocker, RetentionLimits, RetentionSnapshot},
};
use migra_app::storage::StoreOperationObservation;
use migra_app::{foundation::*, storage::*};
use migra_catalog::CatalogView;
use migra_contracts::{self as wire, codec, storage::*, storage_codec};
use migra_core as core;
use migra_platform::{FsMutation, NativeDurability};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

const APPLY_DOMAIN: &str = "migra/prune-apply/1/jcs-rfc8785-v1";
pub struct LocalPrune<V, E: StoreDiagnostics, A> {
    artifacts: Arc<LocalArtifacts<V, E, A>>,
    limits: RetentionLimits,
}
struct Materialization {
    subject: ResourceSubject,
    generation: wire::Revision,
    marker: wire::ArtifactRef,
    native_operation: core::OperationId,
    prepared: PreparedObjectRemoval,
}
fn candidate_digest(view: &CatalogViewKind, candidates: &[PruneCandidate]) -> Option<wire::Digest> {
    codec::canonical_json(
        "migra/prune-candidates/1/jcs-rfc8785-v1",
        &serde_json::json!({"view":view,"candidates":candidates}),
    )
    .ok()
    .map(|v| v.digest)
}
fn scope_digest(
    view: &CatalogViewKind,
    generation: &wire::Revision,
    candidates: &[PruneCandidate],
) -> Option<wire::Digest> {
    codec::canonical_json(
        "migra/prune-scope/1/jcs-rfc8785-v1",
        &serde_json::json!({"view":view,"generation":generation,"candidates":candidates}),
    )
    .ok()
    .map(|v| v.digest)
}
fn subject_digest(subject: &ResourceSubject) -> wire::Digest {
    storage_codec::resource_identity(subject)
        .expect("admitted resource identity")
        .digest
}
fn tombstone_id(prune: &wire::OpaqueId, subject: &ResourceSubject) -> wire::OpaqueId {
    let digest = codec::canonical_json(
        "migra/prune-tombstone/1/jcs-rfc8785-v1",
        &serde_json::json!({"prune":prune,"subject":subject}),
    )
    .expect("admitted prune identity")
    .digest;
    wire::OpaqueId(format!("prune:{}", &digest.0[7..]))
}
fn child(
    operation: &core::OperationId,
    subject: &ResourceSubject,
    phase: &str,
) -> core::OperationId {
    bridge::child(
        operation,
        &format!("prune:{phase}:{}", subject_digest(subject).0),
    )
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static, A: ArtifactAdmission>
    LocalPrune<V, E, A>
{
    pub fn new(artifacts: Arc<LocalArtifacts<V, E, A>>, limits: RetentionLimits) -> Self {
        Self { artifacts, limits }
    }
    fn owner(&self) -> &crate::coordinator::StoreCoordinator<V, E> {
        &self.artifacts.blobs.coordinator
    }
    fn invalid(
        &self,
        code: CatalogErrorCode,
        message: &str,
        operation: Option<core::OperationId>,
        call: &CallContext,
    ) -> PortError {
        self.owner().invalid(code, message, operation, call)
    }
    fn document(
        &self,
        operation: &core::OperationId,
        call: &CallContext,
    ) -> Result<Option<StorageRequestDocument>, PortError> {
        match self
            .owner()
            .lookup(bridge::child(operation, "intent"), call)?
        {
            CatalogOperationObservation::NotRecorded {} => Ok(None),
            CatalogOperationObservation::Committed { commit, .. } => {
                match commit.store_result.map(|result| *result) {
                    Some(StoreOperationResult::RequestReserved { request }) => Ok(Some(*request)),
                    _ => Err(self.invalid(
                        CatalogErrorCode::Corrupt,
                        "The original prune intent has the wrong record type.",
                        Some(operation.clone()),
                        call,
                    )),
                }
            }
            _ => Err(self.invalid(
                CatalogErrorCode::StorageUnavailable,
                "The original prune intent requires reconciliation.",
                Some(operation.clone()),
                call,
            )),
        }
    }
    fn scan(
        &self,
        candidates: Vec<PruneCandidate>,
        call: &CallContext,
    ) -> Result<RetentionAssessment, PortError> {
        RetentionSnapshot::scan(&self.owner().catalog, self.limits, call)
            .and_then(|snapshot| snapshot.assess(candidates))
            .map_err(|e| self.owner().error(e, None, call))
    }
    fn issuance(
        &self,
        operation: &core::OperationId,
        call: &CallContext,
    ) -> Result<Option<(wire::ArtifactRef, wire::Revision)>, PortError> {
        match self
            .owner()
            .lookup(bridge::child(operation, "proposal"), call)?
        {
            CatalogOperationObservation::NotRecorded {} => Ok(None),
            CatalogOperationObservation::Committed { commit, .. }
                if commit.changed.is_empty()
                    && commit.observed.is_empty()
                    && commit.store_result.is_none()
                    && commit.result_ref.is_some() =>
            {
                let CatalogCommit {
                    result_ref,
                    generation,
                    ..
                } = *commit;
                Ok(result_ref.map(|evidence| (evidence, generation)))
            }
            _ => Err(self.invalid(
                CatalogErrorCode::Corrupt,
                "The issued cleanup proposal could not be restored.",
                Some(operation.clone()),
                call,
            )),
        }
    }

    async fn issued_inner(
        &self,
        operation: core::OperationId,
        call: CallContext,
    ) -> Result<Option<PruneProposal>, PortError> {
        let Some((evidence, generation)) = self.issuance(&operation, &call)? else {
            return Ok(None);
        };
        let invalid = || {
            self.invalid(
                CatalogErrorCode::Corrupt,
                "The exact issued cleanup evidence could not be restored.",
                Some(operation.clone()),
                &call,
            )
        };
        let Some(StorageRequestDocument::PruneEvidence {
            operation_id,
            candidates,
            document,
        }) = self.document(&operation, &call)?
        else {
            return Err(invalid());
        };
        if operation_id.0 != operation.as_str() {
            return Err(invalid());
        }
        let observed = self
            .artifacts
            .read_evidence(
                wire::raw_core::artifact(&evidence).map_err(|_| invalid())?,
                call.clone(),
            )
            .await?;
        if observed != document {
            return Err(invalid());
        }
        let view = self.owner().catalog.scope();
        let scope_digest = scope_digest(view, &generation, &candidates).ok_or_else(invalid)?;
        Ok(Some(PruneProposal {
            id: operation_id,
            catalog_generation: generation,
            candidates,
            retention_evidence: vec![evidence],
            scope_digest,
        }))
    }
    fn blocked(
        &self,
        assessment: RetentionAssessment,
        evidence_refs: Vec<wire::ArtifactRef>,
        call: &CallContext,
    ) -> Result<PruneDecision, PortError> {
        let mut pins = BTreeSet::new();
        for item in &assessment.candidates {
            for blocker in &item.blockers {
                if let RetentionBlocker::Pin { id } = blocker {
                    pins.insert(id.clone());
                }
            }
        }
        let error = self.invalid(
            CatalogErrorCode::Conflict,
            "The requested cleanup is blocked by retained, changed or unavailable resources.",
            None,
            call,
        );
        let published = self.owner().diagnostics.export(&error, call)?;
        Ok(PruneDecision::Blocked {
            pins: pins.into_iter().collect(),
            evidence_refs,
            diagnostics: published.diagnostics,
        })
    }
    async fn prepare_inner(&self, request: PrunePrepare) -> Result<PruneDecision, PortError> {
        if request.candidates.is_empty() {
            return Err(self.invalid(
                CatalogErrorCode::Invalid,
                "Cleanup preparation requires at least one candidate.",
                Some(request.operation_id),
                &request.ctx,
            ));
        }
        if request.candidates.len() as u64 > self.limits.max_records {
            return Err(self.invalid(
                CatalogErrorCode::BudgetExceeded,
                "Cleanup preparation requires a positive bounded candidate scope.",
                Some(request.operation_id),
                &request.ctx,
            ));
        }
        let _operation_guard = self
            .artifacts
            .blobs
            .bytes
            .lock_operation(&request.operation_id, &request.ctx)?;
        if let Some(proposal) = self
            .issued_inner(request.operation_id.clone(), request.ctx.clone())
            .await?
        {
            if proposal.candidates != request.candidates {
                return Err(self.invalid(
                    CatalogErrorCode::Conflict,
                    "This cleanup preparation identity already has different meaning.",
                    Some(request.operation_id),
                    &request.ctx,
                ));
            }
            return Ok(PruneDecision::Eligible { proposal });
        }
        let digest = candidate_digest(self.owner().catalog.scope(), &request.candidates)
            .ok_or_else(|| {
                self.invalid(
                    CatalogErrorCode::Invalid,
                    "The prune candidate scope is invalid.",
                    Some(request.operation_id.clone()),
                    &request.ctx,
                )
            })?;
        let document = match self.document(&request.operation_id, &request.ctx)? {
            Some(StorageRequestDocument::PruneEvidence {
                operation_id,
                candidates,
                document,
            }) if operation_id.0 == request.operation_id.as_str()
                && candidates == request.candidates =>
            {
                document
            }
            Some(_) => {
                return Err(self.invalid(
                    CatalogErrorCode::Conflict,
                    "This cleanup preparation identity already has different meaning.",
                    Some(request.operation_id),
                    &request.ctx,
                ));
            }
            None => {
                let assessment = self.scan(request.candidates.clone(), &request.ctx)?;
                if assessment
                    .candidates
                    .iter()
                    .any(|item| !item.blockers.is_empty())
                {
                    return self.blocked(assessment, vec![], &request.ctx);
                }
                let document = StorageEvidence {
                    kind: StorageEvidenceKind::StorageEvidence,
                    format_version: 1,
                    observation: StorageEvidenceObservation::Retention {
                        view: self.owner().catalog.scope().clone(),
                        observed_generation: assessment.generation,
                        candidate_digest: digest.clone(),
                        candidate_count: wire::UInt64Decimal(request.candidates.len().to_string()),
                        observed_scope_digest: assessment.scope_digest,
                    },
                };
                self.owner().reserve_document(
                    &request.operation_id,
                    digest.clone(),
                    StorageRequestDocument::PruneEvidence {
                        operation_id: wire::OpaqueId(request.operation_id.as_str().into()),
                        candidates: request.candidates.clone(),
                        document: document.clone(),
                    },
                    &request.ctx,
                )?;
                document
            }
        };
        let evidence = match self
            .artifacts
            .publish_evidence(request.operation_id.clone(), document, request.ctx.clone())
            .await
        {
            MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
                bridge::artifact(&value)
            }
            MutationOutcome::Rejected { error } => return Err(error),
            MutationOutcome::Unknown { operation_id, .. } => {
                return Err(self.invalid(
                    CatalogErrorCode::StorageUnavailable,
                    "The original cleanup evidence publication requires reconciliation.",
                    Some(operation_id),
                    &request.ctx,
                ));
            }
        };
        // Publishing the observation changed the catalog. Never hand out its old
        // generation as a still-current deletion proposal.
        let assessment = self.scan(request.candidates.clone(), &request.ctx)?;
        if assessment
            .candidates
            .iter()
            .any(|item| !item.blockers.is_empty())
        {
            return self.blocked(assessment, vec![evidence], &request.ctx);
        }
        // Only the first generation actually issued for this preparation can
        // be applied. A caller can recompute the public scope digest and a
        // retry can observe a later generation, so neither proves issuance.
        let generation = match self.owner().catalog.execute(
            bridge::child(&request.operation_id, "proposal"),
            CatalogChanges {
                request_digest: Some(digest),
                expected_generation: Some(assessment.generation),
                result_ref: Some(evidence.clone()),
                ..Default::default()
            },
            &request.ctx,
        ) {
            CatalogCommitOutcome::Committed { value, .. }
            | CatalogCommitOutcome::Unchanged { value, .. } => value.generation,
            CatalogCommitOutcome::Rejected { error } => {
                return Err(self
                    .owner()
                    .error(error, Some(request.operation_id), &request.ctx));
            }
            CatalogCommitOutcome::Unknown { .. } => {
                return Err(self.invalid(
                    CatalogErrorCode::StorageUnavailable,
                    "The original cleanup proposal requires reconciliation.",
                    Some(request.operation_id),
                    &request.ctx,
                ));
            }
        };
        let scope_digest = scope_digest(
            self.owner().catalog.scope(),
            &generation,
            &request.candidates,
        )
        .ok_or_else(|| {
            self.invalid(
                CatalogErrorCode::Invalid,
                "The issued cleanup scope cannot be encoded.",
                Some(request.operation_id.clone()),
                &request.ctx,
            )
        })?;
        Ok(PruneDecision::Eligible {
            proposal: PruneProposal {
                id: wire::OpaqueId(request.operation_id.as_str().into()),
                catalog_generation: generation,
                candidates: request.candidates,
                retention_evidence: vec![evidence],
                scope_digest,
            },
        })
    }
    async fn validate_proposal(
        &self,
        request: &PruneApply,
        original_apply: bool,
    ) -> Result<(), PortError> {
        let bad = || {
            self.invalid(
                CatalogErrorCode::Invalid,
                "The cleanup proposal does not match its original scope and retained observation.",
                Some(request.operation_id.clone()),
                &request.ctx,
            )
        };
        if request.proposal.candidates.is_empty()
            || request.proposal.candidates.len() as u64 > self.limits.max_records
            || request.expected.as_str() != request.proposal.catalog_generation.0
            || scope_digest(
                self.owner().catalog.scope(),
                &request.proposal.catalog_generation,
                &request.proposal.candidates,
            )
            .as_ref()
                != Some(&request.proposal.scope_digest)
            || request.proposal.retention_evidence.len() != 1
        {
            return Err(bad());
        }
        let mut unique = BTreeSet::new();
        for candidate in &request.proposal.candidates {
            if !unique.insert(subject_digest(&candidate.subject).0) {
                return Err(bad());
            }
        }
        let original: core::OperationId =
            wire::raw_core::identity(&request.proposal.id).map_err(|_| bad())?;
        let Some(StorageRequestDocument::PruneEvidence {
            operation_id,
            candidates,
            document: frozen,
        }) = self.document(&original, &request.ctx)?
        else {
            return Err(bad());
        };
        if operation_id != request.proposal.id || candidates != request.proposal.candidates {
            return Err(bad());
        }
        if !original_apply
            && self.issuance(&original, &request.ctx)?.as_ref()
                != Some(&(
                    request.proposal.retention_evidence[0].clone(),
                    request.proposal.catalog_generation.clone(),
                ))
        {
            return Err(self.invalid(
                CatalogErrorCode::Conflict,
                "The cleanup proposal differs from its issued catalog generation.",
                Some(request.operation_id.clone()),
                &request.ctx,
            ));
        }
        let reference =
            wire::raw_core::artifact(&request.proposal.retention_evidence[0]).map_err(|_| bad())?;
        let evidence = self
            .artifacts
            .read_evidence(reference, request.ctx.clone())
            .await?;
        if evidence != frozen {
            return Err(bad());
        }
        match evidence.observation {
            StorageEvidenceObservation::Retention {
                view,
                candidate_digest: observed,
                candidate_count,
                ..
            } if &view == self.owner().catalog.scope()
                && candidate_digest(&view, &candidates).as_ref() == Some(&observed)
                && candidate_count.0 == candidates.len().to_string() =>
            {
                Ok(())
            }
            _ => Err(bad()),
        }
    }
    fn tombstone(
        &self,
        prune: &wire::OpaqueId,
        subject: &ResourceSubject,
        call: &CallContext,
    ) -> Result<Option<TombstoneRecord>, PortError> {
        let id = tombstone_id(prune, subject);
        let Some(row) = self
            .owner()
            .read(CatalogKey::Tombstone { id: id.clone() }, call)?
        else {
            return Ok(None);
        };
        match row.body {
            CatalogBody::Tombstone { value }
                if value.id == id
                    && &value.prune_id == prune
                    && &value.subject == subject
                    && value.revision == row.revision =>
            {
                Ok(Some(value))
            }
            _ => Err(self.invalid(
                CatalogErrorCode::Corrupt,
                "The cleanup tombstone differs from its original identity.",
                None,
                call,
            )),
        }
    }
    fn materialization(
        &self,
        candidate: &PruneCandidate,
        operation: &core::OperationId,
        call: &CallContext,
    ) -> Result<Materialization, PortError> {
        let row = self
            .owner()
            .read(
                CatalogKey::Resource {
                    subject: candidate.subject.clone(),
                },
                call,
            )?
            .ok_or_else(|| {
                self.invalid(
                    CatalogErrorCode::Missing,
                    "The original cleanup resource is missing.",
                    Some(operation.clone()),
                    call,
                )
            })?;
        let CatalogBody::Resource { value } = row.body else {
            return Err(self.invalid(
                CatalogErrorCode::Corrupt,
                "The cleanup resource has the wrong record type.",
                Some(operation.clone()),
                call,
            ));
        };
        if value.subject != candidate.subject
            || value.revision != row.revision
            || value.revision != candidate.expected_resource_revision
            || !matches!(value.state, ResourceState::Available {})
        {
            return Err(self.invalid(
                CatalogErrorCode::Conflict,
                "The original cleanup materialization changed or is unavailable.",
                Some(operation.clone()),
                call,
            ));
        }
        if !matches!(
            value.subject,
            ResourceSubject::Blob { .. } | ResourceSubject::Artifact { .. }
        ) {
            return Err(self.invalid(
                CatalogErrorCode::UnsupportedProfile,
                "This physical cleanup provider requires an ordinary blob or artifact resource.",
                Some(operation.clone()),
                call,
            ));
        }
        let markers: Vec<_> = value
            .materialization_evidence
            .iter()
            .filter(|r| r.kind == "migra.materialization_marker")
            .collect();
        if markers.len() != 1 {
            return Err(self.invalid(
                CatalogErrorCode::Corrupt,
                "The cleanup resource lacks one unambiguous original marker.",
                Some(operation.clone()),
                call,
            ));
        }
        let marker = markers[0].clone();
        let native_operation = child(operation, &candidate.subject, "native");
        let prepared = self.artifacts.blobs.bytes.prepare_remove(
            candidate.subject.clone(),
            value.materialization_generation.clone(),
            marker.clone(),
            native_operation.clone(),
            call.clone(),
        )?;
        Ok(Materialization {
            subject: candidate.subject.clone(),
            generation: value.materialization_generation,
            marker,
            native_operation,
            prepared,
        })
    }
    async fn remove_one(
        &self,
        original: &core::OperationId,
        tombstone: TombstoneRecord,
        materialization: Materialization,
        call: &CallContext,
    ) -> bool {
        let completed = materialization.prepared.remove();
        let observation = match completed.status() {
            ObjectRemovalStatus::Missing {
                durability: NativeDurability::Confirmed { profile_id },
            } => String::from_utf8(profile_id.clone()).ok().map(|profile| {
                RemovalObservation::Missing {
                    fs_profile: wire::OpaqueId(profile),
                }
            }),
            ObjectRemovalStatus::Completed {
                outcome:
                    FsMutation::Applied {
                        durability: NativeDurability::Confirmed { profile_id },
                        ..
                    },
            } => String::from_utf8(profile_id.clone()).ok().map(|profile| {
                RemovalObservation::Deleted {
                    fs_profile: wire::OpaqueId(profile),
                }
            }),
            ObjectRemovalStatus::Completed {
                outcome: FsMutation::Unknown { .. },
            } => Some(RemovalObservation::Unknown {}),
            _ => None,
        };
        let Some(observation) = observation else {
            return false;
        };
        let label = match observation {
            RemovalObservation::Deleted { .. } => "deleted",
            RemovalObservation::Missing { .. } => "missing",
            RemovalObservation::Unknown {} => "unknown",
        };
        let evidence_operation = child(
            original,
            &materialization.subject,
            &format!("observation:{label}:{}", tombstone.revision.0),
        );
        let evidence = StorageEvidence {
            kind: StorageEvidenceKind::StorageEvidence,
            format_version: 1,
            observation: StorageEvidenceObservation::Removal {
                subject_digest: subject_digest(&materialization.subject),
                materialization_generation: materialization.generation,
                operation_id: wire::OpaqueId(materialization.native_operation.as_str().into()),
                marker_digest: materialization.marker.digest,
                observation: observation.clone(),
            },
        };
        let reference = match self
            .artifacts
            .publish_evidence(evidence_operation.clone(), evidence, call.clone())
            .await
        {
            MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
                bridge::artifact(&value)
            }
            _ => return false,
        };
        let next = match observation {
            RemovalObservation::Deleted { .. } => TombstoneState::Deleted {
                evidence: vec![reference],
            },
            RemovalObservation::Missing { .. } => TombstoneState::Missing {
                evidence: vec![reference],
            },
            RemovalObservation::Unknown {} => TombstoneState::DeleteUnknown {
                evidence: vec![reference],
            },
        };
        let outcome = self.owner().catalog.execute(
            bridge::child(&evidence_operation, "resolve"),
            CatalogChanges {
                tombstones: vec![TombstoneCommand::Resolve {
                    id: tombstone.id,
                    expected: tombstone.revision,
                    next: next.clone(),
                }],
                ..Default::default()
            },
            call,
        );
        let settled = matches!(
            outcome,
            CatalogCommitOutcome::Committed { .. } | CatalogCommitOutcome::Unchanged { .. }
        ) && matches!(
            next,
            TombstoneState::Deleted { .. } | TombstoneState::Missing { .. }
        );
        // Native completion and its writer guard stay alive until catalog ack.
        drop(completed);
        settled
    }
    async fn apply_inner(&self, request: PruneApply) -> MutationOutcome<PruneResult> {
        let meaning = match codec::canonical_json(
            APPLY_DOMAIN,
            &serde_json::json!({
                "view":self.owner().catalog.scope(),"proposal":request.proposal,"expected":request.expected.as_str()
            }),
        ) {
            Ok(v) => v.digest,
            Err(_) => {
                return MutationOutcome::Rejected {
                    error: self.invalid(
                        CatalogErrorCode::Invalid,
                        "The cleanup request cannot be encoded.",
                        Some(request.operation_id),
                        &request.ctx,
                    ),
                };
            }
        };
        let uncertain = || {
            self.owner()
                .unknown_with_domain(request.operation_id.clone(), &meaning, APPLY_DOMAIN)
        };
        let _operation_guard = match self
            .artifacts
            .blobs
            .bytes
            .lock_operation(&request.operation_id, &request.ctx)
        {
            Ok(v) => v,
            Err(_) => return uncertain(),
        };
        let intent = StorageRequestDocument::Prune {
            operation_id: wire::OpaqueId(request.operation_id.as_str().into()),
            proposal: request.proposal.clone(),
            expected_generation: wire::Revision(request.expected.as_str().into()),
        };
        let existing = match self.document(&request.operation_id, &request.ctx) {
            Ok(Some(original)) if original == intent => true,
            Ok(Some(_)) => {
                return MutationOutcome::Rejected {
                    error: self.invalid(
                        CatalogErrorCode::Conflict,
                        "This cleanup request identity already has different meaning.",
                        Some(request.operation_id),
                        &request.ctx,
                    ),
                };
            }
            Ok(None) => false,
            Err(_) => return uncertain(),
        };
        if existing {
            match self
                .owner()
                .resolve(request.operation_id.clone(), &request.ctx)
            {
                Ok(StoreOperationObservation::Committed {
                    result: StoreOperationResult::PruneApplied { result },
                    revision,
                }) => {
                    return MutationOutcome::Unchanged {
                        value: result,
                        revision,
                    };
                }
                Ok(StoreOperationObservation::NotRecorded) => {}
                _ => return uncertain(),
            }
        }
        if let Err(error) = self.validate_proposal(&request, existing).await {
            return if existing {
                uncertain()
            } else {
                MutationOutcome::Rejected { error }
            };
        }
        let mut prepared = BTreeMap::new();
        for candidate in &request.proposal.candidates {
            if existing {
                match self.tombstone(&request.proposal.id, &candidate.subject, &request.ctx) {
                    Ok(Some(t))
                        if matches!(
                            t.state,
                            TombstoneState::Deleted { .. } | TombstoneState::Missing { .. }
                        ) =>
                    {
                        continue;
                    }
                    Ok(Some(t))
                        if t.expected_resource_revision == candidate.expected_resource_revision => {
                    }
                    _ => return uncertain(),
                }
            }
            match self.materialization(candidate, &request.operation_id, &request.ctx) {
                Ok(v) => {
                    prepared.insert(subject_digest(&candidate.subject).0, v);
                }
                Err(error) if !existing => return MutationOutcome::Rejected { error },
                Err(_) => return uncertain(),
            }
        }
        if !existing {
            let tombstones = request
                .proposal
                .candidates
                .iter()
                .map(|candidate| TombstoneCommand::Prepare {
                    record: TombstonePrepare {
                        id: tombstone_id(&request.proposal.id, &candidate.subject),
                        prune_id: request.proposal.id.clone(),
                        subject: candidate.subject.clone(),
                        expected_resource_revision: candidate.expected_resource_revision.clone(),
                        retention_evidence: request.proposal.retention_evidence.clone(),
                    },
                    expected_generation: request.proposal.catalog_generation.clone(),
                })
                .collect();
            match self.owner().catalog.execute(
                bridge::child(&request.operation_id, "intent"),
                CatalogChanges {
                    request_digest: Some(meaning.clone()),
                    expected_generation: Some(request.proposal.catalog_generation.clone()),
                    tombstones,
                    store_result: Some(CatalogResultTemplate::Fixed {
                        result: Box::new(StoreOperationResult::RequestReserved {
                            request: Box::new(intent),
                        }),
                    }),
                    ..Default::default()
                },
                &request.ctx,
            ) {
                CatalogCommitOutcome::Committed { .. } | CatalogCommitOutcome::Unchanged { .. } => {
                }
                CatalogCommitOutcome::Rejected { error } => {
                    return MutationOutcome::Rejected {
                        error: self
                            .owner()
                            .error(error, Some(request.operation_id), &request.ctx),
                    };
                }
                CatalogCommitOutcome::Unknown { .. } => return uncertain(),
            }
        }
        let mut complete = true;
        for candidate in &request.proposal.candidates {
            let Some(materialization) = prepared.remove(&subject_digest(&candidate.subject).0)
            else {
                continue;
            };
            let tombstone =
                match self.tombstone(&request.proposal.id, &candidate.subject, &request.ctx) {
                    Ok(Some(v)) => v,
                    _ => return uncertain(),
                };
            complete &= self
                .remove_one(
                    &request.operation_id,
                    tombstone,
                    materialization,
                    &request.ctx,
                )
                .await;
        }
        if !complete {
            return uncertain();
        }
        let result = match self.observe(&request.proposal.id, &request.ctx) {
            Ok(v) => v,
            Err(_) => return uncertain(),
        };
        if result.items.iter().any(|item| {
            !matches!(
                item,
                PruneItemResult::Deleted { .. } | PruneItemResult::Missing { .. }
            )
        }) {
            return uncertain();
        }
        let finalized = self.owner().run(
            request.operation_id.clone(),
            CatalogChanges {
                request_digest: Some(meaning.clone()),
                store_result: Some(CatalogResultTemplate::PruneApplied {
                    prune_id: request.proposal.id,
                    items: result.items,
                }),
                ..Default::default()
            },
            &request.ctx,
            |result| match result {
                StoreOperationResult::PruneApplied { result } => Some(result),
                _ => None,
            },
        );
        // The result journal itself need not modify a visible row. The
        // completed removal is still the first finalized effect.
        match finalized {
            MutationOutcome::Committed { value, revision }
            | MutationOutcome::Unchanged { value, revision } => {
                MutationOutcome::Committed { value, revision }
            }
            MutationOutcome::Rejected { .. } => uncertain(),
            unknown @ MutationOutcome::Unknown { .. } => unknown,
        }
    }
    fn observe(
        &self,
        prune: &wire::OpaqueId,
        call: &CallContext,
    ) -> Result<PruneResult, PortError> {
        let original: core::OperationId = wire::raw_core::identity(prune).map_err(|_| {
            self.invalid(
                CatalogErrorCode::Invalid,
                "Invalid cleanup identity.",
                None,
                call,
            )
        })?;
        let Some(StorageRequestDocument::PruneEvidence {
            operation_id,
            candidates,
            ..
        }) = self.document(&original, call)?
        else {
            return Err(self.invalid(
                CatalogErrorCode::Missing,
                "The original cleanup scope is not recorded.",
                None,
                call,
            ));
        };
        if operation_id != *prune || candidates.len() as u64 > self.limits.max_records {
            return Err(self.invalid(
                CatalogErrorCode::Corrupt,
                "The original cleanup scope is inconsistent or exceeds its bound.",
                None,
                call,
            ));
        }
        let keys = candidates
            .iter()
            .map(|c| CatalogKey::Tombstone {
                id: tombstone_id(prune, &c.subject),
            })
            .collect();
        let snapshot = self
            .owner()
            .catalog
            .read(
                keys,
                None,
                catalog::context(catalog::read_identity(call), call),
            )
            .map_err(|e| self.owner().error(e, None, call))?;
        let mut records = BTreeMap::new();
        for row in snapshot.records {
            let key = serde_json::to_vec(&row.key).expect("typed key");
            if records.insert(key, row).is_some() {
                return Err(self.invalid(
                    CatalogErrorCode::Corrupt,
                    "Cleanup observation repeated a catalog record.",
                    None,
                    call,
                ));
            }
        }
        let mut items = Vec::new();
        for candidate in candidates {
            let id = tombstone_id(prune, &candidate.subject);
            let key =
                serde_json::to_vec(&CatalogKey::Tombstone { id: id.clone() }).expect("typed key");
            let Some(row) = records.remove(&key) else {
                let error = self.invalid(
                    CatalogErrorCode::Missing,
                    "This cleanup item has no recorded deletion intent.",
                    None,
                    call,
                );
                items.push(PruneItemResult::Retained {
                    subject: candidate.subject,
                    diagnostics: self.owner().diagnostics.export(&error, call)?.diagnostics,
                });
                continue;
            };
            let CatalogBody::Tombstone { value } = row.body else {
                return Err(self.invalid(
                    CatalogErrorCode::Corrupt,
                    "Invalid cleanup tombstone body.",
                    None,
                    call,
                ));
            };
            if value.id != id
                || value.prune_id != *prune
                || value.subject != candidate.subject
                || value.revision != row.revision
                || value.expected_resource_revision != candidate.expected_resource_revision
            {
                return Err(self.invalid(
                    CatalogErrorCode::Corrupt,
                    "The cleanup observation belongs to another original item.",
                    None,
                    call,
                ));
            }
            items.push(match value.state {
                TombstoneState::Deleted { evidence } => PruneItemResult::Deleted {
                    subject: candidate.subject,
                    evidence,
                },
                TombstoneState::Missing { evidence } => PruneItemResult::Missing {
                    subject: candidate.subject,
                    evidence,
                },
                TombstoneState::DeleteUnknown { evidence } => PruneItemResult::Unknown {
                    subject: candidate.subject,
                    tombstone_id: id,
                    evidence,
                },
                TombstoneState::Prepared {} => PruneItemResult::Unknown {
                    subject: candidate.subject,
                    tombstone_id: id,
                    evidence: vec![],
                },
            });
        }
        if !records.is_empty() {
            return Err(self.invalid(
                CatalogErrorCode::Corrupt,
                "Cleanup observation returned foreign items.",
                None,
                call,
            ));
        }
        Ok(PruneResult {
            prune_id: prune.clone(),
            items,
            catalog_revision: snapshot.generation,
        })
    }
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static, A: ArtifactAdmission> PrunePort
    for LocalPrune<V, E, A>
{
    fn prepare(&self, request: PrunePrepare) -> PortFuture<'_, Result<PruneDecision, PortError>> {
        Box::pin(self.prepare_inner(request))
    }
    fn issued(
        &self,
        preparation: core::OperationId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<Option<PruneProposal>, PortError>> {
        Box::pin(self.issued_inner(preparation, ctx))
    }
    fn apply(&self, request: PruneApply) -> PortFuture<'_, MutationOutcome<PruneResult>> {
        Box::pin(self.apply_inner(request))
    }
    fn reconcile(
        &self,
        prune_id: core::PruneId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<PruneResult, PortError>> {
        Box::pin(async move { self.observe(&wire::OpaqueId(prune_id.as_str().into()), &ctx) })
    }
}
