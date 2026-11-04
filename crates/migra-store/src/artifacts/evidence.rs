//! Fixed audit documents share ordinary artifact admission/publication. Their
//! observed identity hashes carry no retention edge to a deletion target.
use super::*;
use migra_app::storage::UploadChunk;

const DOMAIN: &str = "migra/storage_evidence/1/jcs-rfc8785-v1";
const MAX_BYTES: u64 = 65536;

impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static, A: ArtifactAdmission>
    LocalArtifacts<V, E, A>
{
    pub async fn publish_evidence(
        &self,
        operation: core::OperationId,
        document: StorageEvidence,
        call: CallContext,
    ) -> MutationOutcome<core::ArtifactRef> {
        let failed = |reason| MutationOutcome::Rejected {
            error: self
                .blobs
                .coordinator
                .diagnostics
                .issue(StoreDiagnosticRequest {
                    source: StoreFailureSource::Validation(reason),
                    scope: StoreDiagnosticScope::DescriptorAdmission,
                    phase: core::Phase::BeforeDispatch,
                    operation_id: Some(operation.clone()),
                    subject: None,
                    call: call.clone(),
                }),
        };
        // Every field is a bounded scalar, not a caller-controlled JSON tree.
        let scalar_bytes = match &document.observation {
            StorageEvidenceObservation::Retention {
                view,
                observed_generation,
                candidate_digest,
                candidate_count,
                observed_scope_digest,
            } => {
                let owner = match view {
                    CatalogViewKind::Runtime { owner } => &owner.0,
                    CatalogViewKind::Project { project_id } => &project_id.0,
                };
                [
                    owner.len(),
                    observed_generation.0.len(),
                    candidate_digest.0.len(),
                    candidate_count.0.len(),
                    observed_scope_digest.0.len(),
                ]
                .into_iter()
                .try_fold(0usize, usize::checked_add)
            }
            StorageEvidenceObservation::Removal {
                subject_digest,
                materialization_generation,
                operation_id,
                marker_digest,
                observation,
            } => {
                let profile = match observation {
                    RemovalObservation::Deleted { fs_profile }
                    | RemovalObservation::Missing { fs_profile } => fs_profile.0.len(),
                    RemovalObservation::Unknown {} => 0,
                };
                [
                    subject_digest.0.len(),
                    materialization_generation.0.len(),
                    operation_id.0.len(),
                    marker_digest.0.len(),
                    profile,
                ]
                .into_iter()
                .try_fold(0usize, usize::checked_add)
            }
        };
        if scalar_bytes.is_none_or(|n| n > 8192) {
            return failed(ObjectValidationError::BudgetExceeded);
        }
        let value = match serde_json::to_value(&document) {
            Ok(v) => v,
            Err(_) => return failed(ObjectValidationError::InvalidDescriptor),
        };
        let encoded = match codec::canonical_json(DOMAIN, &value) {
            Ok(v) => v,
            Err(_) => return failed(ObjectValidationError::InvalidDescriptor),
        };
        let limit = call
            .budget
            .limits
            .iter()
            .find(|(name, _)| name.as_str() == "store.artifact_bytes")
            .map(|(_, n)| *n)
            .unwrap_or(0)
            .min(MAX_BYTES);
        if encoded.bytes.len() as u64 > limit {
            return failed(ObjectValidationError::BudgetExceeded);
        }
        let reference = wire::ArtifactRef {
            kind: "migra.storage_evidence".into(),
            format_revision: 1,
            digest: encoded.digest,
            byte_length: wire::UInt64Decimal(encoded.bytes.len().to_string()),
        };
        let artifact = match wire::raw_core::artifact(&reference) {
            Ok(v) => v,
            Err(_) => return failed(ObjectValidationError::InvalidDescriptor),
        };
        let backing = wire::BlobRef {
            digest: codec::sha256(&encoded.bytes),
            byte_length: reference.byte_length.clone(),
        };
        let blob = match wire::raw_core::blob(&backing) {
            Ok(v) => v,
            Err(_) => return failed(ObjectValidationError::InvalidDescriptor),
        };
        let closed = match closure::seal(StoredClosure {
            root: reference.clone(),
            artifacts: vec![],
            blobs: vec![backing.clone()],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: codec::sha256(b""),
        }) {
            Ok(v) => v,
            Err(reason) => return failed(reason),
        };
        if let Err(error) = self
            .admission
            .verify(&artifact, &encoded.bytes, &closed, &call)
        {
            return MutationOutcome::Rejected { error };
        }
        let mut upload = match self
            .begin_blob(UploadBegin {
                operation_id: bridge::child(&operation, "evidence-bytes"),
                expected: blob.clone(),
                ctx: call.clone(),
            })
            .await
        {
            Ok(v) => v,
            Err(error) => return MutationOutcome::Rejected { error },
        };
        let mut offset = upload.progress().accepted_length;
        if offset > encoded.bytes.len() as u64 {
            return failed(ObjectValidationError::InvalidChunkRange);
        }
        while offset < encoded.bytes.len() as u64 {
            let chunk =
                &encoded.bytes[offset as usize..encoded.bytes.len().min(offset as usize + 4096)];
            match upload
                .append(UploadChunk {
                    offset,
                    bytes: chunk.to_vec(),
                })
                .await
            {
                Ok(progress)
                    if progress.accepted_length >= offset + chunk.len() as u64
                        && progress.accepted_length <= encoded.bytes.len() as u64 =>
                {
                    offset = progress.accepted_length;
                }
                Ok(_) => return failed(ObjectValidationError::InvalidChunkRange),
                Err(error) => return MutationOutcome::Rejected { error },
            }
        }
        match upload.finish().await {
            MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. }
                if value.blob == backing
                    && matches!(value.durability, DurableCommitEvidence::Confirmed { .. }) => {}
            MutationOutcome::Rejected { error } => return MutationOutcome::Rejected { error },
            MutationOutcome::Unknown {
                operation_id,
                evidence_refs,
                reconcile_key,
            } => {
                return MutationOutcome::Unknown {
                    operation_id,
                    evidence_refs,
                    reconcile_key,
                };
            }
            _ => return failed(ObjectValidationError::InvalidDescriptor),
        }
        let outcome = self
            .publish(ArtifactPublishRequest {
                operation_id: bridge::child(&operation, "evidence-artifact"),
                artifact: artifact.clone(),
                content: blob,
                closure: closed.clone(),
                expected: core::ExpectedRevision::Absent,
                ctx: call.clone(),
            })
            .await;
        match outcome {
            MutationOutcome::Committed { value, revision }
                if value.artifact == reference && value.closure == closed =>
            {
                MutationOutcome::Committed {
                    value: artifact,
                    revision,
                }
            }
            MutationOutcome::Unchanged { value, revision }
                if value.artifact == reference && value.closure == closed =>
            {
                MutationOutcome::Unchanged {
                    value: artifact,
                    revision,
                }
            }
            MutationOutcome::Rejected { error } => MutationOutcome::Rejected { error },
            MutationOutcome::Unknown {
                operation_id,
                evidence_refs,
                reconcile_key,
            } => MutationOutcome::Unknown {
                operation_id,
                evidence_refs,
                reconcile_key,
            },
            _ => failed(ObjectValidationError::InvalidDescriptor),
        }
    }

    pub async fn read_evidence(
        &self,
        reference: core::ArtifactRef,
        call: CallContext,
    ) -> Result<StorageEvidence, PortError> {
        let fail = |reason| {
            self.blobs
                .coordinator
                .diagnostics
                .issue(StoreDiagnosticRequest {
                    source: StoreFailureSource::Validation(reason),
                    scope: StoreDiagnosticScope::FixedBytes,
                    phase: core::Phase::Observation,
                    operation_id: None,
                    subject: Some(ResourceSubject::Artifact {
                        artifact: bridge::artifact(&reference),
                    }),
                    call: call.clone(),
                })
        };
        if reference.kind.as_str() != "migra.storage_evidence"
            || reference.format_revision.get() != 1
        {
            return Err(fail(ObjectValidationError::InvalidDescriptor));
        }
        let limit = call
            .budget
            .limits
            .iter()
            .find(|(name, _)| name.as_str() == "store.artifact_bytes")
            .map(|(_, n)| *n)
            .unwrap_or(0)
            .min(MAX_BYTES);
        if reference.byte_length > limit {
            return Err(fail(ObjectValidationError::BudgetExceeded));
        }
        let mut reader = self
            .open_artifact(ArtifactReadRequest {
                artifact: reference.clone(),
                ctx: call.clone(),
            })
            .await?;
        let mut bytes = Vec::new();
        loop {
            let chunk = reader
                .read(ReadRange {
                    offset: bytes.len() as u64,
                    max_bytes: 4096,
                })
                .await?;
            if chunk.offset != bytes.len() as u64
                || chunk.bytes.len() as u64
                    > reference.byte_length.saturating_sub(bytes.len() as u64)
                || (chunk.bytes.is_empty() && !chunk.end)
            {
                return Err(fail(ObjectValidationError::InvalidChunkRange));
            }
            bytes.extend_from_slice(&chunk.bytes);
            if chunk.end {
                break;
            }
        }
        reader.close().await?;
        let closed = closure::seal(StoredClosure {
            root: bridge::artifact(&reference),
            artifacts: vec![],
            blobs: vec![wire::BlobRef {
                digest: codec::sha256(&bytes),
                byte_length: wire::UInt64Decimal(bytes.len().to_string()),
            }],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: codec::sha256(b""),
        })
        .map_err(fail)?;
        self.admission.verify(&reference, &bytes, &closed, &call)?;
        serde_json::from_slice(&bytes).map_err(|_| fail(ObjectValidationError::InvalidDescriptor))
    }
}
