//! Complete project port composition over the existing retained catalog path.
use super::*;
use crate::admission::ContextualArtifactAdmission;
use migra_app::storage::{StoreOperationObservation, UploadChunk};
use migra_app::{project_requests::ProjectRequestCodec, storage::*};
use migra_core::{self as core, ScalarSemantics, StandardScalars};
use wire::{codec::CodecFailure, commands::CodecError, diagnostic_archive::DiagnosticArchive};

/// Project mutations require an exact pin owner as well as storage access.
pub enum ProjectPortAccess {
    ReadOnly,
    Write { owner: PinOwner },
}

pub struct LocalProjects<P, R, E, S, N, F, M> {
    records: ProjectRecords<P, R, E>,
    artifacts: Arc<S>,
    pins: Arc<N>,
    admission: Arc<ContextualArtifactAdmission<F, M>>,
    codec: ProjectRequestCodec,
    diagnostics: Arc<DiagnosticArchive>,
    owner: Option<PinOwner>,
    schema: core::SchemaRef,
}
fn confirmed<T, U>(outcome: MutationOutcome<T>) -> Result<T, MutationOutcome<U>> {
    match outcome {
        MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
            Ok(value)
        }
        MutationOutcome::Rejected { error } => Err(MutationOutcome::Rejected { error }),
        MutationOutcome::Unknown {
            operation_id,
            evidence_refs,
            reconcile_key,
        } => Err(MutationOutcome::Unknown {
            operation_id,
            evidence_refs,
            reconcile_key,
        }),
    }
}
impl<P, R, E, S, N, F, M> LocalProjects<P, R, E, S, N, F, M>
where
    P: CatalogView + Send,
    R: CatalogView + Send,
    E: StoreDiagnostics,
    S: ArtifactStorePort,
    N: RuntimePinPort,
    F: Fn(CodecFailure) -> CodecError + Send + Sync,
    M: Fn(CodecFailure, &core::ArtifactRef, &CallContext) -> PortError + Send + Sync,
{
    /// Read-only access refuses mutations before storage, artifact staging
    /// or pin acquisition, even over writable native owners.
    pub fn open(
        records: ProjectRecords<P, R, E>,
        resources: (Arc<S>, Arc<N>),
        admission: Arc<ContextualArtifactAdmission<F, M>>,
        codec: ProjectRequestCodec,
        diagnostics: Arc<DiagnosticArchive>,
        access: ProjectPortAccess,
        call: &CallContext,
    ) -> Result<Self, PortError> {
        let (artifacts, pins) = resources;
        let owner = match access {
            ProjectPortAccess::ReadOnly => None,
            ProjectPortAccess::Write { owner } => {
                if !matches!(&owner, PinOwner::ProjectLock { project_id, .. } if project_id.0 == records.project_id.as_str())
                {
                    return Err(records.invalid(
                        None,
                        call,
                        "Project request retention requires this project's lock owner.",
                    ));
                }
                Some(owner)
            }
        };
        let schema = admission
            .registry
            .contract(&wire::commands::ContractId {
                kind: "migra.project_request".into(),
                revision: 1,
            })
            .ok()
            .and_then(|schema| wire::raw_core::schema(schema).ok())
            .ok_or_else(|| {
                records.invalid(
                    None,
                    call,
                    "The fixed project request schema is unavailable.",
                )
            })?;
        Ok(Self {
            records,
            artifacts,
            pins,
            admission,
            codec,
            diagnostics,
            owner,
            schema,
        })
    }
    fn read_only_error(
        &self,
        operation: Option<core::OperationId>,
        call: &CallContext,
    ) -> PortError {
        self.records.project.invalid(
            CatalogErrorCode::Inaccessible,
            "The registered project reader does not permit mutation.",
            operation,
            call,
        )
    }
    fn decode(
        &self,
        document: &wire::domain::ProjectRequestRecord,
        revision: &wire::Revision,
        call: &CallContext,
    ) -> Result<ProjectRequestEntry, PortError> {
        let limit = |key: &str| {
            call.budget
                .limits
                .iter()
                .find(|(name, _)| name.as_str() == key)
                .map(|(_, v)| *v)
                .unwrap_or(0)
        };
        let mut budget = wire::raw_core::ValueBudget {
            nodes: limit("store.document_items").min(65536) as usize,
            max_depth: limit("store.document_depth").min(64) as usize,
            string_bytes: limit("store.artifact_bytes").min(16 * 1024 * 1024) as usize,
        };
        let invalid = || {
            self.records.project.invalid(CatalogErrorCode::Corrupt,
            "The retained request cannot be restored without changing its original meaning or diagnostics.", None, call)
        };
        let record = self
            .codec
            .decode(document, &mut budget, &mut |issued| {
                self.diagnostics.import(issued)
            })
            .map_err(|_| invalid())?;
        Ok(ProjectRequestEntry {
            record,
            revision: wire::raw_core::revision(revision).map_err(|_| invalid())?,
        })
    }
    async fn restore(
        &self,
        record: &ProjectRecord,
        call: &CallContext,
    ) -> Result<ProjectRequestEntry, PortError> {
        let value = self
            .records
            .artifact_value(&record.payload, self.artifacts.as_ref(), call)
            .await?;
        let document = serde_json::from_value(value).map_err(|_| {
            self.records.project.invalid(
                CatalogErrorCode::Corrupt,
                "The original request artifact has an invalid shape.",
                None,
                call,
            )
        })?;
        let entry = self.decode(&document, &record.revision, call)?;
        if !matches!(&record.key, ProjectRecordKey::RequestReceipt { id } if id.0 == entry.record.request_id.as_str())
        {
            return Err(self.records.project.invalid(
                CatalogErrorCode::Corrupt,
                "The original request artifact does not match its catalog key.",
                None,
                call,
            ));
        }
        Ok(entry)
    }
    async fn reserve(
        &self,
        request: ProjectRequestReserve,
    ) -> MutationOutcome<ProjectRequestEntry> {
        let call = request.ctx;
        let rejected = |error| MutationOutcome::Rejected { error };
        if let Err(error) = self.records.scope(&request.project_id, &call) {
            return rejected(error);
        }
        let operation = match &request.record.state {
            migra_app::planning::ProjectRequestState::Prepared { operation_id, .. } => {
                operation_id.clone()
            }
            _ => {
                return rejected(self.records.invalid(
                    None,
                    &call,
                    "Only a prepared request can reserve a new request identity.",
                ));
            }
        };
        let Some(owner) = &self.owner else {
            return rejected(self.read_only_error(Some(operation), &call));
        };
        let document = match self
            .codec
            .encode(&request.record, &|values| self.diagnostics.export(values))
        {
            Ok(document) => document,
            Err(_) => return rejected(self.records.invalid(
                Some(operation),
                &call,
                "The prepared request cannot preserve its fixed meaning or diagnostic provenance.",
            )),
        };
        match self
            .records
            .lookup_request_document(
                request.project_id.clone(),
                request.record.request_id.clone(),
                self.artifacts.as_ref(),
                call.clone(),
            )
            .await
        {
            Ok(Some((original, record))) => {
                if !requests::same_meaning(&original, &document) {
                    return rejected(self.records.project.invalid(
                        CatalogErrorCode::Conflict,
                        "The request ID belongs to a different meaning or workflow.",
                        Some(operation),
                        &call,
                    ));
                }
                return match self.decode(&original, &record.revision, &call) {
                    Ok(value) => MutationOutcome::Unchanged {
                        revision: value.revision.clone(),
                        value,
                    },
                    Err(error) => rejected(error),
                };
            }
            Ok(None) => {}
            Err(error) => return rejected(error),
        }
        let bytes = match requests::prepared_bytes(&document, &call) {
            Some(bytes) => bytes,
            None => {
                return rejected(self.records.invalid(
                    Some(operation),
                    &call,
                    "The prepared request exceeds its declared document budgets.",
                ));
            }
        };
        let reference = wire::ArtifactRef {
            kind: "migra.project_request".into(),
            format_revision: 1,
            digest: bytes.digest,
            byte_length: wire::UInt64Decimal(bytes.bytes.len().to_string()),
        };
        let artifact = match wire::raw_core::artifact(&reference) {
            Ok(value) => value,
            Err(_) => {
                return rejected(self.records.invalid(
                    Some(operation),
                    &call,
                    "The fixed request descriptor is invalid.",
                ));
            }
        };
        let references = match self.admission.references(&artifact, &bytes.bytes, &call) {
            Ok(value) => value,
            Err(error) => return rejected(error),
        };
        let blob_wire = wire::BlobRef {
            digest: wire::codec::sha256(&bytes.bytes),
            byte_length: reference.byte_length.clone(),
        };
        let blob = wire::raw_core::blob(&blob_wire).expect("fixed raw checksum and length");
        let mut closure = StoredClosure {
            root: reference.clone(),
            artifacts: vec![],
            blobs: vec![blob_wire.clone()],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: wire::codec::sha256(b""),
        };
        for subject in &references {
            match subject {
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
                _ => {
                    return rejected(self.records.invalid(
                        Some(operation),
                        &call,
                        "The request contains an unsupported retained dependency.",
                    ));
                }
            }
        }
        let closure = match crate::closure::seal(closure) {
            Ok(value) => value,
            Err(_) => {
                return rejected(self.records.invalid(
                    Some(operation),
                    &call,
                    "The request dependency closure is invalid.",
                ));
            }
        };
        // Static immutable setup precedes the unique request CAS. Uncertainty
        // retains its actual child reconciliation key; no writer/target runs.
        // The runtime catalog belongs to every project of the home, so its
        // names carry the project. The request CAS is in the project's own.
        let shared = bridge::child(
            &operation,
            &format!("project:{}", request.project_id.as_str()),
        );
        let mut upload = match self
            .artifacts
            .begin_blob(UploadBegin {
                operation_id: bridge::child(&shared, "request-bytes"),
                expected: blob.clone(),
                ctx: call.clone(),
            })
            .await
        {
            Ok(upload) => upload,
            Err(error) => return rejected(error),
        };
        let mut offset = upload.progress().accepted_length;
        if offset > bytes.bytes.len() as u64 {
            return rejected(self.records.project.invalid(
                CatalogErrorCode::Corrupt,
                "The request upload returned an inconsistent initial prefix.",
                Some(operation),
                &call,
            ));
        }
        while offset < bytes.bytes.len() as u64 {
            let chunk =
                &bytes.bytes[offset as usize..bytes.bytes.len().min(offset as usize + 65536)];
            match upload
                .append(UploadChunk {
                    offset,
                    bytes: chunk.to_vec(),
                })
                .await
            {
                Ok(progress)
                    if progress.accepted_length >= offset + chunk.len() as u64
                        && progress.accepted_length <= bytes.bytes.len() as u64 =>
                {
                    offset = progress.accepted_length;
                }
                Ok(_) => {
                    return rejected(self.records.project.invalid(
                        CatalogErrorCode::Corrupt,
                        "The request upload returned an inconsistent accepted length.",
                        Some(operation),
                        &call,
                    ));
                }
                Err(error) => return rejected(error),
            }
        }
        let uploaded = match confirmed::<_, ProjectRequestEntry>(upload.finish().await) {
            Ok(value) => value,
            Err(outcome) => return outcome,
        };
        if uploaded.blob != blob_wire
            || !matches!(uploaded.durability, DurableCommitEvidence::Confirmed { .. })
        {
            return rejected(self.records.project.invalid(
                CatalogErrorCode::Corrupt,
                "The request byte publication did not confirm the original content.",
                Some(operation),
                &call,
            ));
        }
        let publication = bridge::child(&shared, "request-artifact");
        let published = match self
            .artifacts
            .resolve_operation(publication.clone(), call.clone())
            .await
        {
            Ok(StoreOperationObservation::Committed {
                result: StoreOperationResult::ArtifactPublished { publication },
                ..
            }) => publication,
            Ok(_) => {
                // An earlier version published it under a name without the project.
                let expected = match self
                    .records
                    .runtime
                    .artifact_publication_expected(&closure, &call)
                {
                    Ok(value) => value,
                    Err(error) => return rejected(error),
                };
                match confirmed::<_, ProjectRequestEntry>(
                    self.artifacts
                        .publish(ArtifactPublishRequest {
                            operation_id: publication,
                            artifact: artifact.clone(),
                            content: blob,
                            closure: closure.clone(),
                            expected,
                            ctx: call.clone(),
                        })
                        .await,
                ) {
                    Ok(value) => value,
                    Err(outcome) => return outcome,
                }
            }
            Err(error) => return rejected(error),
        };
        if published.artifact != reference || published.closure != closure {
            return rejected(self.records.project.invalid(
                CatalogErrorCode::Corrupt,
                "The request artifact publication changed its original descriptor or closure.",
                Some(operation),
                &call,
            ));
        }
        let pin_operation = bridge::child(&shared, "request-project-pin");
        let pin_id: core::PinId = StandardScalars
            .identity(pin_operation.as_str().into())
            .expect("typed child identity");
        let mut pin = match confirmed::<_, ProjectRequestEntry>(
            self.pins
                .acquire(PinAcquireRequest {
                    operation_id: pin_operation,
                    pin_id: pin_id.clone(),
                    subject: ResourceSubject::Artifact {
                        artifact: reference.clone(),
                    },
                    owner: owner.clone(),
                    expected: core::ExpectedRevision::Absent,
                    evidence_refs: vec![],
                    ctx: call.clone(),
                })
                .await,
        ) {
            Ok(pin) => pin,
            Err(outcome) => return outcome,
        };
        if pin.id.0 != pin_id.as_str()
            || pin.owner != *owner
            || pin.subject
                != (ResourceSubject::Artifact {
                    artifact: reference.clone(),
                })
        {
            return rejected(self.records.project.invalid(
                CatalogErrorCode::Corrupt,
                "The acquired pin does not belong to the original project request.",
                Some(operation),
                &call,
            ));
        }
        if matches!(pin.state, PinState::Pending { .. }) {
            let expected = match wire::raw_core::revision(&pin.revision) {
                Ok(value) => value,
                Err(_) => {
                    return rejected(self.records.project.invalid(
                        CatalogErrorCode::Corrupt,
                        "The request pin has an invalid revision.",
                        Some(operation),
                        &call,
                    ));
                }
            };
            pin = match confirmed::<_, ProjectRequestEntry>(
                self.pins
                    .transition(migra_app::storage::PinTransitionRequest {
                        operation_id: bridge::child(&shared, "request-project-pin-active"),
                        pin_id: pin_id.clone(),
                        expected,
                        next: PinState::Active {
                            binding_evidence: vec![reference.clone()],
                        },
                        evidence_refs: vec![],
                        ctx: call.clone(),
                    })
                    .await,
            ) {
                Ok(value) => value,
                Err(outcome) => return outcome,
            };
        }
        if pin.id.0 != pin_id.as_str()
            || pin.subject
                != (ResourceSubject::Artifact {
                    artifact: reference.clone(),
                })
            || pin.owner != *owner
            || !matches!(pin.state, PinState::Active { .. } | PinState::Held { .. })
        {
            return rejected(self.records.project.invalid(
                CatalogErrorCode::Corrupt,
                "The project pin receipt does not retain the original request.",
                Some(operation),
                &call,
            ));
        }
        let write = ProjectRecordWrite {
            operation_id: operation.clone(),
            project_id: request.project_id,
            key: ProjectRecordKey::RequestReceipt {
                id: document.request_id.clone(),
            },
            schema: self.schema.clone(),
            payload: artifact,
            references,
            expected: core::ExpectedRevision::Absent,
            runtime_pin_ids: vec![pin_id],
            ctx: call.clone(),
        };
        let mut changes =
            match self
                .records
                .changes(&operation, std::slice::from_ref(&write), vec![], &call)
            {
                Ok(value) => value,
                Err(error) => return rejected(error),
            };
        changes.store_result = Some(CatalogResultTemplate::ProjectWritten {
            key: write.key.clone(),
        });
        let meaning = match self.records.project.catalog.meaning(&operation, &changes) {
            Ok(value) => value,
            Err(error) => {
                return rejected(self.records.project.error(error, Some(operation), &call));
            }
        };
        match self
            .records
            .reserve_prepared(write, document, self.artifacts.as_ref())
            .await
        {
            MutationOutcome::Committed { value, revision } => {
                if value.payload != reference || value.revision.0 != revision.as_str() {
                    return self.records.project.unknown(operation, &meaning);
                }
                MutationOutcome::Committed {
                    value: ProjectRequestEntry {
                        record: request.record,
                        revision: revision.clone(),
                    },
                    revision,
                }
            }
            MutationOutcome::Unchanged { value, revision } => {
                match self.restore(&value, &call).await {
                    Ok(value) if value.revision == revision => {
                        MutationOutcome::Unchanged { value, revision }
                    }
                    Ok(_) => self.records.project.unknown(operation, &meaning),
                    Err(error) => rejected(error),
                }
            }
            MutationOutcome::Rejected { error } => rejected(error),
            MutationOutcome::Unknown {
                operation_id,
                evidence_refs,
                reconcile_key,
            } => MutationOutcome::Unknown {
                operation_id,
                evidence_refs,
                reconcile_key,
            },
        }
    }
}
impl<P, R, E, S, N, F, M> ProjectStorePort for LocalProjects<P, R, E, S, N, F, M>
where
    P: CatalogView + Send,
    R: CatalogView + Send,
    E: StoreDiagnostics,
    S: ArtifactStorePort,
    N: RuntimePinPort,
    F: Fn(CodecFailure) -> CodecError + Send + Sync,
    M: Fn(CodecFailure, &core::ArtifactRef, &CallContext) -> PortError + Send + Sync,
{
    fn read(
        &self,
        request: ProjectRecordRead,
    ) -> PortFuture<'_, Result<Option<ProjectRecord>, PortError>> {
        Box::pin(async move { self.records.read(request) })
    }
    fn compare_put(
        &self,
        request: ProjectRecordWrite,
    ) -> PortFuture<'_, MutationOutcome<ProjectRecord>> {
        Box::pin(async move {
            if self.owner.is_none() {
                return MutationOutcome::Rejected {
                    error: self.read_only_error(Some(request.operation_id), &request.ctx),
                };
            }
            self.records.compare_put(request)
        })
    }
    fn compare_batch(
        &self,
        request: ProjectRecordBatch,
    ) -> PortFuture<'_, MutationOutcome<ProjectBatchResult>> {
        Box::pin(async move {
            if self.owner.is_none() {
                return MutationOutcome::Rejected {
                    error: self.read_only_error(Some(request.operation_id), &request.ctx),
                };
            }
            self.records.compare_batch(request)
        })
    }
    fn read_by_name(
        &self,
        request: ProjectNameRead,
    ) -> PortFuture<'_, Result<ProjectNameLookup, PortError>> {
        Box::pin(async move {
            self.records
                .read_by_name(request, self.artifacts.as_ref())
                .await
        })
    }
    fn scan(
        &self,
        request: ProjectRecordScan,
    ) -> PortFuture<'_, Result<ProjectRecordPage, PortError>> {
        Box::pin(async move { self.records.scan(request) })
    }
    fn resolve_operation(
        &self,
        operation_id: core::OperationId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>> {
        Box::pin(async move { self.records.resolve_operation(operation_id, ctx) })
    }
    fn lookup_request(
        &self,
        project_id: core::ProjectId,
        request_id: core::RequestId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<Option<ProjectRequestEntry>, PortError>> {
        Box::pin(async move {
            self.records
                .lookup_request_document(
                    project_id,
                    request_id,
                    self.artifacts.as_ref(),
                    ctx.clone(),
                )
                .await?
                .map(|(document, record)| self.decode(&document, &record.revision, &ctx))
                .transpose()
        })
    }
    fn reserve_request(
        &self,
        request: ProjectRequestReserve,
    ) -> PortFuture<'_, MutationOutcome<ProjectRequestEntry>> {
        Box::pin(self.reserve(request))
    }
}
