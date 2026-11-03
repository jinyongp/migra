//! Explicit absent-file output, with original request, native identity and
//! observed publication durably recorded before the final result is committed.
use crate::{blobs::LocalBlobs, bridge, catalog::CatalogChanges, diagnostics::*};
use migra_app::{
    foundation::*,
    storage::{
        BlobReadRequest, ExplicitOutputPort, ExplicitOutputRequest, ReadRange,
        StoreOperationObservation,
    },
};
use migra_catalog::CatalogView;
use migra_contracts::{self as wire, codec, storage::*, storage_codec};
use migra_core::{self as core, ScalarSemantics, StandardScalars};
use migra_platform::{
    unix::{self, source::SourceDirectory},
    *,
};
use std::{collections::BTreeMap, sync::Arc};

const DOMAIN: &str = "migra/explicit-output/1/jcs-rfc8785-v1";
pub struct LocalOutputs<V, E: StoreDiagnostics> {
    blobs: Arc<LocalBlobs<V, E>>,
    roots: BTreeMap<core::OutputRootId, Arc<SourceDirectory>>,
}
fn limit(call: &CallContext, key: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == key)
        .map(|(_, value)| *value)
        .unwrap_or(0)
}
fn digest(bytes: &[u8; 32]) -> wire::Digest {
    wire::Digest(format!(
        "sha256:{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}
fn raw(value: &wire::Digest) -> Option<[u8; 32]> {
    if value.0.len() != 71
        || !value.0.starts_with("sha256:")
        || !value.0[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut result = [0; 32];
    for (i, slot) in result.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&value.0[7 + i * 2..9 + i * 2], 16).ok()?;
    }
    Some(result)
}
fn relative(path: &SourcePath) -> RelativePath {
    RelativePath {
        segments: path
            .segments
            .iter()
            .map(|segment| NativePath::Unix {
                bytes: segment.as_bytes().to_vec(),
            })
            .collect(),
    }
}
fn native(operation: &core::OperationId, call: &CallContext) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(operation.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns: call.deadline.map(|deadline| {
            unix::monotonic_ns().saturating_add(
                u64::try_from(
                    deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_nanos(),
                )
                .unwrap_or(u64::MAX),
            )
        }),
        max_read_bytes: limit(call, "output.read_bytes"),
        max_write_bytes: limit(call, "output.write_bytes"),
        max_entries: limit(call, "output.path_segments"),
        max_processes: 0,
    }
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static> LocalOutputs<V, E> {
    pub fn new(
        blobs: Arc<LocalBlobs<V, E>>,
        roots: impl IntoIterator<Item = (core::OutputRootId, Arc<SourceDirectory>)>,
    ) -> Result<Self, CatalogError> {
        let mut selected = BTreeMap::new();
        for (id, root) in roots {
            if selected.insert(id, root).is_some() {
                return Err(crate::catalog::failure(
                    CatalogErrorCode::Invalid,
                    "Output root locators must be unique.",
                ));
            }
        }
        Ok(Self {
            blobs,
            roots: selected,
        })
    }
    fn error(
        &self,
        error: PlatformError,
        operation: &core::OperationId,
        call: &CallContext,
    ) -> PortError {
        self.blobs
            .coordinator
            .diagnostics
            .issue(StoreDiagnosticRequest {
                source: StoreFailureSource::Native(error),
                scope: StoreDiagnosticScope::ExplicitOutput,
                phase: core::Phase::Materialization,
                operation_id: Some(operation.clone()),
                subject: None,
                call: call.clone(),
            })
    }
    fn document(
        &self,
        operation: &core::OperationId,
        phase: &str,
        call: &CallContext,
    ) -> Result<Option<StorageRequestDocument>, PortError> {
        match self
            .blobs
            .coordinator
            .lookup(bridge::child(operation, phase), call)?
        {
            CatalogOperationObservation::NotRecorded {} => Ok(None),
            CatalogOperationObservation::Committed { commit, .. } => match commit.store_result {
                Some(StoreOperationResult::RequestReserved { request }) => Ok(Some(*request)),
                _ => Err(self.blobs.coordinator.invalid(
                    CatalogErrorCode::Corrupt,
                    "The original output phase has the wrong record type.",
                    Some(operation.clone()),
                    call,
                )),
            },
            _ => Err(self.blobs.coordinator.invalid(
                CatalogErrorCode::StorageUnavailable,
                "The original output phase requires reconciliation.",
                Some(operation.clone()),
                call,
            )),
        }
    }
    fn freeze(
        &self,
        operation: &core::OperationId,
        phase: &str,
        document: StorageRequestDocument,
        meaning: &wire::Digest,
        call: &CallContext,
    ) -> bool {
        matches!(
            self.blobs.coordinator.catalog.execute(
                bridge::child(operation, phase),
                CatalogChanges {
                    request_digest: Some(meaning.clone()),
                    store_result: Some(CatalogResultTemplate::Fixed {
                        result: Box::new(StoreOperationResult::RequestReserved {
                            request: Box::new(document)
                        })
                    }),
                    ..Default::default()
                },
                call
            ),
            CatalogCommitOutcome::Committed { .. } | CatalogCommitOutcome::Unchanged { .. }
        )
    }
    async fn write(&self, request: ExplicitOutputRequest) -> MutationOutcome<ExplicitOutputReport> {
        let operation = &request.operation_id;
        let call = &request.ctx;
        let invalid = |code, message: &str| MutationOutcome::Rejected {
            error: self
                .blobs
                .coordinator
                .invalid(code, message, Some(operation.clone()), call),
        };
        if storage_codec::validate_source_path(&serde_json::json!(request.path)).is_err()
            || request.path.segments.len() as u64 > limit(call, "output.path_segments")
            || request.content.byte_length > limit(call, "output.write_bytes")
            || request
                .content
                .byte_length
                .checked_mul(3)
                .is_none_or(|bytes| bytes > limit(call, "output.read_bytes"))
        {
            return invalid(
                CatalogErrorCode::Invalid,
                "The output path or resource budget is invalid.",
            );
        }
        let content = bridge::blob(&request.content);
        let meaning = codec::canonical_json(DOMAIN, &serde_json::json!({"root":request.root_locator.as_str(),"path":request.path,"content":content})).expect("typed output request").digest;
        let unknown = || {
            self.blobs
                .coordinator
                .unknown_with_domain(operation.clone(), &meaning, DOMAIN)
        };
        let _guard = match self.blobs.bytes.lock_operation(operation, call) {
            Ok(guard) => guard,
            Err(_) => return unknown(),
        };
        let original = match self.document(operation, "intent", call) {
            Ok(Some(document @ StorageRequestDocument::ExplicitOutput { .. })) => document,
            Ok(Some(_)) => {
                return invalid(
                    CatalogErrorCode::Conflict,
                    "The operation ID belongs to another storage workflow.",
                );
            }
            Ok(None) => {
                let Some(root) = self.roots.get(&request.root_locator) else {
                    return invalid(
                        CatalogErrorCode::Missing,
                        "The output root is not registered.",
                    );
                };
                let document = StorageRequestDocument::ExplicitOutput {
                    operation_id: wire::OpaqueId(operation.as_str().into()),
                    root_locator: wire::OpaqueId(request.root_locator.as_str().into()),
                    path: request.path.clone(),
                    content: content.clone(),
                    root_identity: digest(&root.root_identity()),
                };
                if let Err(error) = self.blobs.coordinator.reserve_document(
                    operation,
                    meaning.clone(),
                    document.clone(),
                    call,
                ) {
                    return MutationOutcome::Rejected { error };
                }
                document
            }
            _ => return unknown(),
        };
        let StorageRequestDocument::ExplicitOutput {
            operation_id,
            root_locator,
            path,
            content: original_content,
            root_identity,
        } = &original
        else {
            unreachable!("selected output intent")
        };
        if operation_id.0 != operation.as_str()
            || root_locator.0 != request.root_locator.as_str()
            || path != &request.path
            || original_content != &content
        {
            return invalid(
                CatalogErrorCode::Conflict,
                "The operation ID belongs to another output request.",
            );
        }
        match self.blobs.coordinator.lookup(operation.clone(), call) {
            Ok(CatalogOperationObservation::Committed { commit, .. }) => {
                if let Some(StoreOperationResult::ExplicitOutputWritten { report }) =
                    commit.store_result
                {
                    if let Ok(revision) = StandardScalars.revision(commit.generation.0) {
                        return MutationOutcome::Unchanged {
                            value: report,
                            revision,
                        };
                    }
                }
                return unknown();
            }
            Ok(CatalogOperationObservation::NotRecorded {}) => {}
            _ => return unknown(),
        }
        let Some(root) = self.roots.get(&request.root_locator) else {
            return unknown();
        };
        if digest(&root.root_identity()) != *root_identity {
            return unknown();
        }
        let subject = ResourceSubject::Blob {
            blob: content.clone(),
        };
        let resource = match self.blobs.current(&subject, call) {
            Ok(Some(resource))
                if matches!(resource.state, ResourceState::Available {})
                    && !resource.materialization_evidence.is_empty() =>
            {
                resource
            }
            _ => return unknown(),
        };
        let pin_id = wire::OpaqueId(bridge::child(operation, "input").as_str().into());
        let input = self.blobs.coordinator.run(
            bridge::child(operation, "input"),
            CatalogChanges {
                checks: vec![CatalogReadCondition {
                    key: CatalogKey::Resource {
                        subject: subject.clone(),
                    },
                    expected: ExpectedRevision::Exact {
                        revision: resource.revision.clone(),
                    },
                }],
                pins: vec![PinCommand::Acquire {
                    request: PinAcquireRequestBody {
                        operation_id: pin_id.clone(),
                        pin_id: pin_id.clone(),
                        subject,
                        owner: PinOwner::Publication {
                            operation_id: wire::OpaqueId(operation.as_str().into()),
                        },
                        expected: ExpectedRevision::Absent {},
                        evidence_refs: resource.materialization_evidence.clone(),
                    },
                }],
                store_result: Some(CatalogResultTemplate::PinChanged { id: pin_id.clone() }),
                ..Default::default()
            },
            call,
            |result| match result {
                StoreOperationResult::PinChanged { pin } => Some(pin),
                _ => None,
            },
        );
        let pin = match input {
            MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
                value
            }
            _ => return unknown(),
        };
        let pin = match self.blobs.coordinator.run(
            bridge::child(operation, "input-active"),
            CatalogChanges {
                checks: vec![CatalogReadCondition {
                    key: CatalogKey::Resource {
                        subject: ResourceSubject::Blob {
                            blob: content.clone(),
                        },
                    },
                    expected: ExpectedRevision::Exact {
                        revision: resource.revision.clone(),
                    },
                }],
                pins: vec![PinCommand::Transition {
                    request: PinTransitionRequestBody {
                        operation_id: wire::OpaqueId(
                            bridge::child(operation, "input-active").as_str().into(),
                        ),
                        pin_id: pin.id.clone(),
                        expected: pin.revision,
                        next: PinState::Active {
                            binding_evidence: resource.materialization_evidence.clone(),
                        },
                        evidence_refs: resource.materialization_evidence.clone(),
                    },
                }],
                store_result: Some(CatalogResultTemplate::PinChanged { id: pin.id }),
                ..Default::default()
            },
            call,
            |result| match result {
                StoreOperationResult::PinChanged { pin } => Some(pin),
                _ => None,
            },
        ) {
            MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. } => {
                value
            }
            _ => return unknown(),
        };
        if !matches!(self.blobs.coordinator.read(CatalogKey::Pin { id: pin.id.clone() }, call), Ok(Some(CatalogRecord { body: CatalogBody::Pin { value }, .. })) if value == pin && matches!(value.state, PinState::Active { .. }))
        {
            return unknown();
        }
        let prepared = match self.document(operation, "prepared", call) {
            Ok(value) => value,
            Err(_) => return unknown(),
        };
        let observed = match self.document(operation, "observed", call) {
            Ok(value) => value,
            Err(_) => return unknown(),
        };
        let mut stage = None;
        let identity = match prepared {
            Some(StorageRequestDocument::OutputPrepared {
                operation_id,
                native_identity,
            }) if operation_id.0 == operation.as_str() => match raw(&native_identity) {
                Some(value) => value,
                None => return unknown(),
            },
            None => {
                let mut owned = match root.stage_owned_file(native(operation, call)) {
                    Ok(stage) => stage,
                    Err(error) if error.code == PlatformErrorCode::AlreadyExists => {
                        match root.recover_owned_file(native(operation, call)) {
                            Ok(stage) => stage,
                            Err(_) => return unknown(),
                        }
                    }
                    Err(error) => {
                        return MutationOutcome::Rejected {
                            error: self.error(error, operation, call),
                        };
                    }
                };
                if owned.byte_length() > request.content.byte_length {
                    return unknown();
                }
                if owned.byte_length() < request.content.byte_length {
                    let mut reader = match self
                        .blobs
                        .open_blob(BlobReadRequest {
                            blob: request.content.clone(),
                            ctx: call.clone(),
                        })
                        .await
                    {
                        Ok(reader) => reader,
                        Err(_) => return unknown(),
                    };
                    let mut offset = 0;
                    while offset < request.content.byte_length {
                        let part = match reader
                            .read(ReadRange {
                                offset,
                                max_bytes: (request.content.byte_length - offset).min(65536),
                            })
                            .await
                        {
                            Ok(part) => part,
                            Err(_) => return unknown(),
                        };
                        if part.offset != offset
                            || part.bytes.is_empty()
                            || part.bytes.len() as u64 > request.content.byte_length - offset
                        {
                            return unknown();
                        }
                        let overlap = owned
                            .byte_length()
                            .saturating_sub(offset)
                            .min(part.bytes.len() as u64);
                        if overlap > 0 {
                            let existing = match owned.read_chunk(NativeReadRange {
                                offset,
                                max_bytes: overlap,
                            }) {
                                Ok(existing) => existing,
                                Err(_) => return unknown(),
                            };
                            if existing.bytes != part.bytes[..overlap as usize] {
                                return unknown();
                            }
                        }
                        if overlap < part.bytes.len() as u64
                            && owned
                                .append(offset + overlap, &part.bytes[overlap as usize..])
                                .is_err()
                        {
                            return unknown();
                        }
                        offset += part.bytes.len() as u64;
                    }
                    if reader.close().await.is_err() {
                        return unknown();
                    }
                }
                let identity = match owned.object_identity() {
                    Ok(identity) => identity,
                    Err(_) => return unknown(),
                };
                let document = StorageRequestDocument::OutputPrepared {
                    operation_id: wire::OpaqueId(operation.as_str().into()),
                    native_identity: digest(&identity),
                };
                if !self.freeze(operation, "prepared", document, &meaning, call) {
                    return unknown();
                }
                stage = Some(owned);
                identity
            }
            _ => return unknown(),
        };
        let source_revision = match observed {
            Some(StorageRequestDocument::OutputObserved {
                operation_id,
                native_identity,
                source_revision,
            }) if operation_id.0 == operation.as_str()
                && raw(&native_identity) == Some(identity) =>
            {
                source_revision
            }
            None => {
                let expected = *request.content.digest.bytes();
                let publication = match root.resync_published(
                    relative(&request.path),
                    request.root_locator.as_str().as_bytes(),
                    identity,
                    expected,
                    request.content.byte_length,
                    native(operation, call),
                ) {
                    Ok(observation) => observation,
                    Err(_) => {
                        let owned = match stage
                            .take()
                            .map(Ok)
                            .unwrap_or_else(|| root.recover_owned_file(native(operation, call)))
                        {
                            Ok(stage) => stage,
                            Err(_) => return unknown(),
                        };
                        if owned.object_identity().ok() != Some(identity) {
                            return unknown();
                        }
                        match root.publish_absent(
                            owned,
                            relative(&request.path),
                            request.root_locator.as_str().as_bytes(),
                            expected,
                            native(operation, call),
                        ) {
                            FsMutation::Applied {
                                value,
                                durability: NativeDurability::Confirmed { .. },
                            } => value.observation,
                            FsMutation::Rejected { error }
                                if error.code == PlatformErrorCode::AlreadyExists =>
                            {
                                return MutationOutcome::Rejected {
                                    error: self.error(error, operation, call),
                                };
                            }
                            _ => return unknown(),
                        }
                    }
                };
                let revision =
                    wire::Revision(format!("source:{}", &digest(&publication.revision).0[7..]));
                if !self.freeze(
                    operation,
                    "observed",
                    StorageRequestDocument::OutputObserved {
                        operation_id: wire::OpaqueId(operation.as_str().into()),
                        native_identity: digest(&identity),
                        source_revision: revision.clone(),
                    },
                    &meaning,
                    call,
                ) {
                    return unknown();
                }
                revision
            }
            _ => return unknown(),
        };
        let result = self.blobs.coordinator.run(
            operation.clone(),
            CatalogChanges {
                pins: vec![PinCommand::Transition {
                    request: PinTransitionRequestBody {
                        operation_id: wire::OpaqueId(operation.as_str().into()),
                        pin_id,
                        expected: pin.revision,
                        next: PinState::Released {
                            release_evidence: resource.materialization_evidence.clone(),
                        },
                        evidence_refs: resource.materialization_evidence,
                    },
                }],
                request_digest: Some(meaning.clone()),
                store_result: Some(CatalogResultTemplate::Fixed {
                    result: Box::new(StoreOperationResult::ExplicitOutputWritten {
                        report: ExplicitOutputReport {
                            path: request.path,
                            content,
                            publication_revision: source_revision,
                            evidence: vec![],
                        },
                    }),
                }),
                ..Default::default()
            },
            call,
            |result| match result {
                StoreOperationResult::ExplicitOutputWritten { report } => Some(report),
                _ => None,
            },
        );
        match result {
            MutationOutcome::Rejected { .. } => unknown(),
            outcome => outcome,
        }
    }
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static> ExplicitOutputPort
    for LocalOutputs<V, E>
{
    fn write_absent(
        &self,
        request: ExplicitOutputRequest,
    ) -> PortFuture<'_, MutationOutcome<ExplicitOutputReport>> {
        Box::pin(self.write(request))
    }
    fn resolve_operation(
        &self,
        operation_id: core::OperationId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>> {
        Box::pin(async move { self.blobs.coordinator.resolve(operation_id, &ctx) })
    }
}
