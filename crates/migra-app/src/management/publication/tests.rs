use super::*;
use crate::{
    foundation::PortFuture,
    storage::{UploadChunk, UploadProgress, *},
};
use migra_contracts::{
    ArtifactRef, OpaqueId, Revision, UInt64Decimal,
    cli::*,
    commands::{CodecError, CodecLimits},
    environment_records::EnvironmentRecordCodec,
    registry::BuiltinRegistry,
    storage::*,
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use std::{
    future::Future,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

#[derive(Clone, Copy)]
enum Scenario {
    Fresh,
    OriginalArtifact,
    OriginalBlob,
    UnknownBlob,
    UnknownFinish,
    UnknownArtifact,
    WrongProgress,
    PartialPrefix,
    CompletePrefix,
    AdvancedPrefix,
    InvalidInitialProgress,
    StalledProgress,
}
struct MemoryArtifacts {
    scenario: Scenario,
    artifact: ArtifactRef,
    closure: StoredClosure,
    log: Arc<Mutex<Vec<&'static str>>>,
    bytes: Arc<Mutex<Vec<u8>>>,
    fixed: Vec<u8>,
    resource_expectation: Mutex<Option<c::ExpectedRevision>>,
}
fn identity<T>(value: &str) -> c::Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn revision() -> c::Revision {
    StandardScalars
        .revision("original-revision".into())
        .unwrap()
}
fn reference() -> ArtifactRef {
    ArtifactRef {
        kind: "migra.materialization_marker".into(),
        format_revision: 1,
        digest: codec::sha256(b"fixture"),
        byte_length: UInt64Decimal("7".into()),
    }
}
fn unknown<T>(operation: &str) -> MutationOutcome<T> {
    MutationOutcome::Unknown {
        operation_id: identity(operation),
        evidence_refs: vec![],
        reconcile_key: Box::new(c::ReconcileKey {
            authority: raw_core::artifact(&reference()).unwrap(),
            operation_id: identity(operation),
            request_id: identity("req-original"),
            meaning_digest: StandardScalars
                .digest(
                    StandardScalars.name("fixture/meaning/1".into()).unwrap(),
                    c::DigestAlgorithm::Sha256,
                    [7; 32],
                )
                .unwrap(),
        }),
    }
}
fn publication(blob: migra_contracts::BlobRef) -> BlobPublish {
    BlobPublish {
        blob,
        publication_revision: Revision("blob-r1".into()),
        durability: DurableCommitEvidence::Confirmed {
            profile: OpaqueId("fixture.fs".into()),
            evidence_refs: vec![reference()],
        },
        publication_pin: None,
    }
}
fn record() -> FrozenEnvironmentRecord {
    record_named("tenant/Preview")
}
fn record_named(name: &str) -> FrozenEnvironmentRecord {
    let registry = BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap();
    EnvironmentRecordCodec::new(&registry)
        .environment(
            &EnvironmentRecord {
                kind: EnvironmentRecordKind::EnvironmentRecord,
                format_revision: FormatRevisionOne(1),
                id: OpaqueId("env-original".into()),
                state: EnvironmentState::Active {
                    name: name.into(),
                    binding_ids: vec![],
                },
            },
            CodecLimits {
                max_bytes: UInt64Decimal("1048576".into()),
                max_depth: 64,
                max_items: UInt64Decimal("65536".into()),
            },
        )
        .unwrap()
}
fn plan(record: &dyn FrozenRecord) -> RecordPublicationPlan<'_> {
    let blob = migra_contracts::BlobRef {
        digest: codec::sha256(record.bytes()),
        byte_length: record.artifact().byte_length.clone(),
    };
    RecordPublicationPlan {
        upload_operation: identity("blob-op"),
        publication_operation: identity("artifact-op"),
        record,
        closure: storage_codec::seal_stored_closure(StoredClosure {
            root: record.artifact().clone(),
            artifacts: vec![],
            blobs: vec![blob],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: codec::sha256(b""),
        })
        .unwrap(),
    }
}
fn call() -> CallContext {
    CallContext {
        correlation_id: identity("inv-original"),
        deadline: None,
        budget: c::Budget {
            limits: [
                (
                    StandardScalars.name("store.artifact_bytes".into()).unwrap(),
                    1_048_576,
                ),
                (
                    StandardScalars.name("store.document_items".into()).unwrap(),
                    65_536,
                ),
                (StandardScalars.name("store.chunks".into()).unwrap(), 32),
            ]
            .into_iter()
            .collect(),
        },
    }
}
fn ready<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future)
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("pure publication fixture suspended"),
    }
}
impl MemoryArtifacts {
    fn new(scenario: Scenario, plan: &RecordPublicationPlan<'_>) -> Self {
        Self {
            scenario,
            artifact: plan.record.artifact().clone(),
            closure: plan.closure.clone(),
            log: Arc::new(Mutex::new(vec![])),
            bytes: Arc::new(Mutex::new(match scenario {
                Scenario::PartialPrefix => plan.record.bytes()[..60_123].to_vec(),
                Scenario::CompletePrefix => plan.record.bytes().to_vec(),
                _ => vec![],
            })),
            fixed: plan.record.bytes().to_vec(),
            resource_expectation: Mutex::new(None),
        }
    }
    fn blob(&self) -> migra_contracts::BlobRef {
        self.closure.blobs[0].clone()
    }
}
struct Upload {
    scenario: Scenario,
    expected: migra_contracts::BlobRef,
    log: Arc<Mutex<Vec<&'static str>>>,
    bytes: Arc<Mutex<Vec<u8>>>,
    fixed: Vec<u8>,
}
impl BlobUpload for Upload {
    fn progress(&self) -> UploadProgress {
        UploadProgress {
            accepted_length: if matches!(self.scenario, Scenario::InvalidInitialProgress) {
                self.fixed.len() as u64 + 1
            } else {
                self.bytes.lock().unwrap().len() as u64
            },
        }
    }
    fn append(&mut self, chunk: UploadChunk) -> PortFuture<'_, Result<UploadProgress, PortError>> {
        self.log.lock().unwrap().push("append");
        let mut bytes = self.bytes.lock().unwrap();
        assert_eq!(chunk.offset, bytes.len() as u64);
        bytes.extend(chunk.bytes);
        if matches!(self.scenario, Scenario::AdvancedPrefix) && bytes.len() == 65_536 {
            bytes.extend(&self.fixed[65_536..100_003]);
        }
        let accepted_length = bytes.len() as u64
            + u64::from(matches!(self.scenario, Scenario::WrongProgress))
            - u64::from(matches!(self.scenario, Scenario::StalledProgress));
        Box::pin(std::future::ready(Ok(UploadProgress { accepted_length })))
    }
    fn finish(self: Box<Self>) -> PortFuture<'static, MutationOutcome<BlobPublish>> {
        self.log.lock().unwrap().push("finish");
        assert_eq!(
            codec::sha256(&self.bytes.lock().unwrap()),
            self.expected.digest
        );
        assert_eq!(
            self.bytes.lock().unwrap().len().to_string(),
            self.expected.byte_length.0
        );
        let result = if matches!(self.scenario, Scenario::UnknownFinish) {
            unknown("blob-op")
        } else if matches!(self.scenario, Scenario::CompletePrefix) {
            MutationOutcome::Unchanged {
                value: publication(self.expected),
                revision: revision(),
            }
        } else {
            MutationOutcome::Committed {
                value: publication(self.expected),
                revision: revision(),
            }
        };
        Box::pin(std::future::ready(result))
    }
    fn abort(self: Box<Self>) -> PortFuture<'static, MutationOutcome<StagingDisposition>> {
        panic!("implicit abort")
    }
}
impl ArtifactStorePort for MemoryArtifacts {
    fn open_artifact(
        &self,
        _: ArtifactReadRequest,
    ) -> PortFuture<'_, Result<Box<dyn ArtifactReader>, PortError>> {
        panic!("implicit artifact read")
    }
    fn open_blob(
        &self,
        _: BlobReadRequest,
    ) -> PortFuture<'_, Result<Box<dyn ArtifactReader>, PortError>> {
        panic!("implicit blob read")
    }
    fn begin_blob(
        &self,
        request: UploadBegin,
    ) -> PortFuture<'_, Result<Box<dyn BlobUpload>, PortError>> {
        self.log.lock().unwrap().push("begin");
        assert_eq!(request.operation_id.as_str(), "blob-op");
        assert_eq!(request.expected, raw_core::blob(&self.blob()).unwrap());
        assert_eq!(
            request.expected.digest.domain().as_str(),
            "migra/blob/1/raw-sha256"
        );
        Box::pin(std::future::ready(Ok(Box::new(Upload {
            scenario: self.scenario,
            expected: self.blob(),
            log: Arc::clone(&self.log),
            bytes: Arc::clone(&self.bytes),
            fixed: self.fixed.clone(),
        }) as Box<dyn BlobUpload>)))
    }
    fn publish(
        &self,
        request: ArtifactPublishRequest,
    ) -> PortFuture<'_, MutationOutcome<ArtifactPublication>> {
        self.log.lock().unwrap().push("publish");
        *self.resource_expectation.lock().unwrap() = Some(request.expected.clone());
        assert_eq!(request.operation_id.as_str(), "artifact-op");
        assert_eq!(
            request.artifact,
            raw_core::artifact(&self.artifact).unwrap()
        );
        assert_eq!(request.content, raw_core::blob(&self.blob()).unwrap());
        assert_eq!(request.closure, self.closure);
        if matches!(self.scenario, Scenario::UnknownArtifact) {
            return Box::pin(std::future::ready(unknown("artifact-op")));
        }
        let value = ArtifactPublication {
            artifact: self.artifact.clone(),
            catalog_revision: Revision("artifact-r1".into()),
            closure: self.closure.clone(),
            publication_pin: None,
        };
        Box::pin(std::future::ready(MutationOutcome::Committed {
            value,
            revision: revision(),
        }))
    }
    fn resolve_operation(
        &self,
        operation: OperationId,
        _: CallContext,
    ) -> PortFuture<'_, Result<crate::storage::StoreOperationObservation, PortError>> {
        let original = if operation.as_str() == "artifact-op" {
            self.log.lock().unwrap().push("lookup-artifact");
            if matches!(self.scenario, Scenario::OriginalArtifact) {
                crate::storage::StoreOperationObservation::Committed {
                    result: StoreOperationResult::ArtifactPublished {
                        publication: ArtifactPublication {
                            artifact: self.artifact.clone(),
                            catalog_revision: Revision("artifact-original".into()),
                            closure: self.closure.clone(),
                            publication_pin: None,
                        },
                    },
                    revision: revision(),
                }
            } else {
                crate::storage::StoreOperationObservation::NotRecorded
            }
        } else {
            assert_eq!(operation.as_str(), "blob-op");
            self.log.lock().unwrap().push("lookup-blob");
            match self.scenario {
                Scenario::OriginalBlob => crate::storage::StoreOperationObservation::Committed {
                    result: StoreOperationResult::BlobPublished {
                        publication: publication(self.blob()),
                    },
                    revision: revision(),
                },
                Scenario::UnknownBlob => crate::storage::StoreOperationObservation::Unknown {
                    operation_id: identity("blob-op"),
                    evidence_refs: vec![raw_core::artifact(&reference()).unwrap()],
                    partial: None,
                },
                _ => crate::storage::StoreOperationObservation::NotRecorded,
            }
        };
        Box::pin(std::future::ready(Ok(original)))
    }
}

#[test]
fn fresh_fixed_bytes_reach_blob_and_artifact_publication_under_original_operation_ids() {
    let record = record();
    let plan = plan(&record);
    let store = MemoryArtifacts::new(Scenario::Fresh, &plan);
    let result = ready(plan.execute(&store, &call()));
    assert!(matches!(
        result,
        RecordPublicationOutcome::ArtifactSubmitted {
            original: MutationOutcome::Committed { .. },
            ..
        }
    ));
    assert_eq!(*store.bytes.lock().unwrap(), record.bytes());
    assert_eq!(
        *store.resource_expectation.lock().unwrap(),
        Some(c::ExpectedRevision::Absent)
    );
    assert_eq!(
        *store.log.lock().unwrap(),
        [
            "lookup-artifact",
            "lookup-blob",
            "begin",
            "append",
            "finish",
            "publish"
        ]
    );
}

#[test]
fn explicit_existing_resource_revision_reaches_publication_without_weakening_absence_default() {
    let record = record();
    let plan = plan(&record);
    let store = MemoryArtifacts::new(Scenario::Fresh, &plan);
    let expected = c::ExpectedRevision::Exact {
        revision: StandardScalars
            .revision("observed-resource-r7".into())
            .unwrap(),
    };
    assert!(matches!(
        ready(plan.execute_expected(&store, &call(), expected.clone())),
        RecordPublicationOutcome::ArtifactSubmitted {
            original: MutationOutcome::Committed { .. },
            ..
        }
    ));
    assert_eq!(*store.resource_expectation.lock().unwrap(), Some(expected));
}

#[test]
fn result_and_completion_use_the_same_exact_bytes_and_original_operation_publication_path() {
    use migra_contracts::management_result::*;
    let registry = BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap();
    let domain = StandardScalars.name("fixture/meaning/1".into()).unwrap();
    let codec = ManagementResultCodec::new(&registry, domain.clone()).unwrap();
    let meaning = codec::domain_digest(domain.as_str(), b"original").unwrap();
    let input = reference();
    let record: ManagementResultRecord = serde_json::from_value(serde_json::json!({
        "kind":"migra.management_result", "format_revision":1,
        "project_id":"project", "request_id":"request", "operation_id":"operation",
        "commit_operation_id":commit_operation(&OpaqueId("operation".into())).unwrap(),
        "meaning_digest":meaning, "command":"env_update", "input_closure":input,
        "request_revision":"request-r1", "writes":[],
        "read_conditions":[{"key":{"kind":"environment","id":"env"},"expected":{"kind":"exact","revision":"env-r7"}}],
        "revision":{"kind":"observed","key":{"kind":"environment","id":"env"},"revision":"env-r7"},
        "resource":null
    })).unwrap();
    let frozen = codec
        .freeze(
            &record,
            CodecLimits {
                max_bytes: UInt64Decimal("1048576".into()),
                max_depth: 64,
                max_items: UInt64Decimal("65536".into()),
            },
        )
        .unwrap();
    let project = identity("project");
    let request = identity("request");
    let operation = identity("operation");
    let meaning = raw_core::digest(&meaning, domain.as_str()).unwrap();
    let input_core = raw_core::artifact(&input).unwrap();
    let completion = codec
        .completion(
            &frozen,
            &ExpectedManagementResult {
                project_id: &project,
                request_id: &request,
                operation_id: &operation,
                meaning_digest: &meaning,
                command: ManagementResultCommand::EnvUpdate,
                input_closure: &input_core,
            },
            &StandardScalars
                .timestamp("2026-11-04T00:00:00Z".into())
                .unwrap(),
        )
        .unwrap();
    for (document, dependency) in [
        (&frozen as &dyn FrozenRecord, input),
        (&completion as &dyn FrozenRecord, frozen.artifact().clone()),
    ] {
        let mut plan = plan(document);
        plan.closure.artifacts.push(dependency);
        plan.closure = storage_codec::seal_stored_closure(plan.closure).unwrap();
        let store = MemoryArtifacts::new(Scenario::Fresh, &plan);
        assert!(matches!(
            ready(plan.execute(&store, &call())),
            RecordPublicationOutcome::ArtifactSubmitted {
                original: MutationOutcome::Committed { .. },
                ..
            }
        ));
        assert_eq!(*store.bytes.lock().unwrap(), document.bytes());
        assert_eq!(
            *store.log.lock().unwrap(),
            [
                "lookup-artifact",
                "lookup-blob",
                "begin",
                "append",
                "finish",
                "publish"
            ]
        );
    }
}
#[test]
fn original_artifact_precedes_new_write_budgets_and_original_blob_is_not_resent() {
    let record = record();
    let plan = plan(&record);
    let store = MemoryArtifacts::new(Scenario::OriginalArtifact, &plan);
    let mut limited = call();
    limited.budget.limits.clear();
    let result = ready(plan.execute(&store, &limited));
    assert!(
        matches!(result, RecordPublicationOutcome::Original(crate::storage::StoreOperationObservation::Committed { result: StoreOperationResult::ArtifactPublished { publication }, .. }) if publication.catalog_revision.0 == "artifact-original")
    );
    assert_eq!(*store.log.lock().unwrap(), ["lookup-artifact"]);
    let store = MemoryArtifacts::new(Scenario::OriginalBlob, &plan);
    let result = ready(plan.execute(&store, &call()));
    assert!(matches!(
        result,
        RecordPublicationOutcome::ArtifactSubmitted {
            blob,
            ..
        } if matches!(*blob, BlobMaterialization::Observed(_))
    ));
    assert_eq!(
        *store.log.lock().unwrap(),
        ["lookup-artifact", "lookup-blob", "publish"]
    );
    assert!(store.bytes.lock().unwrap().is_empty());
}
#[test]
fn an_interrupted_upload_continues_under_its_original_operation() {
    let record = record();
    let plan = plan(&record);
    let store = MemoryArtifacts::new(Scenario::UnknownBlob, &plan);
    assert!(matches!(
        ready(plan.execute(&store, &call())),
        RecordPublicationOutcome::ArtifactSubmitted {
            original: MutationOutcome::Committed { .. },
            blob,
        } if matches!(*blob, BlobMaterialization::Finished(_))
    ));
    assert_eq!(
        *store.log.lock().unwrap(),
        [
            "lookup-artifact",
            "lookup-blob",
            "begin",
            "append",
            "finish",
            "publish"
        ]
    );
}
#[test]
fn uncertain_finish_and_wrong_progress_stop_without_publish_or_abort() {
    let record = record();
    let plan = plan(&record);
    for scenario in [Scenario::UnknownFinish, Scenario::WrongProgress] {
        let store = MemoryArtifacts::new(scenario, &plan);
        let result = ready(plan.execute(&store, &call()));
        match result {
            RecordPublicationOutcome::BlobStopped(BlobMaterialization::Finished(
                MutationOutcome::Unknown { reconcile_key, .. },
            )) => assert_eq!(reconcile_key.request_id.as_str(), "req-original"),
            RecordPublicationOutcome::InvalidProgress { expected, observed } => {
                assert_eq!(observed, expected + 1)
            }
            _ => panic!("original uncertainty/progress was replaced"),
        }
        assert!(!store.log.lock().unwrap().contains(&"publish"));
    }
}

#[test]
fn artifact_uncertainty_preserves_the_already_completed_blob_and_original_recovery_identity() {
    let record = record();
    let plan = plan(&record);
    let store = MemoryArtifacts::new(Scenario::UnknownArtifact, &plan);
    let result = ready(plan.execute(&store, &call()));
    let RecordPublicationOutcome::ArtifactSubmitted {
        blob,
        original:
            MutationOutcome::Unknown {
                operation_id,
                reconcile_key,
                ..
            },
    } = result
    else {
        panic!("completed blob or original uncertainty was erased")
    };
    let BlobMaterialization::Finished(MutationOutcome::Committed { value, .. }) = *blob else {
        panic!("completed blob was erased")
    };
    assert_eq!(value.blob, store.blob());
    assert_eq!(operation_id.as_str(), "artifact-op");
    assert_eq!(reconcile_key.operation_id.as_str(), "artifact-op");
    assert_eq!(
        store
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|value| **value == "publish")
            .count(),
        1
    );
}

#[test]
fn multiple_chunks_preserve_offsets_and_known_chunk_budget_rejects_before_begin() {
    let record = record_named(&"x".repeat(140_000));
    let plan = plan(&record);
    let store = MemoryArtifacts::new(Scenario::Fresh, &plan);
    assert!(matches!(
        ready(plan.execute(&store, &call())),
        RecordPublicationOutcome::ArtifactSubmitted { .. }
    ));
    assert_eq!(*store.bytes.lock().unwrap(), record.bytes());
    assert_eq!(
        store
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|value| **value == "append")
            .count(),
        3
    );
    let store = MemoryArtifacts::new(Scenario::Fresh, &plan);
    let mut limited = call();
    limited
        .budget
        .limits
        .insert(StandardScalars.name("store.chunks".into()).unwrap(), 2);
    assert!(
        matches!(ready(plan.execute(&store, &limited)), RecordPublicationOutcome::InvalidInput(cause) if cause.code == CodecErrorCode::ResourceLimit)
    );
    assert_eq!(
        *store.log.lock().unwrap(),
        ["lookup-artifact", "lookup-blob"]
    );
}

#[test]
fn original_accepted_prefixes_resume_without_resending_and_still_require_finish() {
    let record = record_named(&"x".repeat(140_000));
    let plan = plan(&record);
    for (scenario, expected_appends) in [
        (Scenario::PartialPrefix, 2),
        (Scenario::CompletePrefix, 0),
        (Scenario::AdvancedPrefix, 2),
    ] {
        let store = MemoryArtifacts::new(scenario, &plan);
        let result = ready(plan.execute(&store, &call()));
        if matches!(scenario, Scenario::CompletePrefix) {
            assert!(matches!(
                result,
                RecordPublicationOutcome::ArtifactSubmitted {
                    blob,
                    ..
                } if matches!(*blob, BlobMaterialization::Finished(MutationOutcome::Unchanged { .. }))
            ));
        } else {
            assert!(matches!(
                result,
                RecordPublicationOutcome::ArtifactSubmitted { .. }
            ));
        }
        assert_eq!(*store.bytes.lock().unwrap(), record.bytes());
        let log = store.log.lock().unwrap();
        assert_eq!(
            log.iter().filter(|value| **value == "append").count(),
            expected_appends
        );
        assert_eq!(log.iter().filter(|value| **value == "begin").count(), 1);
        assert_eq!(log.iter().filter(|value| **value == "finish").count(), 1);
        assert_eq!(log.iter().filter(|value| **value == "publish").count(), 1);
    }
}

#[test]
fn impossible_or_stalled_prefixes_stop_without_finish_abort_or_publication() {
    let record = record_named(&"x".repeat(140_000));
    let plan = plan(&record);
    for scenario in [Scenario::InvalidInitialProgress, Scenario::StalledProgress] {
        let store = MemoryArtifacts::new(scenario, &plan);
        assert!(matches!(
            ready(plan.execute(&store, &call())),
            RecordPublicationOutcome::InvalidProgress { .. }
        ));
        let log = store.log.lock().unwrap();
        assert!(!log.contains(&"finish"));
        assert!(!log.contains(&"publish"));
        assert_eq!(log.iter().filter(|value| **value == "begin").count(), 1);
        assert_eq!(
            log.iter().filter(|value| **value == "append").count(),
            usize::from(matches!(scenario, Scenario::StalledProgress))
        );
    }
}
