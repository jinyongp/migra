use super::*;
use crate::{
    execution::{AuthorizationQuery, HandleIssuer},
    foundation::PortFuture,
    planning,
    storage::*,
};
use migra_contracts::{self as w, management_result::*, registry::BuiltinRegistry, storage::*};
use std::{
    future::Future,
    sync::Mutex,
    task::{Context, Poll, Waker},
};

fn id<T>(value: &str) -> Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn revision(value: &str) -> Revision {
    StandardScalars.revision(value.into()).unwrap()
}
fn name(value: &str) -> Name {
    StandardScalars.name(value.into()).unwrap()
}
fn timestamp() -> Timestamp {
    StandardScalars
        .timestamp("2026-11-04T00:00:00Z".into())
        .unwrap()
}
fn ready<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future)
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("pure fixture suspended"),
    }
}
struct Fixture {
    context: UseCaseContext,
    project: ProjectId,
    request: RequestId,
    operation: OperationId,
    meaning: Digest,
    input: ArtifactRef,
}
impl Fixture {
    fn new() -> Self {
        let input = raw_core::artifact(&w::ArtifactRef {
            kind: "migra.source_closure".into(),
            format_revision: 1,
            digest: w::codec::sha256(b"fixture"),
            byte_length: w::UInt64Decimal("7".into()),
        })
        .unwrap();
        Self {
            context: UseCaseContext {
                call: CallContext {
                    correlation_id: id("inv"),
                    deadline: None,
                    budget: Budget {
                        limits: Default::default(),
                    },
                },
                auth: HandleIssuer::create().issue_authorization(()),
                actor: ActorScope {
                    actor: id("actor"),
                    principal: id("principal"),
                    issuer: id("issuer"),
                    audience: "fixture".into(),
                    policy: input.clone(),
                    policy_revision: revision("policy-r1"),
                },
            },
            project: id("project"),
            request: id("request"),
            operation: id("operation"),
            meaning: StandardScalars
                .digest(name("fixture/meaning/1"), DigestAlgorithm::Sha256, [1; 32])
                .unwrap(),
            input,
        }
    }
    fn original(&self) -> ExpectedManagementResult<'_> {
        ExpectedManagementResult {
            project_id: &self.project,
            request_id: &self.request,
            operation_id: &self.operation,
            meaning_digest: &self.meaning,
            command: ManagementResultCommand::EnvUpdate,
            input_closure: &self.input,
        }
    }
    fn template(&self) -> ManagementResultRecord {
        let key = ManagementRecordKey::Environment {
            id: w::OpaqueId("env".into()),
        };
        ManagementResultRecord {
            kind: ManagementResultKind::ManagementResult,
            format_revision: w::cli::FormatRevisionOne(1),
            project_id: w::OpaqueId("project".into()),
            request_id: w::OpaqueId("request".into()),
            operation_id: w::OpaqueId("operation".into()),
            commit_operation_id: commit_operation(&w::OpaqueId("operation".into())).unwrap(),
            meaning_digest: w::semantic_json::digest(&self.meaning, "fixture/meaning/1").unwrap(),
            command: ManagementResultCommand::EnvUpdate,
            input_closure: w::semantic_json::artifact_ref(&self.input).unwrap(),
            request_revision: w::Revision("request-r1".into()),
            writes: vec![],
            read_conditions: vec![ManagementReadCondition {
                key: key.clone(),
                expected: ManagementExpectedRevision::Exact {
                    revision: w::Revision("env-r7".into()),
                },
            }],
            revision: ManagementRevisionSource::Observed {
                key,
                revision: w::Revision("env-r7".into()),
            },
            resource: w::Nullable::Null,
        }
    }
    fn entry(&self, revision_value: &str) -> ProjectRequestEntry {
        ProjectRequestEntry {
            record: planning::ProjectRequestRecord {
                request_id: self.request.clone(),
                meaning_digest: self.meaning.clone(),
                workflow: ProjectRequestWorkflow::Management {
                    command_id: name("env_update"),
                },
                state: ProjectRequestState::Prepared {
                    operation_id: self.operation.clone(),
                    closure: self.input.clone(),
                    compile_attempt: None,
                },
            },
            revision: revision(revision_value),
        }
    }
}
struct Authorization<'a> {
    fixture: &'a Fixture,
    denied: bool,
    calls: &'a Mutex<Vec<&'static str>>,
}
impl AuthorizationPort for Authorization<'_> {
    fn snapshot<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        panic!("snapshot")
    }
    fn authorize<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        panic!("authorize")
    }
    fn revalidate<'a>(
        &'a self,
        request: AuthorizationRecheck<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        self.calls.lock().unwrap().push("authorization");
        let stamp = ObservationStamp {
            observed_at: timestamp(),
            evidence: vec![self.fixture.input.clone()],
        };
        let snapshot = Box::new(AuthorizationSnapshot {
            actor: self.fixture.context.actor.clone(),
            scope: request.scope.clone(),
            actions: request.actions.clone(),
            rules: vec![],
            trust: CheckResult::Satisfied {
                stamp: stamp.clone(),
            },
            revocation: CheckResult::Satisfied {
                stamp: stamp.clone(),
            },
            revocation_revision: revision("auth-r1"),
            evaluated_at: timestamp(),
            source_policy: self.fixture.input.clone(),
            stamp,
        });
        let value = if self.denied {
            AuthorizationDecision::Denied {
                snapshot,
                verdict: DeniedVerdict::Deny {
                    diagnostics: vec![],
                },
            }
        } else {
            AuthorizationDecision::Allowed {
                handle: HandleIssuer::create().issue_authorization(()),
                snapshot,
                verdict: Box::new(PermitVerdict {
                    scope: request.scope,
                    actions: request.actions,
                }),
            }
        };
        Box::pin(std::future::ready(Ok(value)))
    }
}
struct Store<'a> {
    calls: &'a Mutex<Vec<&'static str>>,
    observation: Mutex<Option<crate::storage::StoreOperationObservation>>,
    entry: Mutex<Option<ProjectRequestEntry>>,
    batch: Mutex<Option<ProjectRecordBatch>>,
    result: Mutex<Option<MutationOutcome<ProjectBatchResult>>>,
}
impl ProjectStorePort for Store<'_> {
    fn read(
        &self,
        _: ProjectRecordRead,
    ) -> PortFuture<'_, Result<Option<ProjectRecord>, PortError>> {
        panic!("read")
    }
    fn compare_put(&self, _: ProjectRecordWrite) -> PortFuture<'_, MutationOutcome<ProjectRecord>> {
        panic!("put")
    }
    fn read_by_name(
        &self,
        _: ProjectNameRead,
    ) -> PortFuture<'_, Result<ProjectNameLookup, PortError>> {
        panic!("name")
    }
    fn scan(&self, _: ProjectRecordScan) -> PortFuture<'_, Result<ProjectRecordPage, PortError>> {
        panic!("scan")
    }
    fn reserve_request(
        &self,
        _: ProjectRequestReserve,
    ) -> PortFuture<'_, MutationOutcome<ProjectRequestEntry>> {
        panic!("reserve")
    }
    fn resolve_operation(
        &self,
        operation: OperationId,
        _: CallContext,
    ) -> PortFuture<'_, Result<crate::storage::StoreOperationObservation, PortError>> {
        self.calls.lock().unwrap().push("original");
        assert_eq!(
            operation.as_str(),
            commit_operation(&w::OpaqueId("operation".into()))
                .unwrap()
                .0
        );
        Box::pin(std::future::ready(Ok(self
            .observation
            .lock()
            .unwrap()
            .take()
            .unwrap())))
    }
    fn lookup_request(
        &self,
        _: ProjectId,
        _: RequestId,
        _: CallContext,
    ) -> PortFuture<'_, Result<Option<ProjectRequestEntry>, PortError>> {
        self.calls.lock().unwrap().push("request");
        Box::pin(std::future::ready(Ok(self.entry.lock().unwrap().take())))
    }
    fn compare_batch(
        &self,
        batch: ProjectRecordBatch,
    ) -> PortFuture<'_, MutationOutcome<ProjectBatchResult>> {
        self.calls.lock().unwrap().push("batch");
        *self.batch.lock().unwrap() = Some(batch);
        Box::pin(std::future::ready(
            self.result.lock().unwrap().take().unwrap(),
        ))
    }
}
fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
    BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap()
}
fn limits() -> w::commands::CodecLimits {
    w::commands::CodecLimits {
        max_bytes: w::UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: w::UInt64Decimal("65536".into()),
    }
}
#[test]
fn unchanged_business_result_still_commits_completion_with_original_read_and_request_fences() {
    let fixture = Fixture::new();
    let calls = Mutex::new(vec![]);
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, name("fixture/meaning/1")).unwrap();
    let frozen = codec.freeze(&fixture.template(), limits()).unwrap();
    let completion = codec
        .completion(&frozen, &fixture.original(), &timestamp())
        .unwrap();
    let error = PortError {
        code: ErrorCode::Conflict,
        diagnostics: vec![],
        retry: Retry::AfterInput,
        phase: Phase::BeforeDispatch,
    };
    let store = Store {
        calls: &calls,
        observation: Mutex::new(Some(crate::storage::StoreOperationObservation::NotRecorded)),
        entry: Mutex::new(Some(fixture.entry("request-r1"))),
        batch: Mutex::new(None),
        result: Mutex::new(Some(MutationOutcome::Rejected {
            error: error.clone(),
        })),
    };
    let auth = Authorization {
        fixture: &fixture,
        denied: false,
        calls: &calls,
    };
    let output = ready(
        ManagementCommit {
            expected_generation: None,
            project: &store,
            authorization: &auth,
        }
        .execute(
            &fixture.context,
            &codec,
            &frozen,
            fixture.original(),
            &completion,
            vec![vec![id("completion-pin")]],
        ),
    );
    assert!(
        matches!(output, Ok(ManagementCommitOutcome::Submitted(MutationOutcome::Rejected { error: value })) if value == error)
    );
    assert_eq!(
        *calls.lock().unwrap(),
        ["authorization", "original", "request", "batch"]
    );
    let batch = store.batch.lock().unwrap().take().unwrap();
    assert_eq!(batch.writes.len(), 1);
    assert_eq!(batch.read_conditions.len(), 2);
    assert_eq!(
        batch.writes[0].payload,
        raw_core::artifact(completion.artifact()).unwrap()
    );
    assert_eq!(
        batch.writes[0].runtime_pin_ids[0].as_str(),
        "completion-pin"
    );
    assert_eq!(batch.writes[0].operation_id, batch.operation_id);
    assert_eq!(
        batch.writes[0].expected,
        migra_core::ExpectedRevision::Exact {
            revision: revision("request-r1")
        }
    );
    assert_eq!(
        batch.read_conditions[0].expected,
        w::storage::ExpectedRevision::Exact {
            revision: w::Revision("env-r7".into())
        }
    );
}
#[test]
fn original_unknown_denial_and_changed_request_each_stop_without_another_batch() {
    for case in 0..3 {
        let fixture = Fixture::new();
        let calls = Mutex::new(vec![]);
        let registry = registry();
        let codec = ManagementResultCodec::new(&registry, name("fixture/meaning/1")).unwrap();
        let frozen = codec.freeze(&fixture.template(), limits()).unwrap();
        let completion = codec
            .completion(&frozen, &fixture.original(), &timestamp())
            .unwrap();
        let observation = if case == 0 {
            crate::storage::StoreOperationObservation::Unknown {
                operation_id: id("original-commit"),
                evidence_refs: vec![fixture.input.clone()],
                partial: None,
            }
        } else {
            crate::storage::StoreOperationObservation::NotRecorded
        };
        let store = Store {
            calls: &calls,
            observation: Mutex::new(Some(observation)),
            entry: Mutex::new(Some(fixture.entry("request-r2"))),
            batch: Mutex::new(None),
            result: Mutex::new(None),
        };
        let auth = Authorization {
            fixture: &fixture,
            denied: case == 1,
            calls: &calls,
        };
        let output = ready(
            ManagementCommit {
                expected_generation: None,
                project: &store,
                authorization: &auth,
            }
            .execute(
                &fixture.context,
                &codec,
                &frozen,
                fixture.original(),
                &completion,
                vec![vec![]],
            ),
        );
        match case {
            0 => assert!(
                matches!(output, Ok(ManagementCommitOutcome::Original(original)) if matches!(original.as_ref(), crate::storage::StoreOperationObservation::Unknown { operation_id, .. } if operation_id.as_str() == "original-commit"))
            ),
            1 => assert!(matches!(
                output,
                Err(ManagementCommitFailure::AuthorizationDenied { .. })
            )),
            _ => assert!(matches!(
                output,
                Ok(ManagementCommitOutcome::RequestChanged(Some(_)))
            )),
        }
        assert!(store.batch.lock().unwrap().is_none());
        assert_eq!(
            *calls.lock().unwrap(),
            match case {
                0 => vec!["authorization", "original"],
                1 => vec!["authorization"],
                _ => vec!["authorization", "original", "request"],
            }
        );
    }
}

#[test]
fn entity_name_and_completion_are_submitted_together_and_native_uncertainty_survives() {
    for unknown in [false, true] {
        let fixture = Fixture::new();
        let calls = Mutex::new(vec![]);
        let registry = registry();
        let codec = ManagementResultCodec::new(&registry, name("fixture/meaning/1")).unwrap();
        let records = w::environment_records::EnvironmentRecordCodec::new(&registry);
        let environment = records
            .environment(
                &w::cli::EnvironmentRecord {
                    kind: w::cli::EnvironmentRecordKind::EnvironmentRecord,
                    format_revision: w::cli::FormatRevisionOne(1),
                    id: w::OpaqueId("env".into()),
                    state: w::cli::EnvironmentState::Active {
                        name: "customer/预览-42".into(),
                        binding_ids: vec![],
                    },
                },
                limits(),
            )
            .unwrap();
        let index = records
            .name(
                &EnvironmentNameIndexRecord {
                    kind: EnvironmentNameKind::EnvironmentName,
                    format_version: 1,
                    name: "customer/预览-42".into(),
                    environment_id: w::OpaqueId("env".into()),
                    state: UniqueIndexState::Bound {},
                },
                limits(),
            )
            .unwrap();
        let key = ManagementRecordKey::Environment {
            id: w::OpaqueId("env".into()),
        };
        let mut template = fixture.template();
        template.command = ManagementResultCommand::EnvCreate;
        template.read_conditions.clear();
        template.revision = ManagementRevisionSource::Written { key: key.clone() };
        template.writes = vec![
            ManagementWrittenRecord {
                key,
                schema: environment.schema().clone(),
                payload: environment.artifact().clone(),
                references: vec![],
                expected: ManagementExpectedRevision::Absent {},
            },
            ManagementWrittenRecord {
                key: ManagementRecordKey::EnvironmentName {
                    name: "customer/预览-42".into(),
                },
                schema: index.schema().clone(),
                payload: index.artifact().clone(),
                references: vec![],
                expected: ManagementExpectedRevision::Absent {},
            },
        ];
        let frozen = codec.freeze(&template, limits()).unwrap();
        let mut original = fixture.original();
        original.command = ManagementResultCommand::EnvCreate;
        let completion = codec.completion(&frozen, &original, &timestamp()).unwrap();
        let mut entry = fixture.entry("request-r1");
        entry.record.workflow = ProjectRequestWorkflow::Management {
            command_id: name("env_create"),
        };
        let native_result = if unknown {
            MutationOutcome::Unknown {
                operation_id: id("native-original"),
                evidence_refs: vec![],
                reconcile_key: Box::new(ReconcileKey {
                    authority: fixture.input.clone(),
                    operation_id: id("native-original"),
                    request_id: fixture.request.clone(),
                    meaning_digest: fixture.meaning.clone(),
                }),
            }
        } else {
            MutationOutcome::Committed {
                value: ProjectBatchResult {
                    records: vec![],
                    revision: w::Revision("catalog-932".into()),
                },
                revision: revision("catalog-932"),
            }
        };
        let store = Store {
            calls: &calls,
            observation: Mutex::new(Some(crate::storage::StoreOperationObservation::NotRecorded)),
            entry: Mutex::new(Some(entry)),
            batch: Mutex::new(None),
            result: Mutex::new(Some(native_result)),
        };
        let auth = Authorization {
            fixture: &fixture,
            denied: false,
            calls: &calls,
        };
        let output = ready(
            ManagementCommit {
                expected_generation: None,
                project: &store,
                authorization: &auth,
            }
            .execute(
                &fixture.context,
                &codec,
                &frozen,
                original,
                &completion,
                vec![
                    vec![id("entity-pin")],
                    vec![id("name-pin")],
                    vec![id("completion-pin")],
                ],
            ),
        );
        if unknown {
            assert!(
                matches!(output, Ok(ManagementCommitOutcome::Submitted(MutationOutcome::Unknown { operation_id, reconcile_key, .. })) if operation_id.as_str() == "native-original" && reconcile_key.operation_id == operation_id)
            );
        } else {
            assert!(
                matches!(output, Ok(ManagementCommitOutcome::Submitted(MutationOutcome::Committed { revision: value, .. })) if value.as_str() == "catalog-932")
            );
        }
        let batch = store.batch.lock().unwrap().take().unwrap();
        assert_eq!(batch.writes.len(), 3);
        assert_eq!(batch.writes[0].key, *environment.key());
        assert_eq!(batch.writes[1].key, *index.key());
        assert!(matches!(
            batch.writes[2].key,
            ProjectRecordKey::RequestReceipt { .. }
        ));
        for write in &batch.writes {
            assert_eq!(write.operation_id, batch.operation_id);
            assert_eq!(write.project_id, fixture.project);
        }
        // The controller deliberately returns native facts. An incomplete
        // fixture batch above cannot become user success without codec.bind.
        assert_eq!(
            *calls.lock().unwrap(),
            ["authorization", "original", "request", "batch"]
        );
    }
}
