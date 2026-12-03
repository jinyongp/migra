use super::*;
use crate::{execution::*, foundation::*, storage::*};
use migra_contracts::{
    cli::*,
    environment_records::EnvironmentRecordCodec,
    protocol::ProtocolCodec,
    storage::{
        ArtifactPublication, EnvironmentNameKind, ProjectBatchResult, ProjectRecordPage,
        ResourceSubject,
    },
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use std::{
    collections::VecDeque,
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

fn ready<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future)
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("pure fixture suspended"),
    }
}
fn id<T>(value: &str) -> c::Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn rev() -> w::Revision {
    w::Revision("observed-revision".into())
}
fn artifact() -> c::ArtifactRef {
    w::raw_core::artifact(&w::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: w::codec::sha256(b"policy"),
        byte_length: w::UInt64Decimal("6".into()),
    })
    .unwrap()
}
fn context() -> UseCaseContext {
    UseCaseContext {
        call: CallContext {
            correlation_id: id("invocation"),
            deadline: None,
            budget: c::Budget {
                limits: [
                    ("store.artifact_bytes", 1_048_576),
                    ("store.read_bytes", 3_145_728),
                    ("store.entries", 32),
                    ("store.document_items", 65_536),
                    ("store.document_depth", 64),
                ]
                .into_iter()
                .map(|(key, value)| (StandardScalars.name(key.into()).unwrap(), value))
                .collect(),
            },
        },
        auth: HandleIssuer::create().issue_authorization(()),
        actor: ActorScope {
            actor: id("actor"),
            principal: id("principal"),
            issuer: id("issuer"),
            audience: "local".into(),
            policy: artifact(),
            policy_revision: StandardScalars.revision("policy-revision".into()).unwrap(),
        },
    }
}
struct Auth {
    actor: ActorScope,
    deny: bool,
}
impl AuthorizationPort for Auth {
    fn snapshot<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<c::AuthorizationSnapshot, PortError>> {
        panic!("revalidate required")
    }
    fn authorize<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        panic!("revalidate required")
    }
    fn revalidate<'a>(
        &'a self,
        request: AuthorizationRecheck<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        let stamp = c::ObservationStamp {
            observed_at: StandardScalars
                .timestamp("2026-11-04T00:00:00Z".into())
                .unwrap(),
            evidence: vec![],
        };
        let snapshot = Box::new(c::AuthorizationSnapshot {
            actor: self.actor.clone(),
            scope: request.scope.clone(),
            actions: request.actions.clone(),
            rules: vec![],
            trust: c::CheckResult::Satisfied {
                stamp: stamp.clone(),
            },
            revocation: c::CheckResult::Satisfied {
                stamp: stamp.clone(),
            },
            revocation_revision: StandardScalars.revision("revocation".into()).unwrap(),
            evaluated_at: stamp.observed_at.clone(),
            source_policy: artifact(),
            stamp,
        });
        let decision = if self.deny {
            AuthorizationDecision::Denied {
                snapshot,
                verdict: DeniedVerdict::Deny {
                    diagnostics: vec![],
                },
            }
        } else {
            AuthorizationDecision::Allowed {
                snapshot,
                handle: HandleIssuer::create().issue_authorization(()),
                verdict: Box::new(PermitVerdict {
                    scope: request.scope,
                    actions: request.actions,
                }),
            }
        };
        Box::pin(std::future::ready(Ok(decision)))
    }
}
#[derive(Default)]
struct Store {
    bodies: Mutex<Vec<(w::ArtifactRef, Vec<u8>)>>,
    row: Mutex<Option<ProjectRecord>>,
    lookup: Mutex<Option<ProjectNameLookup>>,
    additional_lookups: Mutex<VecDeque<ProjectNameLookup>>,
    page: Mutex<Option<ProjectRecordPage>>,
    scanned: Mutex<Vec<ProjectRecordScan>>,
    selected: Mutex<Vec<ProjectUniqueSelector>>,
    reads: AtomicUsize,
    closes: Arc<AtomicUsize>,
    bad_offset: bool,
    close_error: bool,
}
fn port_error() -> PortError {
    PortError {
        code: c::ErrorCode::IntegrityFailed,
        diagnostics: vec![],
        retry: c::Retry::Never,
        phase: c::Phase::Observation,
    }
}
struct Reader {
    bytes: Vec<u8>,
    bad_offset: bool,
    close_error: bool,
    closes: Arc<AtomicUsize>,
}
impl ArtifactReader for Reader {
    fn read(&mut self, range: ReadRange) -> PortFuture<'_, Result<ReadChunk, PortError>> {
        let start = range.offset as usize;
        let end = self.bytes.len().min(start + range.max_bytes as usize);
        Box::pin(std::future::ready(Ok(ReadChunk {
            offset: range.offset + u64::from(self.bad_offset),
            bytes: self.bytes[start..end].to_vec(),
            end: end == self.bytes.len(),
        })))
    }
    fn close(self: Box<Self>) -> PortFuture<'static, Result<(), PortError>> {
        self.closes.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::ready(if self.close_error {
            Err(port_error())
        } else {
            Ok(())
        }))
    }
}
impl ArtifactStorePort for Store {
    fn open_artifact(
        &self,
        request: ArtifactReadRequest,
    ) -> PortFuture<'_, Result<Box<dyn ArtifactReader>, PortError>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let reference = w::semantic_json::artifact_ref(&request.artifact).unwrap();
        let bytes = self
            .bodies
            .lock()
            .unwrap()
            .iter()
            .find(|(key, _)| key == &reference)
            .expect("exact requested artifact")
            .1
            .clone();
        Box::pin(std::future::ready(Ok(Box::new(Reader {
            bytes,
            bad_offset: self.bad_offset,
            close_error: self.close_error,
            closes: self.closes.clone(),
        })
            as Box<dyn ArtifactReader>)))
    }
    fn open_blob(
        &self,
        _: BlobReadRequest,
    ) -> PortFuture<'_, Result<Box<dyn ArtifactReader>, PortError>> {
        panic!("no blob fallback")
    }
    fn begin_blob(&self, _: UploadBegin) -> PortFuture<'_, Result<Box<dyn BlobUpload>, PortError>> {
        panic!("no upload")
    }
    fn publish(
        &self,
        _: ArtifactPublishRequest,
    ) -> PortFuture<'_, MutationOutcome<ArtifactPublication>> {
        panic!("no publication")
    }
    fn resolve_operation(
        &self,
        _: c::OperationId,
        _: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>> {
        panic!("no operation")
    }
}
impl ProjectStorePort for Store {
    fn read(
        &self,
        _: ProjectRecordRead,
    ) -> PortFuture<'_, Result<Option<ProjectRecord>, PortError>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::ready(Ok(self.row.lock().unwrap().clone())))
    }
    fn read_by_name(
        &self,
        request: ProjectNameRead,
    ) -> PortFuture<'_, Result<ProjectNameLookup, PortError>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.selected.lock().unwrap().push(request.selector);
        Box::pin(std::future::ready(Ok(self
            .lookup
            .lock()
            .unwrap()
            .take()
            .or_else(|| self.additional_lookups.lock().unwrap().pop_front())
            .expect("controlled snapshot lookup"))))
    }
    fn compare_put(&self, _: ProjectRecordWrite) -> PortFuture<'_, MutationOutcome<ProjectRecord>> {
        panic!("no writes")
    }
    fn compare_batch(
        &self,
        _: ProjectRecordBatch,
    ) -> PortFuture<'_, MutationOutcome<ProjectBatchResult>> {
        panic!("no writes")
    }
    fn scan(
        &self,
        request: ProjectRecordScan,
    ) -> PortFuture<'_, Result<ProjectRecordPage, PortError>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.scanned.lock().unwrap().push(request);
        Box::pin(std::future::ready(Ok(self
            .page
            .lock()
            .unwrap()
            .take()
            .expect("controlled page"))))
    }
    fn resolve_operation(
        &self,
        _: c::OperationId,
        _: CallContext,
    ) -> PortFuture<'_, Result<StoreOperationObservation, PortError>> {
        panic!("no operation")
    }
    fn lookup_request(
        &self,
        _: c::ProjectId,
        _: c::RequestId,
        _: CallContext,
    ) -> PortFuture<'_, Result<Option<ProjectRequestEntry>, PortError>> {
        panic!("no request")
    }
    fn reserve_request(
        &self,
        _: ProjectRequestReserve,
    ) -> PortFuture<'_, MutationOutcome<ProjectRequestEntry>> {
        panic!("no reservation")
    }
}
#[test]
fn target_metadata_requires_exact_name_join_and_preserves_page_boundary() {
    use crate::management::target_read::{TargetReadFailure, TargetReader};
    for scenario in ["valid", "changed", "foreign", "denied", "identity"] {
        let registry = registry();
        let store = Store::default();
        let context = context();
        let auth = Auth {
            actor: context.actor.clone(),
            deny: scenario == "denied",
        };
        let mut target = TargetRecord {
            kind: TargetRecordKind::TargetRecord,
            format_revision: FormatRevisionOne(1),
            id: w::OpaqueId("target-1".into()),
            state: TargetState::Active {
                name: "tenant/고객 α".into(),
                adapter_id: "postgres".into(),
                connection_ref: "orders".into(),
                connection_snapshot: target_fixture_ref(),
                connection_revision: rev(),
                scope_snapshots: vec![],
                identity_observation: None,
            },
        };
        if scenario == "identity" {
            let TargetState::Active {
                identity_observation,
                ..
            } = &mut target.state
            else {
                unreachable!()
            };
            *identity_observation = Some(target_fixture_ref());
        }
        let row = fixed_record(
            &registry,
            &store,
            ProjectRecordKey::Target {
                id: target.id.clone(),
            },
            &serde_json::to_value(&target).unwrap(),
            "migra.target_record",
        );
        let index = fixed_record(
            &registry,
            &store,
            ProjectRecordKey::TargetName {
                name: "tenant/고객 α".into(),
            },
            &serde_json::to_value(w::storage::TargetNameIndexRecord {
                kind: w::storage::TargetNameKind::TargetName,
                format_version: 1,
                name: "tenant/고객 α".into(),
                target_id: w::OpaqueId(
                    if scenario == "foreign" {
                        "other-target"
                    } else {
                        "target-1"
                    }
                    .into(),
                ),
                state: UniqueIndexState::Bound {},
            })
            .unwrap(),
            "migra.target_name",
        );
        *store.lookup.lock().unwrap() = Some(ProjectNameLookup::Bound {
            index,
            record: Box::new(row.clone()),
            generation: if scenario == "changed" {
                w::Revision("changed-generation".into())
            } else {
                rev()
            },
        });
        *store.page.lock().unwrap() = Some(ProjectRecordPage {
            items: vec![row],
            generation: rev(),
            next_cursor: Some(w::OpaqueId("opaque-next".into())),
            coverage: target_fixture_ref(),
        });
        let reader = TargetReader {
            project: &store,
            artifacts: &store,
            authorization: &auth,
            registry: &registry,
        };
        let result = ready(reader.list(&context, &id("project"), 1, None));
        match scenario {
            "valid" => {
                let page = result.unwrap_or_else(|_| panic!("valid target"));
                assert_eq!(page.items[0].name, "tenant/고객 α");
                assert!(matches!(page.items[0].observed_identity, w::Nullable::Null));
                assert_eq!(page.next_cursor.unwrap().0, "opaque-next");
                assert_eq!(
                    store.selected.lock().unwrap().as_slice(),
                    &[ProjectUniqueSelector::TargetName {
                        name: "tenant/고객 α".into()
                    }]
                );
            }
            "changed" => assert!(matches!(result, Err(TargetReadFailure::ObservationChanged))),
            "foreign" => assert!(matches!(result, Err(TargetReadFailure::InvalidObservation))),
            "denied" => {
                assert!(matches!(
                    result,
                    Err(TargetReadFailure::AuthorizationDenied { .. })
                ));
                assert_eq!(store.reads.load(Ordering::Relaxed), 0);
            }
            "identity" => assert!(matches!(
                result,
                Err(TargetReadFailure::UnsupportedObservation)
            )),
            _ => unreachable!(),
        }
    }
}

fn target_fixture_ref() -> w::ArtifactRef {
    w::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: w::codec::sha256(b"policy"),
        byte_length: w::UInt64Decimal("6".into()),
    }
}

#[test]
fn context_selection_is_worktree_scoped_and_never_fabricates_defaults() {
    use crate::management::context_read::ContextReader;
    for scenario in [
        "set",
        "cleared",
        "absent",
        "foreign-worktree",
        "foreign-project",
        "denied",
        "invalid-selection",
    ] {
        let registry = registry();
        let store = Store::default();
        let context = context();
        let auth = Auth {
            actor: context.actor.clone(),
            deny: scenario == "denied",
        };
        let selection = SelectionInput {
            env: Some(
                if scenario == "invalid-selection" {
                    ""
                } else {
                    "客户/preview β"
                }
                .into(),
            ),
            ..Default::default()
        };
        let record = ContextRecord {
            kind: ContextRecordKind::ContextRecord,
            format_revision: FormatRevisionOne(1),
            project_id: w::OpaqueId(
                if scenario == "foreign-project" {
                    "foreign"
                } else {
                    "project"
                }
                .into(),
            ),
            worktree_id: w::OpaqueId(
                if scenario == "foreign-worktree" {
                    "other-worktree"
                } else {
                    "worktree"
                }
                .into(),
            ),
            state: if scenario == "cleared" {
                ContextState::Cleared {
                    removal: RemovalPayload {
                        previous: target_fixture_ref(),
                        request_id: w::OpaqueId("request".into()),
                        operation_id: w::OpaqueId("operation".into()),
                        evidence_refs: vec![target_fixture_ref()],
                    },
                }
            } else {
                ContextState::Set {
                    selection: selection.clone(),
                }
            },
        };
        let row = fixed_record(
            &registry,
            &store,
            ProjectRecordKey::Context {
                id: w::OpaqueId("context".into()),
            },
            &serde_json::to_value(record).unwrap(),
            "migra.context_record",
        );
        let index = fixed_record(
            &registry,
            &store,
            ProjectRecordKey::ContextForWorktree {
                worktree_id: w::OpaqueId("worktree".into()),
            },
            &serde_json::to_value(w::storage::ContextForWorktreeIndexRecord {
                kind: w::storage::WorktreeContextKind::WorktreeContext,
                format_version: 1,
                worktree_id: w::OpaqueId("worktree".into()),
                context_id: w::OpaqueId("context".into()),
                state: UniqueIndexState::Bound {},
            })
            .unwrap(),
            "migra.worktree_context",
        );
        *store.lookup.lock().unwrap() = Some(if scenario == "absent" {
            ProjectNameLookup::Absent { generation: rev() }
        } else {
            ProjectNameLookup::Bound {
                index,
                record: Box::new(row),
                generation: rev(),
            }
        });
        let reader = ContextReader {
            project: &store,
            artifacts: &store,
            authorization: &auth,
            registry: &registry,
        };
        let result = ready(reader.show(&context, &id("project"), &id("worktree")));
        match scenario {
            "cleared" => {
                let view = result.unwrap_or_else(|_| panic!("retained cleared context"));
                assert_eq!(view.selection, SelectionInput::default());
                assert_eq!(view.origin, ContextOrigin::Worktree);
                assert_eq!(view.revision, w::Nullable::Value(rev()));
            }
            "set" => {
                let view = result.unwrap_or_else(|_| panic!("valid selection"));
                assert_eq!(view.selection, selection);
                assert_eq!(view.origin, ContextOrigin::Worktree);
                assert_eq!(view.revision, w::Nullable::Value(rev()));
            }
            "absent" => {
                let view = result.unwrap_or_else(|_| panic!("absent selection"));
                assert_eq!(view.origin, ContextOrigin::Absent);
                assert_eq!(view.selection, SelectionInput::default());
                assert_eq!(view.revision, w::Nullable::Null);
                assert_eq!(store.closes.load(Ordering::Relaxed), 0);
            }
            "denied" => {
                assert!(matches!(
                    result,
                    Err(EnvironmentReadFailure::AuthorizationDenied { .. })
                ));
                assert_eq!(store.reads.load(Ordering::Relaxed), 0);
            }
            _ => assert!(matches!(
                result,
                Err(EnvironmentReadFailure::InvalidObservation)
            )),
        }
    }
}
fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
    BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap()
}
fn fixtures<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    store: &Store,
    name: &str,
) -> (ProjectRecord, ProjectRecord) {
    fixtures_with_bindings(registry, store, name, vec![])
}
fn fixtures_with_bindings<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    store: &Store,
    name: &str,
    binding_ids: Vec<w::OpaqueId>,
) -> (ProjectRecord, ProjectRecord) {
    let codec = EnvironmentRecordCodec::new(registry);
    let bounds = limits(&context().call).unwrap_or_else(|_| panic!("limits"));
    let entity = codec
        .environment(
            &EnvironmentRecord {
                kind: EnvironmentRecordKind::EnvironmentRecord,
                format_revision: FormatRevisionOne(1),
                id: w::OpaqueId("environment".into()),
                state: EnvironmentState::Active {
                    name: name.into(),
                    binding_ids,
                },
            },
            bounds.clone(),
        )
        .unwrap();
    let claim = codec
        .name(
            &EnvironmentNameIndexRecord {
                kind: EnvironmentNameKind::EnvironmentName,
                format_version: 1,
                name: name.into(),
                environment_id: w::OpaqueId("environment".into()),
                state: UniqueIndexState::Bound {},
            },
            bounds,
        )
        .unwrap();
    let row = |frozen: &w::environment_records::FrozenEnvironmentRecord| {
        store
            .bodies
            .lock()
            .unwrap()
            .push((frozen.artifact().clone(), frozen.bytes().to_vec()));
        ProjectRecord {
            key: frozen.key().clone(),
            schema: frozen.schema().clone(),
            payload: frozen.artifact().clone(),
            references: vec![],
            revision: rev(),
        }
    };
    (row(&entity), row(&claim))
}

fn fixed_record<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    store: &Store,
    key: ProjectRecordKey,
    value: &serde_json::Value,
    kind: &str,
) -> ProjectRecord {
    let canonical = w::codec::canonical_json(
        &format!(
            "migra/{}/1/jcs-rfc8785-v1",
            kind.strip_prefix("migra.").unwrap()
        ),
        value,
    )
    .unwrap();
    let reference = w::ArtifactRef {
        kind: kind.into(),
        format_revision: 1,
        digest: canonical.digest,
        byte_length: w::UInt64Decimal(canonical.bytes.len().to_string()),
    };
    let codec = ProtocolCodec::new(registry);
    let bounds = limits(&context().call).unwrap_or_else(|_| panic!("bounds"));
    let frozen = codec
        .freeze_artifact(&reference, &canonical.bytes, bounds.clone())
        .unwrap();
    let references = codec
        .artifact_references(&reference, &canonical.bytes, bounds)
        .unwrap();
    store
        .bodies
        .lock()
        .unwrap()
        .push((reference.clone(), canonical.bytes));
    ProjectRecord {
        key,
        schema: frozen.schema().clone(),
        payload: reference,
        references,
        revision: rev(),
    }
}

#[test]
fn target_impact_scan_preserves_the_scopes_required_by_active_bindings() {
    let registry = registry();
    let call = context().call;
    let target = w::OpaqueId("target-selected".into());
    let project = StandardScalars.identity("project".into()).unwrap();
    let scan_generation = w::Revision("catalog-at-impact".into());
    for (bound_target, retained_scopes, protected) in [
        (target.clone(), vec![], true),
        (
            target.clone(),
            vec![w::OpaqueId("schema-orders".into())],
            false,
        ),
        (w::OpaqueId("separate-target".into()), vec![], false),
    ] {
        let store = Store::default();
        let binding = serde_json::json!({
            "kind": "migra.binding_record",
            "format_revision": 1,
            "id": "binding-fixture",
            "environment_id": "arbitrary-environment",
            "resource": "orders",
            "state": {"type":"active", "binding": {
                "type":"database", "target_ref":bound_target, "scope_ref":"schema-orders", "graph_ref":"orders-graph"
            }},
        });
        let row = fixed_record(
            &registry,
            &store,
            ProjectRecordKey::Binding {
                id: w::OpaqueId("binding-fixture".into()),
            },
            &binding,
            "migra.binding_record",
        );
        *store.page.lock().unwrap() = Some(ProjectRecordPage {
            coverage: row.payload.clone(),
            items: vec![row],
            generation: scan_generation.clone(),
            next_cursor: None,
        });
        let impact = ready(
            crate::management::target_lifecycle::reference_safe_generation(
                &store,
                &store,
                &registry,
                &project,
                &target,
                &retained_scopes,
                &call,
            ),
        )
        .unwrap_or_else(|_| panic!("valid binding namespace scan"));
        let scans = store.scanned.lock().unwrap();
        assert!(
            matches!(scans.as_slice(), [scan] if scan.filter.namespace == ProjectRecordNamespace::Binding && scan.filter.ids.is_empty())
        );
        if protected {
            assert_eq!(impact, None);
        } else {
            assert_eq!(
                impact.as_ref().map(c::Revision::as_str),
                Some(scan_generation.0.as_str())
            );
        }
        assert_eq!(store.closes.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn environment_views_join_actual_binding_records_and_refuse_foreign_or_changed_joins() {
    for (detail, scenario) in [
        (false, "valid"),
        (false, "foreign-environment"),
        (false, "changed-generation"),
        (false, "entry-budget"),
        (true, "valid"),
        (true, "foreign-environment"),
        (true, "changed-generation"),
        (true, "entry-budget"),
        (true, "byte-budget"),
    ] {
        let registry = registry();
        let store = Store::default();
        let mut context = context();
        if scenario == "entry-budget" {
            *context
                .call
                .budget
                .limits
                .get_mut(&StandardScalars.name("store.entries".into()).unwrap())
                .unwrap() = if detail { 4 } else { 5 };
        }
        let auth = Auth {
            actor: context.actor.clone(),
            deny: false,
        };
        let binding_id = w::OpaqueId("binding-1".into());
        let (env, index) = fixtures_with_bindings(
            &registry,
            &store,
            "customer/고객 α",
            vec![binding_id.clone()],
        );
        *store.page.lock().unwrap() = Some(ProjectRecordPage {
            items: vec![env.clone()],
            generation: rev(),
            next_cursor: Some(w::OpaqueId("original-next".into())),
            coverage: env.payload.clone(),
        });
        *store.lookup.lock().unwrap() = Some(ProjectNameLookup::Bound {
            index,
            record: Box::new(env),
            generation: rev(),
        });
        let environment_id = w::OpaqueId(
            if scenario == "foreign-environment" {
                "foreign-env"
            } else {
                "environment"
            }
            .into(),
        );
        let binding = BindingRecord {
            kind: BindingRecordKind::BindingRecord,
            format_revision: FormatRevisionOne(1),
            id: binding_id.clone(),
            environment_id: environment_id.clone(),
            resource: "orders/eu".into(),
            state: BindingState::Active {
                binding: Box::new(PersistentBinding::Database {
                    target_ref: w::OpaqueId("target-eu".into()),
                    scope_ref: w::OpaqueId("schema-orders".into()),
                    graph_ref: w::OpaqueId("orders-graph".into()),
                    goal_ref: None,
                }),
            },
        };
        let row = fixed_record(
            &registry,
            &store,
            ProjectRecordKey::Binding {
                id: binding_id.clone(),
            },
            &serde_json::to_value(&binding).unwrap(),
            "migra.binding_record",
        );
        let claim = w::storage::BindingNameIndexRecord {
            kind: w::storage::BindingNameKind::BindingName,
            format_version: 1,
            environment_id: environment_id.clone(),
            resource: "orders/eu".into(),
            binding_id,
            state: UniqueIndexState::Bound {},
        };
        let index = fixed_record(
            &registry,
            &store,
            ProjectRecordKey::BindingName {
                environment_id,
                resource: "orders/eu".into(),
            },
            &serde_json::to_value(&claim).unwrap(),
            "migra.binding_name",
        );
        *store.row.lock().unwrap() = Some(row.clone());
        if scenario == "byte-budget" {
            let total: u64 = store
                .bodies
                .lock()
                .unwrap()
                .iter()
                .map(|(_, body)| body.len() as u64)
                .sum();
            *context
                .call
                .budget
                .limits
                .get_mut(&StandardScalars.name("store.read_bytes".into()).unwrap())
                .unwrap() = total - 1;
        }
        store
            .additional_lookups
            .lock()
            .unwrap()
            .push_back(ProjectNameLookup::Bound {
                index,
                record: Box::new(row),
                generation: if scenario == "changed-generation" {
                    w::Revision("new-generation".into())
                } else {
                    rev()
                },
            });
        let reader = EnvironmentReader {
            project: &store,
            artifacts: &store,
            authorization: &auth,
            registry: &registry,
        };
        let result = if detail {
            ready(reader.lookup_view(&context, &id("project"), "customer/고객 α".into())).map(
                |result| match result {
                    EnvironmentViewLookup::Found(view) => vec![view],
                    EnvironmentViewLookup::Missing => panic!("existing environment"),
                },
            )
        } else {
            ready(reader.list_views(&context, &id("project"), 1, None)).map(|page| {
                assert_eq!(page.next_cursor, Some(w::OpaqueId("original-next".into())));
                page.items
            })
        };
        match scenario {
            "valid" => {
                let items = result.unwrap_or_else(|_| panic!("joined view"));
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].name, "customer/고객 α");
                assert!(
                    matches!(&items[0].bindings[..],[BindingView::Database {resource,target_ref,scope_ref,graph_ref,goal_ref:w::Nullable::Null,..}]
                    if resource=="orders/eu" && target_ref.0=="target-eu" && scope_ref.0=="schema-orders" && graph_ref.0=="orders-graph")
                );
                assert_eq!(store.closes.load(Ordering::Relaxed), 4);
            }
            "foreign-environment" => assert!(matches!(
                result,
                Err(EnvironmentReadFailure::InvalidObservation)
            )),
            "changed-generation" => assert!(matches!(
                result,
                Err(EnvironmentReadFailure::ObservationChanged)
            )),
            "entry-budget" => {
                assert!(matches!(
                    result,
                    Err(EnvironmentReadFailure::BudgetExceeded)
                ));
                assert!(store.row.lock().unwrap().is_some());
            }
            "byte-budget" => {
                assert!(matches!(
                    result,
                    Err(EnvironmentReadFailure::BudgetExceeded)
                ));
                assert_eq!(store.closes.load(Ordering::Relaxed), 3);
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn missing_environment_detail_does_not_scan_or_read_artifacts() {
    let registry = registry();
    let store = Store::default();
    let context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: false,
    };
    *store.lookup.lock().unwrap() = Some(ProjectNameLookup::Absent { generation: rev() });
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    assert!(matches!(
        ready(reader.lookup_view(&context, &id("project"), "Preview/고객 α".into())),
        Ok(EnvironmentViewLookup::Missing)
    ));
    assert_eq!(store.reads.load(Ordering::Relaxed), 1);
    assert!(store.scanned.lock().unwrap().is_empty());
    assert_eq!(store.closes.load(Ordering::Relaxed), 0);
}

#[test]
fn malformed_user_name_is_distinct_from_corrupt_stored_bytes_and_reads_no_storage() {
    let registry = registry();
    let store = Store::default();
    let context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: false,
    };
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    for name in ["", "embedded\0name"] {
        assert!(matches!(
            ready(reader.lookup_view(&context, &id("project"), name.into())),
            Err(EnvironmentReadFailure::InvalidSelector)
        ));
    }
    assert_eq!(store.reads.load(Ordering::Relaxed), 0);
    assert_eq!(store.closes.load(Ordering::Relaxed), 0);
}

#[test]
fn literal_unicode_name_reads_exact_documents_without_mutation() {
    let registry = registry();
    let store = Store::default();
    let context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: false,
    };
    let name = "Preview/고객-A ✨";
    let (entity, index) = fixtures(&registry, &store, name);
    *store.lookup.lock().unwrap() = Some(ProjectNameLookup::Bound {
        index,
        record: Box::new(entity),
        generation: rev(),
    });
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    let result = ready(reader.lookup(
        &context,
        &id("project"),
        EnvironmentSelector::Name(name.into()),
    ))
    .unwrap_or_else(|_| panic!("lookup"));
    let EnvironmentLookup::Found { original, .. } = result else {
        panic!("found")
    };
    assert!(
        matches!(original.record.state,EnvironmentState::Active{name:actual,..} if actual==name)
    );
    assert_eq!(
        *store.selected.lock().unwrap(),
        [ProjectUniqueSelector::EnvironmentName { name: name.into() }]
    );
    assert_eq!(store.closes.load(Ordering::Relaxed), 2);
}

#[test]
fn active_page_preserves_literal_name_generation_and_opaque_continuation() {
    let registry = registry();
    let store = Store::default();
    let context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: false,
    };
    let name = "tenant/고객 47 ✨";
    let (entity, index) = fixtures(&registry, &store, name);
    // Controlled port metadata, not a native authority/coverage proof.
    let coverage = entity.payload.clone();
    *store.page.lock().unwrap() = Some(ProjectRecordPage {
        items: vec![entity.clone()],
        generation: rev(),
        next_cursor: Some(w::OpaqueId("native-next-cursor".into())),
        coverage: coverage.clone(),
    });
    *store.lookup.lock().unwrap() = Some(ProjectNameLookup::Bound {
        index,
        record: Box::new(entity),
        generation: rev(),
    });
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    let result = ready(reader.list(&context, &id("project"), 1, Some(id("original-cursor"))))
        .unwrap_or_else(|_| panic!("active page"));
    assert_eq!(result.items.len(), 1);
    assert!(
        matches!(&result.items[0].record.state,EnvironmentState::Active {name:actual,..} if actual==name)
    );
    assert_eq!(result.generation, rev());
    assert_eq!(
        result.next_cursor,
        Some(w::OpaqueId("native-next-cursor".into()))
    );
    assert_eq!(result.coverage, coverage);
    let queries = store.scanned.lock().unwrap();
    assert_eq!(queries.len(), 1);
    assert_eq!(
        queries[0].filter.namespace,
        ProjectRecordNamespace::Environment
    );
    assert_eq!(
        queries[0].cursor.as_ref().unwrap().as_str(),
        "original-cursor"
    );
    assert_eq!(store.closes.load(Ordering::Relaxed), 2);
}

#[test]
fn changed_page_generation_and_denied_page_never_become_empty_success() {
    let registry = registry();
    let context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: false,
    };
    let store = Store::default();
    let (entity, index) = fixtures(&registry, &store, "arbitrary-name");
    *store.page.lock().unwrap() = Some(ProjectRecordPage {
        items: vec![entity.clone()],
        generation: rev(),
        next_cursor: None,
        coverage: entity.payload.clone(),
    });
    *store.lookup.lock().unwrap() = Some(ProjectNameLookup::Bound {
        index,
        record: Box::new(entity),
        generation: w::Revision("changed-generation".into()),
    });
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    assert!(matches!(
        ready(reader.list(&context, &id("project"), 1, None)),
        Err(EnvironmentReadFailure::ObservationChanged)
    ));
    let unopened = Store::default();
    let denied = Auth {
        actor: context.actor.clone(),
        deny: true,
    };
    let reader = EnvironmentReader {
        project: &unopened,
        artifacts: &unopened,
        authorization: &denied,
        registry: &registry,
    };
    assert!(matches!(
        ready(reader.list(&context, &id("project"), 1, None)),
        Err(EnvironmentReadFailure::AuthorizationDenied { .. })
    ));
    assert_eq!(unopened.reads.load(Ordering::Relaxed), 0);
}

#[test]
fn denial_and_expired_deadline_perform_no_storage_reads() {
    let registry = registry();
    let store = Store::default();
    let mut context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: true,
    };
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    assert!(matches!(
        ready(reader.lookup(
            &context,
            &id("project"),
            EnvironmentSelector::Name("custom".into())
        )),
        Err(EnvironmentReadFailure::AuthorizationDenied { .. })
    ));
    context.call.deadline = Some(std::time::Instant::now());
    assert!(matches!(
        ready(reader.lookup(
            &context,
            &id("project"),
            EnvironmentSelector::Name("custom".into())
        )),
        Err(EnvironmentReadFailure::Deadline)
    ));
    assert_eq!(store.reads.load(Ordering::Relaxed), 0);
}

#[test]
fn foreign_id_and_changed_name_snapshot_never_redirect_selection() {
    let registry = registry();
    let store = Store::default();
    let context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: false,
    };
    let (entity, index) = fixtures(&registry, &store, "custom");
    *store.row.lock().unwrap() = Some(entity.clone());
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    assert!(matches!(
        ready(reader.lookup(
            &context,
            &id("project"),
            EnvironmentSelector::Id(id("different-id"))
        )),
        Err(EnvironmentReadFailure::InvalidObservation)
    ));
    assert_eq!(store.closes.load(Ordering::Relaxed), 0);
    let mut changed = entity;
    changed.revision = w::Revision("changed-revision".into());
    *store.lookup.lock().unwrap() = Some(ProjectNameLookup::Bound {
        index,
        record: Box::new(changed),
        generation: rev(),
    });
    assert!(matches!(
        ready(reader.lookup(
            &context,
            &id("project"),
            EnvironmentSelector::Id(id("environment"))
        )),
        Err(EnvironmentReadFailure::ObservationChanged)
    ));
    assert_eq!(store.closes.load(Ordering::Relaxed), 3);
}

#[test]
fn exact_schema_content_inventory_and_aggregate_read_budget_are_enforced() {
    let registry = registry();
    let store = Store::default();
    let context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: false,
    };
    let (mut entity, _) = fixtures(&registry, &store, "custom");
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    let mut remaining = 1;
    assert!(matches!(
        ready(reader.document(&context.call, &entity, &mut remaining)),
        Err(EnvironmentReadFailure::BudgetExceeded)
    ));
    assert_eq!(store.reads.load(Ordering::Relaxed), 0);
    entity.schema.digest = w::codec::sha256(b"wrong schema");
    assert!(matches!(
        ready(reader.document(&context.call, &entity, &mut 1_048_576)),
        Err(EnvironmentReadFailure::InvalidObservation)
    ));
    entity.schema = registry
        .contract(&w::commands::ContractId {
            kind: "migra.environment_record".into(),
            revision: 1,
        })
        .unwrap()
        .clone();
    entity.references.push(ResourceSubject::Artifact {
        artifact: entity.payload.clone(),
    });
    assert!(matches!(
        ready(reader.document(&context.call, &entity, &mut 1_048_576)),
        Err(EnvironmentReadFailure::InvalidObservation)
    ));
    entity.references.clear();
    store.bodies.lock().unwrap()[0].1[0] = b'[';
    assert!(matches!(
        ready(reader.document(&context.call, &entity, &mut 1_048_576)),
        Err(EnvironmentReadFailure::Codec(_))
    ));
    assert_eq!(store.closes.load(Ordering::Relaxed), 3);
}

#[test]
fn malformed_chunk_and_close_failure_preserve_both_original_causes() {
    let registry = registry();
    let store = Store {
        bad_offset: true,
        close_error: true,
        ..Default::default()
    };
    let context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: false,
    };
    let (entity, _) = fixtures(&registry, &store, "custom");
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    let result = ready(reader.document(&context.call, &entity, &mut 1_048_576));
    assert!(
        matches!(result,Err(EnvironmentReadFailure::CloseAfterFailure{original,close}) if matches!(*original,EnvironmentReadFailure::InvalidObservation) && close==port_error())
    );
    assert_eq!(store.closes.load(Ordering::Relaxed), 1);
}

#[test]
fn released_name_preserves_original_owner_and_release_operation() {
    let registry = registry();
    let store = Store::default();
    let context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: false,
    };
    let codec = EnvironmentRecordCodec::new(&registry);
    let claim = EnvironmentNameIndexRecord {
        kind: EnvironmentNameKind::EnvironmentName,
        format_version: 1,
        name: "custom".into(),
        environment_id: w::OpaqueId("retired-owner".into()),
        state: UniqueIndexState::Released {
            operation_id: w::OpaqueId("original-release".into()),
        },
    };
    let frozen = codec
        .name(
            &claim,
            limits(&context.call).unwrap_or_else(|_| panic!("limits")),
        )
        .unwrap();
    store
        .bodies
        .lock()
        .unwrap()
        .push((frozen.artifact().clone(), frozen.bytes().to_vec()));
    *store.lookup.lock().unwrap() = Some(ProjectNameLookup::Available {
        index: ProjectRecord {
            key: frozen.key().clone(),
            schema: frozen.schema().clone(),
            payload: frozen.artifact().clone(),
            references: vec![],
            revision: rev(),
        },
        generation: rev(),
    });
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    let result = ready(reader.lookup(
        &context,
        &id("project"),
        EnvironmentSelector::Name("custom".into()),
    ))
    .unwrap_or_else(|_| panic!("released lookup"));
    assert!(
        matches!(result,EnvironmentLookup::Released{original,..} if original.record==claim && original.revision==rev())
    );
    assert_eq!(store.closes.load(Ordering::Relaxed), 1);
}

#[test]
fn removed_id_returns_retained_removal_without_resolving_a_live_name() {
    let registry = registry();
    let store = Store::default();
    let context = context();
    let auth = Auth {
        actor: context.actor.clone(),
        deny: false,
    };
    let (entity, _) = fixtures(&registry, &store, "old-name");
    let evidence = w::semantic_json::artifact_ref(&artifact()).unwrap();
    let removed = EnvironmentRecord {
        kind: EnvironmentRecordKind::EnvironmentRecord,
        format_revision: FormatRevisionOne(1),
        id: w::OpaqueId("environment".into()),
        state: EnvironmentState::Removed {
            removal: RemovalPayload {
                previous: entity.payload,
                request_id: w::OpaqueId("remove-request".into()),
                operation_id: w::OpaqueId("remove-operation".into()),
                evidence_refs: vec![evidence],
            },
        },
    };
    let frozen = EnvironmentRecordCodec::new(&registry)
        .environment(
            &removed,
            limits(&context.call).unwrap_or_else(|_| panic!("limits")),
        )
        .unwrap();
    let references = ProtocolCodec::new(&registry)
        .artifact_references(
            frozen.artifact(),
            frozen.bytes(),
            limits(&context.call).unwrap_or_else(|_| panic!("limits")),
        )
        .unwrap();
    let row = ProjectRecord {
        key: frozen.key().clone(),
        schema: frozen.schema().clone(),
        payload: frozen.artifact().clone(),
        references,
        revision: rev(),
    };
    *store.row.lock().unwrap() = Some(row.clone());
    store
        .bodies
        .lock()
        .unwrap()
        .push((frozen.artifact().clone(), frozen.bytes().to_vec()));
    let reader = EnvironmentReader {
        project: &store,
        artifacts: &store,
        authorization: &auth,
        registry: &registry,
    };
    let result = ready(reader.lookup(
        &context,
        &id("project"),
        EnvironmentSelector::Id(id("environment")),
    ))
    .unwrap_or_else(|_| panic!("removed lookup"));
    assert!(
        matches!(result,EnvironmentLookup::Removed{original,record} if original==removed && record==row)
    );
    assert!(store.selected.lock().unwrap().is_empty());
    assert_eq!(store.closes.load(Ordering::Relaxed), 1);
    *store.page.lock().unwrap() = Some(ProjectRecordPage {
        items: vec![row],
        generation: rev(),
        next_cursor: Some(w::OpaqueId("next-after-removed-row".into())),
        coverage: frozen.artifact().clone(),
    });
    let page = ready(reader.list(&context, &id("project"), 1, None))
        .unwrap_or_else(|_| panic!("removed page"));
    assert!(page.items.is_empty());
    assert_eq!(
        page.next_cursor,
        Some(w::OpaqueId("next-after-removed-row".into()))
    );
    assert_eq!(store.scanned.lock().unwrap().len(), 1);
    assert!(store.selected.lock().unwrap().is_empty());
}
