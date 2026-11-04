use super::*;
use crate::{
    execution::{AuthorizationQuery, HandleIssuer},
    foundation::*,
    storage::*,
};
use migra_contracts::storage::*;
use std::{
    future::Future,
    sync::Mutex,
    task::{Context, Poll, Waker},
};

fn id<T>(value: &str) -> Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn name(value: &str) -> Name {
    StandardScalars.name(value.into()).unwrap()
}
fn revision(value: &str) -> Revision {
    StandardScalars.revision(value.into()).unwrap()
}
fn digest() -> Digest {
    StandardScalars
        .digest(name("fixture/meaning/1"), DigestAlgorithm::Sha256, [1; 32])
        .unwrap()
}
fn artifact() -> ArtifactRef {
    ArtifactRef {
        kind: name("fixture.closure"),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: digest(),
        byte_length: 1,
    }
}
fn context() -> UseCaseContext {
    UseCaseContext {
        call: CallContext {
            correlation_id: id("inv-original"),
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
            policy: artifact(),
            policy_revision: revision("policy-original"),
        },
    }
}
fn intent() -> ManagementIntentReservation {
    ManagementIntentReservation {
        project_id: id("project"),
        request_id: id("request-original"),
        meaning_digest: digest(),
        command_id: name("env_create"),
        action: ManagementAction::ManageEnvironment,
        closure: artifact(),
    }
}
fn entry(operation: &str) -> ProjectRequestEntry {
    ProjectRequestEntry {
        record: ProjectRequestRecord {
            request_id: id("request-original"),
            meaning_digest: digest(),
            workflow: ProjectRequestWorkflow::Management {
                command_id: name("env_create"),
            },
            state: ProjectRequestState::Prepared {
                operation_id: id(operation),
                closure: artifact(),
                compile_attempt: None,
            },
        },
        revision: revision("original-revision"),
    }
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
#[derive(Default)]
struct Log(Mutex<Vec<&'static str>>);
impl Log {
    fn add(&self, value: &'static str) {
        self.0.lock().unwrap().push(value);
    }
}
struct Identity<'a>(&'a Log);
impl IdentitySourcePort for Identity<'_> {
    fn allocate(
        &self,
        _: &CallContext,
        purpose: IdentityPurpose,
    ) -> Result<AllocatedIdentity, PortError> {
        assert!(matches!(purpose, IdentityPurpose::Operation));
        self.0.add("identity");
        Ok(AllocatedIdentity::Operation(id("proposed-operation")))
    }
}
struct Authorization<'a> {
    log: &'a Log,
    actor: ActorScope,
    denied: bool,
}
impl AuthorizationPort for Authorization<'_> {
    fn snapshot<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        panic!("unexpected snapshot")
    }
    fn authorize<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        panic!("unexpected authorize")
    }
    fn revalidate<'a>(
        &'a self,
        request: AuthorizationRecheck<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        self.log.add("authorization");
        assert_eq!(
            request.scope,
            AuthorizationScope::Project {
                project_id: id("project")
            }
        );
        assert_eq!(
            request.actions,
            [
                AuthorizationAction::Read,
                AuthorizationAction::Management {
                    operation: ManagementAction::ManageEnvironment
                }
            ]
        );
        let stamp = ObservationStamp {
            observed_at: StandardScalars
                .timestamp("2026-11-04T00:00:00Z".into())
                .unwrap(),
            evidence: vec![artifact()],
        };
        let snapshot = Box::new(AuthorizationSnapshot {
            actor: self.actor.clone(),
            scope: request.scope.clone(),
            actions: request.actions.clone(),
            rules: vec![],
            trust: CheckResult::Satisfied {
                stamp: stamp.clone(),
            },
            revocation: CheckResult::Satisfied {
                stamp: stamp.clone(),
            },
            revocation_revision: revision("revocation-original"),
            evaluated_at: stamp.observed_at.clone(),
            source_policy: artifact(),
            stamp,
        });
        let result = if self.denied {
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
        Box::pin(std::future::ready(Ok(result)))
    }
}
struct Store<'a> {
    log: &'a Log,
    original: Mutex<Option<ProjectRequestEntry>>,
    result: Mutex<Option<MutationOutcome<ProjectRequestEntry>>>,
}
impl ProjectStorePort for Store<'_> {
    fn read(
        &self,
        _: ProjectRecordRead,
    ) -> PortFuture<'_, Result<Option<ProjectRecord>, PortError>> {
        panic!("unexpected record read")
    }
    fn compare_put(&self, _: ProjectRecordWrite) -> PortFuture<'_, MutationOutcome<ProjectRecord>> {
        panic!("unexpected record write")
    }
    fn compare_batch(
        &self,
        _: ProjectRecordBatch,
    ) -> PortFuture<'_, MutationOutcome<ProjectBatchResult>> {
        panic!("unexpected batch write")
    }
    fn read_by_name(
        &self,
        _: ProjectNameRead,
    ) -> PortFuture<'_, Result<ProjectNameLookup, PortError>> {
        panic!("unexpected name lookup")
    }
    fn scan(&self, _: ProjectRecordScan) -> PortFuture<'_, Result<ProjectRecordPage, PortError>> {
        panic!("unexpected scan")
    }
    fn resolve_operation(
        &self,
        _: OperationId,
        _: CallContext,
    ) -> PortFuture<'_, Result<crate::storage::StoreOperationObservation, PortError>> {
        panic!("unexpected reconciliation")
    }
    fn lookup_request(
        &self,
        project: ProjectId,
        request: RequestId,
        call: CallContext,
    ) -> PortFuture<'_, Result<Option<ProjectRequestEntry>, PortError>> {
        self.log.add("lookup");
        assert_eq!(project.as_str(), "project");
        assert_eq!(request.as_str(), "request-original");
        assert_eq!(call.correlation_id.as_str(), "inv-original");
        Box::pin(std::future::ready(Ok(self.original.lock().unwrap().take())))
    }
    fn reserve_request(
        &self,
        request: ProjectRequestReserve,
    ) -> PortFuture<'_, MutationOutcome<ProjectRequestEntry>> {
        self.log.add("reserve");
        assert!(
            matches!(&request.record.state, ProjectRequestState::Prepared { operation_id, compile_attempt: None, .. } if operation_id.as_str() == "proposed-operation")
        );
        Box::pin(std::future::ready(
            self.result
                .lock()
                .unwrap()
                .take()
                .expect("unexpected reservation"),
        ))
    }
}

#[test]
fn original_mapping_is_observed_after_current_authorization_without_allocating_another_id() {
    let log = Log::default();
    let context = context();
    let auth = Authorization {
        log: &log,
        actor: context.actor.clone(),
        denied: false,
    };
    let store = Store {
        log: &log,
        original: Mutex::new(Some(entry("original-operation"))),
        result: Mutex::new(None),
    };
    let ids = Identity(&log);
    let result = ready(
        ManagementJournal {
            project: &store,
            authorization: &auth,
            identities: &ids,
        }
        .reserve(&context, intent()),
    );
    let Ok(ManagementReservation::Existing(original)) = result else {
        panic!("original mapping lost")
    };
    assert!(
        matches!(original.record.state, ProjectRequestState::Prepared { operation_id, .. } if operation_id.as_str() == "original-operation")
    );
    assert_eq!(*log.0.lock().unwrap(), ["authorization", "lookup"]);
}

#[test]
fn denial_and_different_original_meaning_never_reserve_or_allocate() {
    for denied in [true, false] {
        let log = Log::default();
        let context = context();
        let auth = Authorization {
            log: &log,
            actor: context.actor.clone(),
            denied,
        };
        let mut original = entry("original-operation");
        original.record.workflow = ProjectRequestWorkflow::Management {
            command_id: name("env_remove"),
        };
        let store = Store {
            log: &log,
            original: Mutex::new(Some(original)),
            result: Mutex::new(None),
        };
        let ids = Identity(&log);
        let result = ready(
            ManagementJournal {
                project: &store,
                authorization: &auth,
                identities: &ids,
            }
            .reserve(&context, intent()),
        );
        if denied {
            assert!(matches!(
                result,
                Err(ManagementReservationFailure::AuthorizationDenied { .. })
            ));
            assert_eq!(*log.0.lock().unwrap(), ["authorization"]);
        } else {
            assert!(matches!(
                result,
                Err(ManagementReservationFailure::Conflict { .. })
            ));
            assert_eq!(*log.0.lock().unwrap(), ["authorization", "lookup"]);
        }
    }
}

#[test]
fn racing_reservation_keeps_the_original_mapping_and_unknown_outcome_without_retry() {
    for unknown in [false, true] {
        let log = Log::default();
        let context = context();
        let ids = Identity(&log);
        let auth = Authorization {
            log: &log,
            actor: context.actor.clone(),
            denied: false,
        };
        let outcome = if unknown {
            MutationOutcome::Unknown {
                operation_id: id("original-operation"),
                evidence_refs: vec![EvidenceRef {
                    artifact: artifact(),
                    subject: name("fixture.original-request"),
                    coverage_digest: digest(),
                }],
                reconcile_key: Box::new(ReconcileKey {
                    authority: artifact(),
                    operation_id: id("original-operation"),
                    request_id: id("request-original"),
                    meaning_digest: digest(),
                }),
            }
        } else {
            MutationOutcome::Unchanged {
                value: entry("original-operation"),
                revision: revision("original-revision"),
            }
        };
        let store = Store {
            log: &log,
            original: Mutex::new(None),
            result: Mutex::new(Some(outcome)),
        };
        let result = ready(
            ManagementJournal {
                project: &store,
                authorization: &auth,
                identities: &ids,
            }
            .reserve(&context, intent()),
        );
        let Ok(ManagementReservation::Submitted {
            proposed_operation,
            outcome,
        }) = result
        else {
            panic!("reservation outcome lost")
        };
        assert_eq!(proposed_operation.as_str(), "proposed-operation");
        match outcome {
            MutationOutcome::Unknown {
                operation_id,
                evidence_refs,
                reconcile_key,
            } => {
                assert!(unknown);
                assert_eq!(operation_id.as_str(), "original-operation");
                assert_eq!(evidence_refs.len(), 1);
                assert_eq!(reconcile_key.request_id.as_str(), "request-original");
            }
            MutationOutcome::Unchanged {
                value,
                revision: original_revision,
            } => {
                assert!(!unknown);
                assert_eq!(original_revision.as_str(), "original-revision");
                assert!(
                    matches!(value.record.state, ProjectRequestState::Prepared { operation_id, .. } if operation_id.as_str() == "original-operation")
                );
            }
            _ => panic!("provider outcome was replaced"),
        }
        assert_eq!(
            *log.0.lock().unwrap(),
            ["authorization", "lookup", "identity", "reserve"]
        );
    }
}

#[test]
fn expired_calls_and_foreign_authorized_actor_never_reach_reservation() {
    for expired in [true, false] {
        let log = Log::default();
        let mut context = context();
        if expired {
            context.call.deadline = Some(std::time::Instant::now());
        }
        let mut actor = context.actor.clone();
        actor.principal = id("foreign-principal");
        let auth = Authorization {
            log: &log,
            actor,
            denied: false,
        };
        let store = Store {
            log: &log,
            original: Mutex::new(None),
            result: Mutex::new(None),
        };
        let ids = Identity(&log);
        let result = ready(
            ManagementJournal {
                project: &store,
                authorization: &auth,
                identities: &ids,
            }
            .reserve(&context, intent()),
        );
        if expired {
            assert!(matches!(
                result,
                Err(ManagementReservationFailure::Deadline)
            ));
            assert!(log.0.lock().unwrap().is_empty());
        } else {
            assert!(matches!(
                result,
                Err(ManagementReservationFailure::InvalidAuthorization { .. })
            ));
            assert_eq!(*log.0.lock().unwrap(), ["authorization"]);
        }
    }
}
