//! Serialized access to one already opened catalog. Replay precedes stale CAS
//! checks; a failed transaction is rejected only after confirmed rollback.
use migra_app::foundation::CallContext;
use migra_catalog::{
    CatalogBudget, CatalogContext, CatalogDeadline, CatalogReadRequest, CatalogScanRequest,
    CatalogTransaction, CatalogView,
};
use migra_contracts::{OpaqueId, codec, storage::*};
use migra_core::{OperationId, ScalarSemantics, StandardScalars};
use std::sync::Mutex;

pub struct CatalogSession<V> {
    view: Mutex<V>,
    scope: CatalogViewKind,
}

pub(crate) fn failure(code: CatalogErrorCode, message: &str) -> CatalogError {
    CatalogError {
        code,
        message: message.into(),
        record_key: None,
        observed_revision: None,
        phase: CatalogPhase::BeforeTransaction,
        retry: match code {
            CatalogErrorCode::Busy => CatalogRetry::SameRead,
            CatalogErrorCode::StorageUnavailable => CatalogRetry::AfterDependencyRepair,
            _ => CatalogRetry::Never,
        },
    }
}

pub(crate) fn context(operation_id: OperationId, call: &CallContext) -> CatalogContext {
    CatalogContext {
        operation_id,
        deadline: call.deadline.map(CatalogDeadline),
        budget: CatalogBudget {
            limits: call
                .budget
                .limits
                .iter()
                .filter(|(key, _)| key.as_str().starts_with("catalog."))
                .map(|(key, value)| (key.as_str().into(), *value))
                .collect(),
        },
    }
}

/// Mutation input excludes the meaning digest. The executor hashes all mutation
/// fields itself, including conditions and scope, before consulting the journal.
#[derive(Default)]
pub struct CatalogChanges {
    /// Bind complete parent request meaning even when this child has no row writes.
    pub request_digest: Option<migra_contracts::Digest>,
    pub expected_generation: Option<migra_contracts::Revision>,
    pub checks: Vec<CatalogReadCondition>,
    pub puts: Vec<CatalogPut>,
    pub pins: Vec<PinCommand>,
    pub resources: Vec<ResourceCommand>,
    pub tombstones: Vec<TombstoneCommand>,
    pub result_ref: Option<migra_contracts::ArtifactRef>,
    pub store_result: Option<CatalogResultTemplate>,
}

impl<V: CatalogView + Send> CatalogSession<V> {
    /// Trusted composition supplies the scope used to open this exact view.
    /// This constructor opens no files and confers no new authority.
    pub fn new(view: V, scope: CatalogViewKind) -> Self {
        Self {
            view: Mutex::new(view),
            scope,
        }
    }

    pub fn scope(&self) -> &CatalogViewKind {
        &self.scope
    }

    pub fn meaning(
        &self,
        operation_id: &OperationId,
        changes: &CatalogChanges,
    ) -> Result<migra_contracts::Digest, CatalogError> {
        let value = serde_json::json!({
            "view": self.scope, "operation_id": operation_id.as_str(),
            "expected_generation": changes.expected_generation,
            "checks": changes.checks, "puts": changes.puts, "pins": changes.pins,
            "resources": changes.resources, "tombstones": changes.tombstones,
            "result_ref": changes.result_ref,
            "store_result": changes.store_result,
            "request_digest": changes.request_digest,
        });
        codec::canonical_json("migra/catalog-mutation/1/jcs-rfc8785-v1", &value)
            .map(|document| document.digest)
            .map_err(|_| {
                failure(
                    CatalogErrorCode::Invalid,
                    "The catalog mutation cannot be encoded canonically.",
                )
            })
    }

    pub fn read(
        &self,
        keys: Vec<CatalogKey>,
        at_generation: Option<migra_contracts::Revision>,
        ctx: CatalogContext,
    ) -> Result<CatalogSnapshot, CatalogError> {
        self.view
            .lock()
            .map_err(|_| {
                failure(
                    CatalogErrorCode::StorageUnavailable,
                    "The catalog owner stopped during an earlier operation.",
                )
            })?
            .read(CatalogReadRequest {
                keys,
                at_generation,
                ctx,
            })
    }

    pub fn scan(&self, request: CatalogScanRequest) -> Result<CatalogSnapshot, CatalogError> {
        self.view
            .lock()
            .map_err(|_| {
                failure(
                    CatalogErrorCode::StorageUnavailable,
                    "The catalog owner stopped during an earlier operation.",
                )
            })?
            .scan(request)
    }

    pub fn lookup(
        &self,
        operation_id: OperationId,
        ctx: CatalogContext,
    ) -> Result<CatalogOperationObservation, CatalogError> {
        self.view
            .lock()
            .map_err(|_| {
                failure(
                    CatalogErrorCode::StorageUnavailable,
                    "The catalog owner stopped during an earlier operation.",
                )
            })?
            .lookup_operation(operation_id, ctx)
    }

    /// Keep validated runtime retention rows fenced while a separate project
    /// catalog commits. Callers use a fixed runtime-before-project lock order.
    /// Releasing a read-only fence cannot erase the dependent action's result.
    pub(crate) fn with_fence<T>(
        &self,
        checks: Vec<CatalogReadCondition>,
        call: &CallContext,
        action: impl FnOnce() -> T,
    ) -> Result<(T, CatalogRollback), CatalogError> {
        let mut view = self.view.lock().map_err(|_| {
            failure(
                CatalogErrorCode::StorageUnavailable,
                "The runtime catalog owner is unavailable.",
            )
        })?;
        let mut transaction = view.begin(None, context(read_identity(call), call))?;
        for check in checks {
            if let Err(error) = transaction.check(check) {
                return match transaction.rollback() {
                    CatalogRollback::Confirmed {} => Err(error),
                    CatalogRollback::Unknown { .. } => Err(failure(
                        CatalogErrorCode::StorageUnavailable,
                        "The retention fence could not be established and released.",
                    )),
                };
            }
        }
        let value = action();
        Ok((value, transaction.rollback()))
    }

    pub fn execute(
        &self,
        operation_id: OperationId,
        changes: CatalogChanges,
        call: &CallContext,
    ) -> CatalogCommitOutcome<CatalogCommit> {
        let original = OpaqueId(operation_id.as_str().into());
        let unknown = || CatalogCommitOutcome::Unknown {
            operation_id: original.clone(),
            reconcile_key: operation_id.as_str().into(),
        };
        let digest = match self.meaning(&operation_id, &changes) {
            Ok(digest) => digest,
            Err(error) => return CatalogCommitOutcome::Rejected { error },
        };
        let Ok(mut view) = self.view.lock() else {
            return unknown();
        };
        if let Some(outcome) = Self::replay(&*view, &operation_id, &digest, call) {
            return outcome;
        }
        let outcome = (|| {
            let mut transaction = match view.begin(
                changes.expected_generation,
                context(operation_id.clone(), call),
            ) {
                Ok(transaction) => transaction,
                Err(error) => return CatalogCommitOutcome::Rejected { error },
            };
            let apply = (|| {
                for check in changes.checks {
                    transaction.check(check)?;
                }
                for put in changes.puts {
                    transaction.put(put)?;
                }
                for resource in changes.resources {
                    transaction.resource(resource)?;
                }
                for pin in changes.pins {
                    transaction.pin(pin)?;
                }
                for tombstone in changes.tombstones {
                    transaction.tombstone(tombstone)?;
                }
                if let Some(result) = changes.store_result {
                    transaction.set_store_result(result)?;
                }
                Ok::<_, CatalogError>(())
            })();
            if let Err(error) = apply {
                return match transaction.rollback() {
                    CatalogRollback::Confirmed {} => CatalogCommitOutcome::Rejected { error },
                    CatalogRollback::Unknown { .. } => unknown(),
                };
            }
            transaction.commit(operation_id.clone(), digest.clone(), changes.result_ref)
        })();
        if matches!(outcome, CatalogCommitOutcome::Rejected { .. }) {
            // Another process may have committed this original operation after
            // the first lookup, causing our generation or row CAS to fail.
            Self::replay(&*view, &operation_id, &digest, call).unwrap_or(outcome)
        } else {
            outcome
        }
    }

    fn replay(
        view: &V,
        operation_id: &OperationId,
        digest: &migra_contracts::Digest,
        call: &CallContext,
    ) -> Option<CatalogCommitOutcome<CatalogCommit>> {
        let unknown = || CatalogCommitOutcome::Unknown {
            operation_id: OpaqueId(operation_id.as_str().into()),
            reconcile_key: operation_id.as_str().into(),
        };
        Some(
            match view.lookup_operation(operation_id.clone(), context(operation_id.clone(), call)) {
                Ok(CatalogOperationObservation::Committed {
                    commit,
                    payload_digest,
                }) if &payload_digest == digest => CatalogCommitOutcome::Unchanged {
                    revision: commit.generation.clone(),
                    value: *commit,
                },
                Ok(CatalogOperationObservation::Rejected {
                    error,
                    payload_digest,
                }) if &payload_digest == digest => CatalogCommitOutcome::Rejected { error },
                Ok(
                    CatalogOperationObservation::Committed { .. }
                    | CatalogOperationObservation::Rejected { .. },
                ) => CatalogCommitOutcome::Rejected {
                    error: failure(
                        CatalogErrorCode::Conflict,
                        "The operation identity already belongs to a different mutation.",
                    ),
                },
                Ok(CatalogOperationObservation::Unknown { .. }) | Err(_) => unknown(),
                Ok(CatalogOperationObservation::NotRecorded {}) => return None,
            },
        )
    }
}

pub(crate) fn read_identity(call: &CallContext) -> OperationId {
    // Only a read correlation key; never used for a mutation or reconciliation.
    StandardScalars
        .identity(format!("read:{}", call.correlation_id.as_str()))
        .expect("a validated invocation identity produces a valid read correlation")
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{Digest, Revision};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct View {
        observation: Result<CatalogOperationObservation, CatalogError>,
        begins: Arc<AtomicUsize>,
        rollback_unknown: bool,
        concurrent_commit: Option<CatalogOperationObservation>,
    }
    struct Transaction(bool);
    impl CatalogView for View {
        type Transaction<'a> = Transaction;
        fn read(&self, _: CatalogReadRequest) -> Result<CatalogSnapshot, CatalogError> {
            unreachable!()
        }
        fn scan(&self, _: CatalogScanRequest) -> Result<CatalogSnapshot, CatalogError> {
            unreachable!()
        }
        fn begin(
            &mut self,
            _: Option<Revision>,
            _: CatalogContext,
        ) -> Result<Transaction, CatalogError> {
            self.begins.fetch_add(1, Ordering::SeqCst);
            if let Some(commit) = self.concurrent_commit.take() {
                self.observation = Ok(commit);
            }
            Ok(Transaction(self.rollback_unknown))
        }
        fn lookup_operation(
            &self,
            _: OperationId,
            _: CatalogContext,
        ) -> Result<CatalogOperationObservation, CatalogError> {
            self.observation.clone()
        }
        fn close(self) -> Result<(), CatalogError> {
            Ok(())
        }
    }
    impl CatalogTransaction for Transaction {
        fn check(&mut self, _: CatalogReadCondition) -> Result<(), CatalogError> {
            Err(failure(CatalogErrorCode::Conflict, "stale condition"))
        }
        fn put(&mut self, _: CatalogPut) -> Result<(), CatalogError> {
            unreachable!()
        }
        fn pin(&mut self, _: PinCommand) -> Result<(), CatalogError> {
            unreachable!()
        }
        fn resource(&mut self, _: ResourceCommand) -> Result<(), CatalogError> {
            unreachable!()
        }
        fn tombstone(&mut self, _: TombstoneCommand) -> Result<(), CatalogError> {
            unreachable!()
        }
        fn commit(
            self,
            _: OperationId,
            _: Digest,
            _: Option<migra_contracts::ArtifactRef>,
        ) -> CatalogCommitOutcome<CatalogCommit> {
            unreachable!()
        }
        fn rollback(self) -> CatalogRollback {
            if self.0 {
                CatalogRollback::Unknown { operation_id: None }
            } else {
                CatalogRollback::Confirmed {}
            }
        }
    }
    fn operation() -> OperationId {
        StandardScalars
            .identity("original-operation".into())
            .unwrap()
    }
    fn call() -> CallContext {
        CallContext {
            correlation_id: StandardScalars.identity("invocation".into()).unwrap(),
            deadline: None,
            budget: migra_core::Budget {
                limits: Default::default(),
            },
        }
    }
    fn session(
        observation: Result<CatalogOperationObservation, CatalogError>,
        rollback_unknown: bool,
    ) -> (CatalogSession<View>, Arc<AtomicUsize>) {
        let begins = Arc::new(AtomicUsize::new(0));
        (
            CatalogSession::new(
                View {
                    observation,
                    begins: begins.clone(),
                    rollback_unknown,
                    concurrent_commit: None,
                },
                CatalogViewKind::Runtime {
                    owner: OpaqueId("host".into()),
                },
            ),
            begins,
        )
    }
    fn changed() -> CatalogChanges {
        CatalogChanges {
            expected_generation: Some(Revision("old-generation".into())),
            checks: vec![CatalogReadCondition {
                key: CatalogKey::Pin {
                    id: OpaqueId("pin".into()),
                },
                expected: ExpectedRevision::Absent {},
            }],
            ..Default::default()
        }
    }
    #[test]
    fn original_operation_lookup_failure_is_observation_and_never_starts_a_mutation() {
        use crate::{coordinator::StoreCoordinator, diagnostics::*};
        use migra_app::foundation::PortError;
        use migra_core as core;
        struct Diagnostics;
        impl StoreDiagnostics for Diagnostics {
            fn issue(&self, request: StoreDiagnosticRequest) -> PortError {
                assert_eq!(request.phase, core::Phase::Observation);
                assert_eq!(request.operation_id.as_ref(), Some(&operation()));
                assert!(matches!(
                    request.source,
                    StoreFailureSource::Catalog(CatalogError {
                        code: CatalogErrorCode::StorageUnavailable,
                        ..
                    })
                ));
                PortError {
                    code: core::ErrorCode::Unavailable,
                    diagnostics: vec![],
                    retry: core::Retry::Never,
                    phase: request.phase,
                }
            }
            fn export(
                &self,
                _: &PortError,
                _: &CallContext,
            ) -> Result<migra_contracts::foundation::PortErrorDto, PortError> {
                panic!("no persistence")
            }
        }
        let (session, begins) = session(
            Err(failure(
                CatalogErrorCode::StorageUnavailable,
                "injected lookup failure",
            )),
            false,
        );
        let authority = migra_contracts::raw_core::artifact(&migra_contracts::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: migra_contracts::codec::sha256(b"fixture"),
            byte_length: migra_contracts::UInt64Decimal("7".into()),
        })
        .unwrap();
        let coordinator =
            StoreCoordinator::new(Arc::new(session), Arc::new(Diagnostics), authority);
        let error = coordinator.lookup(operation(), &call()).unwrap_err();
        assert_eq!(error.phase, core::Phase::Observation);
        assert_eq!(begins.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn failed_retention_fence_never_runs_the_dependent_project_action() {
        let (session, _) = session(Ok(CatalogOperationObservation::NotRecorded {}), false);
        let invoked = AtomicUsize::new(0);
        let result = session.with_fence(changed().checks, &call(), || {
            invoked.fetch_add(1, Ordering::SeqCst)
        });
        assert!(matches!(
            result,
            Err(CatalogError {
                code: CatalogErrorCode::Conflict,
                ..
            })
        ));
        assert_eq!(invoked.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn read_fence_release_uncertainty_preserves_the_completed_dependent_result() {
        let (session, _) = session(Ok(CatalogOperationObservation::NotRecorded {}), true);
        let (result, release) = session
            .with_fence(vec![], &call(), || "durable-project-receipt")
            .unwrap();
        assert_eq!(result, "durable-project-receipt");
        assert!(matches!(release, CatalogRollback::Unknown { .. }));
    }
    #[test]
    fn committed_replay_precedes_stale_generation_and_conditions() {
        let (mut session, begins) = session(Ok(CatalogOperationObservation::NotRecorded {}), false);
        let digest = session.meaning(&operation(), &changed()).unwrap();
        let commit = CatalogCommit {
            generation: Revision("original-generation".into()),
            changed: vec![],
            observed: vec![],
            store_result: None,
            result_ref: None,
        };
        session.view.get_mut().unwrap().observation = Ok(CatalogOperationObservation::Committed {
            commit: Box::new(commit.clone()),
            payload_digest: digest,
        });
        assert_eq!(
            session.execute(operation(), changed(), &call()),
            CatalogCommitOutcome::Unchanged {
                value: commit,
                revision: Revision("original-generation".into())
            }
        );
        assert_eq!(begins.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn conflicting_operation_meaning_never_opens_a_transaction() {
        let (session, begins) = session(
            Ok(CatalogOperationObservation::Committed {
                commit: Box::new(CatalogCommit {
                    generation: Revision("g".into()),
                    changed: vec![],
                    observed: vec![],
                    store_result: None,
                    result_ref: None,
                }),
                payload_digest: Digest(format!("sha256:{}", "0".repeat(64))),
            }),
            false,
        );
        assert!(matches!(
            session.execute(operation(), changed(), &call()),
            CatalogCommitOutcome::Rejected {
                error: CatalogError {
                    code: CatalogErrorCode::Conflict,
                    ..
                }
            }
        ));
        assert_eq!(begins.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn failure_requires_confirmed_rollback_before_rejection() {
        for rollback_unknown in [false, true] {
            let (session, begins) = session(
                Ok(CatalogOperationObservation::NotRecorded {}),
                rollback_unknown,
            );
            match session.execute(operation(), changed(), &call()) {
                CatalogCommitOutcome::Unknown { operation_id, .. } if rollback_unknown => {
                    assert_eq!(operation_id.0, "original-operation")
                }
                CatalogCommitOutcome::Rejected { error } if !rollback_unknown => {
                    assert_eq!(error.code, CatalogErrorCode::Conflict)
                }
                other => panic!("wrong outcome: {other:?}"),
            }
            assert_eq!(begins.load(Ordering::SeqCst), 1);
        }
    }
    #[test]
    fn unavailable_journal_observation_preserves_original_reconciliation() {
        let (session, begins) = session(
            Err(failure(CatalogErrorCode::StorageUnavailable, "unavailable")),
            false,
        );
        assert!(
            matches!(session.execute(operation(), changed(), &call()), CatalogCommitOutcome::Unknown { operation_id, .. } if operation_id.0 == "original-operation")
        );
        assert_eq!(begins.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn concurrent_original_commit_wins_over_our_stale_cas_failure() {
        let (mut session, _) = session(Ok(CatalogOperationObservation::NotRecorded {}), false);
        let digest = session.meaning(&operation(), &changed()).unwrap();
        let commit = CatalogCommit {
            generation: Revision("original-generation".into()),
            changed: vec![],
            observed: vec![],
            store_result: None,
            result_ref: None,
        };
        session.view.get_mut().unwrap().concurrent_commit =
            Some(CatalogOperationObservation::Committed {
                commit: Box::new(commit.clone()),
                payload_digest: digest,
            });
        assert_eq!(
            session.execute(operation(), changed(), &call()),
            CatalogCommitOutcome::Unchanged {
                revision: commit.generation.clone(),
                value: commit,
            }
        );
    }
    #[test]
    fn uncertain_request_reservation_publishes_reconcile_original_without_a_new_transaction() {
        use crate::diagnostics::*;
        use migra_app::foundation::PortError;
        struct Diagnostics;
        impl StoreDiagnostics for Diagnostics {
            fn issue(&self, request: StoreDiagnosticRequest) -> PortError {
                let StoreFailureSource::Catalog(error) = request.source else {
                    panic!("original catalog cause");
                };
                assert_eq!(error.code, CatalogErrorCode::StorageUnavailable);
                assert_eq!(error.phase, CatalogPhase::Recovery);
                assert_eq!(error.retry, CatalogRetry::ReconcileOriginal);
                assert_eq!(request.operation_id, Some(operation()));
                assert_eq!(request.call.correlation_id, call().correlation_id);
                PortError {
                    code: migra_core::ErrorCode::Unavailable,
                    diagnostics: vec![],
                    retry: migra_core::Retry::ReconcileFirst,
                    phase: request.phase,
                }
            }
            fn export(
                &self,
                _: &PortError,
                _: &CallContext,
            ) -> Result<migra_contracts::foundation::PortErrorDto, PortError> {
                panic!("reservation does not export errors")
            }
        }
        let (catalog, begins) = session(
            Ok(CatalogOperationObservation::Unknown {
                operation_id: OpaqueId("original-intent".into()),
            }),
            false,
        );
        let digest = codec::sha256(b"original-document");
        let authority = migra_contracts::raw_core::artifact(&migra_contracts::ArtifactRef {
            kind: "migra.store_authority".into(),
            format_revision: 1,
            digest: codec::sha256(b"fixture-authority"),
            byte_length: migra_contracts::UInt64Decimal("17".into()),
        })
        .unwrap();
        let owner = crate::coordinator::StoreCoordinator::new(
            Arc::new(catalog),
            Arc::new(Diagnostics),
            authority,
        );
        let error = owner
            .reserve_document(
                &operation(),
                digest.clone(),
                StorageRequestDocument::OutputPrepared {
                    operation_id: OpaqueId(operation().as_str().into()),
                    native_identity: digest,
                },
                &call(),
            )
            .unwrap_err();
        assert_eq!(error.retry, migra_core::Retry::ReconcileFirst);
        assert_eq!(begins.load(Ordering::SeqCst), 0);
    }
}
