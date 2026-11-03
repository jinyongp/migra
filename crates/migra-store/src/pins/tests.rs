use super::*;
use migra_catalog::*;
use std::{
    future::Future,
    task::{Context, Poll, Waker},
};

struct View(CatalogOperationObservation);
struct NeverTransaction;
impl CatalogView for View {
    type Transaction<'a> = NeverTransaction;
    fn read(&self, _: CatalogReadRequest) -> Result<CatalogSnapshot, CatalogError> {
        unreachable!()
    }
    fn scan(&self, _: CatalogScanRequest) -> Result<CatalogSnapshot, CatalogError> {
        unreachable!()
    }
    fn begin(
        &mut self,
        _: Option<wire::Revision>,
        _: CatalogContext,
    ) -> Result<NeverTransaction, CatalogError> {
        panic!("replay cannot begin a transaction")
    }
    fn lookup_operation(
        &self,
        _: core::OperationId,
        _: CatalogContext,
    ) -> Result<CatalogOperationObservation, CatalogError> {
        Ok(self.0.clone())
    }
    fn close(self) -> Result<(), CatalogError> {
        Ok(())
    }
}
impl CatalogTransaction for NeverTransaction {
    fn check(&mut self, _: CatalogReadCondition) -> Result<(), CatalogError> {
        unreachable!()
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
        _: core::OperationId,
        _: wire::Digest,
        _: Option<wire::ArtifactRef>,
    ) -> CatalogCommitOutcome<CatalogCommit> {
        unreachable!()
    }
    fn rollback(self) -> CatalogRollback {
        unreachable!()
    }
}
struct Diagnostics;
impl StoreDiagnostics for Diagnostics {
    fn export(
        &self,
        _: &PortError,
        _: &CallContext,
    ) -> Result<wire::foundation::PortErrorDto, PortError> {
        panic!("replay issues no diagnostics")
    }
    fn issue(&self, _: StoreDiagnosticRequest) -> PortError {
        panic!("these replay scenarios do not issue diagnostics")
    }
}
fn ready<T>(mut future: PortFuture<'_, T>) -> T {
    match Future::poll(future.as_mut(), &mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("the injected synchronous catalog cannot suspend"),
    }
}
fn authority() -> core::ArtifactRef {
    core::ArtifactRef {
        kind: StandardScalars
            .name("migra.store_authority".into())
            .unwrap(),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(
                StandardScalars.name("test-authority".into()).unwrap(),
                core::DigestAlgorithm::Sha256,
                [0; 32],
            )
            .unwrap(),
        byte_length: 0,
    }
}
fn scope() -> CatalogViewKind {
    CatalogViewKind::Runtime {
        owner: wire::OpaqueId("owner".into()),
    }
}
fn request() -> PinTransitionRequest {
    PinTransitionRequest {
        operation_id: StandardScalars.identity("original".into()).unwrap(),
        pin_id: StandardScalars.identity("pin".into()).unwrap(),
        expected: StandardScalars.revision("old-pin-revision".into()).unwrap(),
        next: PinState::Held {
            reason_code: "recovery".into(),
            evidence: vec![],
        },
        evidence_refs: vec![],
        ctx: CallContext {
            correlation_id: StandardScalars.identity("invocation".into()).unwrap(),
            deadline: None,
            budget: core::Budget {
                limits: Default::default(),
            },
        },
    }
}
#[test]
fn no_op_transition_replay_uses_journaled_snapshot_without_reading_current_pin() {
    let request = request();
    let empty = CatalogSession::new(View(CatalogOperationObservation::NotRecorded {}), scope());
    let changes = CatalogChanges {
        store_result: Some(CatalogResultTemplate::PinChanged {
            id: wire::OpaqueId("pin".into()),
        }),
        pins: vec![PinCommand::Transition {
            request: PinTransitionRequestBody {
                operation_id: wire::OpaqueId("original".into()),
                pin_id: wire::OpaqueId("pin".into()),
                expected: wire::Revision("old-pin-revision".into()),
                next: request.next.clone(),
                evidence_refs: vec![],
            },
        }],
        ..Default::default()
    };
    let meaning = empty.meaning(&request.operation_id, &changes).unwrap();
    let pin = PinRecord {
        id: wire::OpaqueId("pin".into()),
        subject: ResourceSubject::Blob {
            blob: wire::BlobRef {
                digest: wire::Digest(format!("sha256:{}", "0".repeat(64))),
                byte_length: wire::UInt64Decimal("0".into()),
            },
        },
        owner: PinOwner::UserHold {
            hold_id: wire::OpaqueId("hold".into()),
        },
        state: request.next.clone(),
        revision: wire::Revision("old-pin-revision".into()),
        transition_operation_id: wire::OpaqueId("prior-transition".into()),
        evidence_refs: vec![],
    };
    let session = Arc::new(CatalogSession::new(
        View(CatalogOperationObservation::Committed {
            payload_digest: meaning,
            commit: CatalogCommit {
                generation: wire::Revision("original-catalog-generation".into()),
                changed: vec![],
                observed: vec![CatalogRecord {
                    key: CatalogKey::Pin { id: pin.id.clone() },
                    body: CatalogBody::Pin { value: pin.clone() },
                    revision: pin.revision.clone(),
                }],
                result_ref: None,
                store_result: None,
            },
        }),
        scope(),
    ));
    let pins = CatalogPins::new(session, Arc::new(Diagnostics), authority());
    match ready(pins.transition(request)) {
        MutationOutcome::Unchanged { value, revision } => {
            assert_eq!(value, pin);
            assert_eq!(revision.as_str(), "original-catalog-generation");
        }
        _ => panic!("the original no-op result must be replayed"),
    }
}
#[test]
fn unknown_transition_preserves_actual_authority_original_identity_and_meaning() {
    let session = Arc::new(CatalogSession::new(
        View(CatalogOperationObservation::Unknown {
            operation_id: wire::OpaqueId("original".into()),
        }),
        scope(),
    ));
    let expected_authority = authority();
    let pins = CatalogPins::new(session, Arc::new(Diagnostics), expected_authority.clone());
    match ready(pins.transition(request())) {
        MutationOutcome::Unknown {
            operation_id,
            reconcile_key,
            evidence_refs,
        } => {
            assert_eq!(operation_id.as_str(), "original");
            assert_eq!(reconcile_key.operation_id, operation_id);
            assert_eq!(reconcile_key.request_id.as_str(), "original");
            assert_eq!(reconcile_key.authority, expected_authority);
            assert_eq!(
                reconcile_key.meaning_digest.domain().as_str(),
                "migra/catalog-mutation/1/jcs-rfc8785-v1"
            );
            assert!(evidence_refs.is_empty());
        }
        _ => panic!("an unknown original must remain reconcilable"),
    }
}
