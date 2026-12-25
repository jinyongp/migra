use super::*;
use migra_catalog::*;
use migra_core::{Budget, OperationId, ScalarSemantics, StandardScalars};
use std::{collections::VecDeque, sync::Mutex};

fn subject(value: &str) -> ResourceSubject {
    ResourceSubject::Blob {
        blob: wire::BlobRef {
            digest: codec::sha256(value.as_bytes()),
            byte_length: wire::UInt64Decimal(value.len().to_string()),
        },
    }
}
fn evidence() -> wire::ArtifactRef {
    wire::ArtifactRef {
        kind: "migra.test_evidence".into(),
        format_revision: 1,
        digest: codec::sha256(b"observed"),
        byte_length: wire::UInt64Decimal("8".into()),
    }
}
fn resource(value: &str, members: &[&str]) -> CatalogRecord {
    let subject = subject(value);
    CatalogRecord {
        key: CatalogKey::Resource {
            subject: subject.clone(),
        },
        revision: wire::Revision("resource-1".into()),
        body: CatalogBody::Resource {
            value: ResourceRecord {
                subject,
                revision: wire::Revision("resource-1".into()),
                materialization_generation: wire::Revision("materialization-1".into()),
                closure_members: members.iter().map(|v| subject_fn(v)).collect(),
                state: ResourceState::Available {},
                materialization_evidence: vec![evidence()],
            },
        },
    }
}
fn subject_fn(value: &str) -> ResourceSubject {
    subject(value)
}
fn pin(state: PinState) -> CatalogRecord {
    CatalogRecord {
        key: CatalogKey::Pin {
            id: wire::OpaqueId("pin".into()),
        },
        revision: wire::Revision("pin-1".into()),
        body: CatalogBody::Pin {
            value: PinRecord {
                id: wire::OpaqueId("pin".into()),
                subject: subject("root"),
                owner: PinOwner::Run {
                    run_id: wire::OpaqueId("run".into()),
                },
                state,
                revision: wire::Revision("pin-1".into()),
                transition_operation_id: wire::OpaqueId("pin-original".into()),
                evidence_refs: vec![],
            },
        },
    }
}
fn snapshot(rows: Vec<CatalogRecord>) -> Result<RetentionSnapshot, CatalogError> {
    RetentionSnapshot::from_rows(
        CatalogViewKind::Runtime {
            owner: wire::OpaqueId("owner".into()),
        },
        wire::Revision("generation-1".into()),
        rows,
        1024,
    )
}
fn candidate(value: &str) -> PruneCandidate {
    PruneCandidate {
        subject: subject(value),
        expected_resource_revision: wire::Revision("resource-1".into()),
    }
}

#[test]
fn pending_active_and_held_pins_protect_the_transitive_closure() {
    for state in [
        PinState::Pending {
            operation_id: wire::OpaqueId("original".into()),
        },
        PinState::Active {
            binding_evidence: vec![evidence()],
        },
        PinState::Held {
            reason_code: "recovery".into(),
            evidence: vec![evidence()],
        },
    ] {
        let view = snapshot(vec![
            resource("root", &["middle"]),
            resource("middle", &["leaf"]),
            resource("leaf", &[]),
            resource("free", &[]),
            pin(state),
        ])
        .unwrap();
        let assessed = view
            .assess(vec![candidate("leaf"), candidate("free")])
            .unwrap();
        assert!(
            assessed.candidates[0]
                .blockers
                .contains(&RetentionBlocker::Pin {
                    id: wire::OpaqueId("pin".into())
                })
        );
        assert!(
            assessed.candidates[0]
                .blockers
                .contains(&RetentionBlocker::ResourceReference {
                    subject: subject("middle")
                })
        );
        assert!(assessed.candidates[1].blockers.is_empty());
        assert_eq!(assessed.generation, wire::Revision("generation-1".into()));
    }
}

#[test]
fn released_pins_require_evidence_and_do_not_release_resource_references() {
    assert!(
        snapshot(vec![
            resource("root", &[]),
            pin(PinState::Released {
                release_evidence: vec![]
            })
        ])
        .is_err()
    );
    let view = snapshot(vec![
        resource("root", &["leaf"]),
        resource("leaf", &[]),
        pin(PinState::Released {
            release_evidence: vec![evidence()],
        }),
    ])
    .unwrap();
    let assessed = view
        .assess(vec![candidate("root"), candidate("leaf")])
        .unwrap();
    assert!(assessed.candidates[0].blockers.is_empty());
    assert_eq!(
        assessed.candidates[1].blockers,
        vec![RetentionBlocker::ResourceReference {
            subject: subject("root")
        }]
    );
}

#[test]
fn incomplete_graph_stale_revision_and_repeated_scope_do_not_become_eligible() {
    assert!(snapshot(vec![resource("root", &["missing"])]).is_err());
    assert!(
        snapshot(vec![pin(PinState::Pending {
            operation_id: wire::OpaqueId("original".into())
        })])
        .is_err()
    );
    let view = snapshot(vec![resource("root", &[])]).unwrap();
    assert!(
        view.assess(vec![candidate("root"), candidate("root")])
            .is_err()
    );
    let mut changed = candidate("root");
    changed.expected_resource_revision = wire::Revision("stale".into());
    let assessed = view.assess(vec![changed, candidate("missing")]).unwrap();
    assert_eq!(
        assessed.candidates[0].blockers,
        vec![RetentionBlocker::ChangedRevision {
            observed: wire::Revision("resource-1".into())
        }]
    );
    assert_eq!(
        assessed.candidates[1].blockers,
        vec![RetentionBlocker::MissingResource]
    );
}

#[test]
fn a_run_of_a_version_that_is_not_installed_does_not_break_the_graph() {
    let installed = |kind: &str| wire::ArtifactRef {
        kind: kind.into(),
        ..evidence()
    };
    let runtime = ResourceSubject::RuntimeBytes {
        requirement: wire::storage::RuntimeRequirement {
            release_manifest: installed("migra.release"),
            executable_digest: codec::sha256(b"executable"),
            native_target: "x86_64-unknown-linux-gnu".into(),
        },
    };
    let mut root = resource("root", &["leaf"]);
    let CatalogBody::Resource { value } = &mut root.body else {
        unreachable!()
    };
    value.closure_members.extend([
        runtime,
        ResourceSubject::Artifact {
            artifact: installed("migra.release"),
        },
        ResourceSubject::Artifact {
            artifact: installed("migra.schemas"),
        },
    ]);
    let held = pin(PinState::Active {
        binding_evidence: vec![evidence()],
    });
    let view = snapshot(vec![root, resource("leaf", &[]), held]).unwrap();
    let assessed = view.assess(vec![candidate("leaf")]).unwrap();
    assert_eq!(assessed.candidates[0].blockers.len(), 2);
}

#[test]
fn cycles_are_bounded_and_keep_live_references_protected() {
    let mut view = snapshot(vec![
        resource("root", &["leaf"]),
        resource("leaf", &["root"]),
        pin(PinState::Pending {
            operation_id: wire::OpaqueId("original".into()),
        }),
    ])
    .unwrap();
    let assessment = view.assess(vec![candidate("leaf")]).unwrap();
    assert_eq!(assessment.candidates[0].blockers.len(), 2);
    view.max_edges = 2;
    assert!(view.assess(vec![candidate("leaf")]).is_err());
}

#[test]
fn authoritative_content_and_original_tombstone_protect_resources() {
    let artifact = evidence();
    let artifact_subject = ResourceSubject::Artifact {
        artifact: artifact.clone(),
    };
    let artifact_row = CatalogRecord {
        key: CatalogKey::Resource {
            subject: artifact_subject.clone(),
        },
        revision: wire::Revision("resource-1".into()),
        body: CatalogBody::Resource {
            value: ResourceRecord {
                subject: artifact_subject,
                revision: wire::Revision("resource-1".into()),
                materialization_generation: wire::Revision("materialization-1".into()),
                closure_members: vec![subject("root")],
                state: ResourceState::Available {},
                materialization_evidence: vec![evidence()],
            },
        },
    };
    let selection = CatalogKey::Selection {
        name: wire::OpaqueId("arbitrary-env-blue".into()),
    };
    let content = CatalogRecord {
        key: selection.clone(),
        revision: wire::Revision("selection-1".into()),
        body: CatalogBody::Content {
            schema: wire::SchemaRef {
                id: "migra.test".into(),
                revision: 1,
                digest: codec::sha256(b"fixed-test-schema"),
            },
            payload: artifact,
            references: vec![],
        },
    };
    let tombstone = CatalogRecord {
        key: CatalogKey::Tombstone {
            id: wire::OpaqueId("tombstone".into()),
        },
        revision: wire::Revision("tombstone-1".into()),
        body: CatalogBody::Tombstone {
            value: TombstoneRecord {
                id: wire::OpaqueId("tombstone".into()),
                prune_id: wire::OpaqueId("prune".into()),
                subject: subject("free"),
                expected_resource_revision: wire::Revision("resource-1".into()),
                state: TombstoneState::DeleteUnknown {
                    evidence: vec![evidence()],
                },
                revision: wire::Revision("tombstone-1".into()),
                retention_evidence: vec![evidence()],
            },
        },
    };
    let view = snapshot(vec![
        resource("root", &[]),
        resource("free", &[]),
        artifact_row,
        content,
        tombstone,
    ])
    .unwrap();
    let assessed = view
        .assess(vec![candidate("root"), candidate("free")])
        .unwrap();
    assert!(
        assessed.candidates[0]
            .blockers
            .contains(&RetentionBlocker::CatalogReference { key: selection })
    );
    assert_eq!(
        assessed.candidates[1].blockers,
        vec![RetentionBlocker::Tombstone {
            id: wire::OpaqueId("tombstone".into())
        }]
    );
}

struct ScanView(Mutex<VecDeque<(CatalogNamespace, Option<String>, CatalogSnapshot)>>);
struct NoTransaction;
impl CatalogView for ScanView {
    type Transaction<'a> = NoTransaction;
    fn scan(&self, request: CatalogScanRequest) -> Result<CatalogSnapshot, CatalogError> {
        let (namespace, cursor, result) = self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .expect("bounded expected scan");
        assert_eq!(request.namespace, namespace);
        assert_eq!(request.cursor, cursor);
        Ok(result)
    }
    fn read(&self, _: CatalogReadRequest) -> Result<CatalogSnapshot, CatalogError> {
        panic!("scan never reads")
    }
    fn begin(
        &mut self,
        _: Option<wire::Revision>,
        _: CatalogContext,
    ) -> Result<NoTransaction, CatalogError> {
        panic!("scan never mutates")
    }
    fn lookup_operation(
        &self,
        _: OperationId,
        _: CatalogContext,
    ) -> Result<CatalogOperationObservation, CatalogError> {
        panic!("scan never replays")
    }
    fn close(self) -> Result<(), CatalogError> {
        Ok(())
    }
}
impl CatalogTransaction for NoTransaction {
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
        _: OperationId,
        _: wire::Digest,
        _: Option<wire::ArtifactRef>,
    ) -> CatalogCommitOutcome<CatalogCommit> {
        unreachable!()
    }
    fn rollback(self) -> CatalogRollback {
        unreachable!()
    }
}
fn call() -> CallContext {
    CallContext {
        correlation_id: StandardScalars.identity("scan".into()).unwrap(),
        deadline: None,
        budget: Budget {
            limits: BTreeMap::new(),
        },
    }
}
type ScanPage<'a> = (
    CatalogNamespace,
    Option<&'a str>,
    &'a str,
    Vec<CatalogRecord>,
    Option<&'a str>,
);
fn scan(
    pages: Vec<ScanPage<'_>>,
    limits: RetentionLimits,
) -> Result<RetentionSnapshot, CatalogError> {
    let view = ScanView(Mutex::new(
        pages
            .into_iter()
            .map(|(ns, cursor, generation, records, next)| {
                (
                    ns,
                    cursor.map(str::to_owned),
                    CatalogSnapshot {
                        generation: wire::Revision(generation.into()),
                        records,
                        next_cursor: next.map(str::to_owned),
                    },
                )
            })
            .collect(),
    ));
    RetentionSnapshot::scan(
        &CatalogSession::new(
            view,
            CatalogViewKind::Runtime {
                owner: wire::OpaqueId("owner".into()),
            },
        ),
        limits,
        &call(),
    )
}
fn limits() -> RetentionLimits {
    RetentionLimits {
        page_size: 2,
        max_pages: 12,
        max_records: 16,
        max_bytes: 65536,
        max_edges: 1024,
    }
}

#[test]
fn actual_scanner_requires_complete_pages_at_one_generation() {
    use CatalogNamespace::*;
    let pages = vec![
        (Installation, None, "generation-1", vec![], None),
        (Selection, None, "generation-1", vec![], None),
        (
            Resource,
            None,
            "generation-1",
            vec![resource("root", &[])],
            Some("next"),
        ),
        (
            Resource,
            Some("next"),
            "generation-1",
            vec![resource("free", &[])],
            None,
        ),
        (Pin, None, "generation-1", vec![], None),
        (Tombstone, None, "generation-1", vec![], None),
    ];
    let snapshot = scan(pages.clone(), limits()).unwrap();
    assert!(
        snapshot.assess(vec![candidate("free")]).unwrap().candidates[0]
            .blockers
            .is_empty()
    );
    let mut changed = pages.clone();
    changed[3].2 = "generation-2";
    assert!(matches!(
        scan(changed, limits()),
        Err(CatalogError {
            code: CatalogErrorCode::Conflict,
            ..
        })
    ));
    let mut repeated = pages.clone();
    repeated[3].4 = Some("next");
    assert!(matches!(
        scan(repeated, limits()),
        Err(CatalogError {
            code: CatalogErrorCode::Corrupt,
            ..
        })
    ));
    let mut duplicate = pages.clone();
    duplicate[3].3 = vec![resource("root", &[])];
    assert!(matches!(
        scan(duplicate, limits()),
        Err(CatalogError {
            code: CatalogErrorCode::Corrupt,
            ..
        })
    ));
    let mut wrong_namespace = pages.clone();
    wrong_namespace[0].3 = vec![resource("root", &[])];
    assert!(matches!(
        scan(wrong_namespace, limits()),
        Err(CatalogError {
            code: CatalogErrorCode::Corrupt,
            ..
        })
    ));
    for budget in [
        RetentionLimits {
            max_pages: 2,
            ..limits()
        },
        RetentionLimits {
            max_records: 1,
            ..limits()
        },
        RetentionLimits {
            max_bytes: 1,
            ..limits()
        },
    ] {
        assert!(matches!(
            scan(pages.clone(), budget),
            Err(CatalogError {
                code: CatalogErrorCode::BudgetExceeded,
                ..
            })
        ));
    }
}
