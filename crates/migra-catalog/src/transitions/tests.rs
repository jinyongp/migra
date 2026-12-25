use super::*;
use migra_contracts::{
    SchemaRef, UInt64Decimal,
    storage::{PinTransitionRequestBody, ResourceSubject},
};

#[derive(Default)]
struct Rows(Vec<CatalogRecord>);
impl TransactionRecords for Rows {
    fn get(&self, key: &CatalogKey) -> Result<Option<CatalogRecord>, CatalogError> {
        Ok(self.0.iter().find(|r| r.key == *key).cloned())
    }
    fn set(&mut self, record: CatalogRecord) -> Result<(), CatalogError> {
        self.0.retain(|r| r.key != record.key);
        self.0.push(record);
        Ok(())
    }
    fn live_pins(&self, subject: &ResourceSubject) -> Result<Vec<PinRecord>, CatalogError> {
        Ok(self
            .0
            .iter()
            .filter_map(|r| match &r.body {
                CatalogBody::Pin { value }
                    if value.subject == *subject
                        && !matches!(value.state, PinState::Released { .. }) =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .collect())
    }
    fn live_referrers(
        &self,
        subject: &ResourceSubject,
    ) -> Result<Vec<ResourceRecord>, CatalogError> {
        Ok(self
            .0
            .iter()
            .filter_map(|r| match &r.body {
                CatalogBody::Resource { value }
                    if value.subject != *subject
                        && value.closure_members.contains(subject)
                        && !matches!(value.state, ResourceState::Deleted { .. }) =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .collect())
    }
    fn tombstones_for(
        &self,
        subject: &ResourceSubject,
    ) -> Result<Vec<TombstoneRecord>, CatalogError> {
        Ok(self
            .0
            .iter()
            .filter_map(|r| match &r.body {
                CatalogBody::Tombstone { value } if value.subject == *subject => {
                    Some(value.clone())
                }
                _ => None,
            })
            .collect())
    }
}
fn revision(s: &str) -> Revision {
    Revision(s.into())
}
fn id(s: &str) -> OpaqueId {
    OpaqueId(s.into())
}
fn evidence() -> ArtifactRef {
    ArtifactRef {
        kind: "migra.test_evidence".into(),
        format_revision: 1,
        digest: Digest(format!("sha256:{}", "0".repeat(64))),
        byte_length: UInt64Decimal("1".into()),
    }
}
fn subject() -> ResourceSubject {
    ResourceSubject::Artifact {
        artifact: evidence(),
    }
}
fn rows() -> Rows {
    let subject = subject();
    let record_revision = revision("r1");
    Rows(vec![CatalogRecord {
        key: CatalogKey::Resource {
            subject: subject.clone(),
        },
        revision: record_revision.clone(),
        body: CatalogBody::Resource {
            value: ResourceRecord {
                subject,
                revision: record_revision,
                materialization_generation: revision("materialization-original"),
                closure_members: vec![],
                state: ResourceState::Available {},
                materialization_evidence: vec![evidence()],
            },
        },
    }])
}
fn acquire() -> PinCommand {
    PinCommand::Acquire {
        request: PinAcquireRequestBody {
            operation_id: id("acquire"),
            pin_id: id("pin"),
            subject: subject(),
            owner: PinOwner::Run {
                run_id: id("original-run"),
            },
            expected: ExpectedRevision::Absent {},
            evidence_refs: vec![],
        },
    }
}
fn prepare() -> TombstoneCommand {
    TombstoneCommand::Prepare {
        record: TombstonePrepare {
            id: id("tombstone"),
            prune_id: id("prune"),
            subject: subject(),
            expected_resource_revision: revision("r1"),
            retention_evidence: vec![evidence()],
        },
        expected_generation: revision("g1"),
    }
}

#[test]
fn pending_pin_wins_gc_race_and_released_pin_never_restarts() {
    let mut rows = rows();
    pin(&mut rows, acquire(), revision("r2")).unwrap();
    assert_eq!(
        tombstone(&mut rows, prepare(), &revision("g1"), revision("r3"))
            .unwrap_err()
            .code,
        CatalogErrorCode::Conflict
    );
    let before = rows.live_pins(&subject()).unwrap()[0].clone();
    pin(
        &mut rows,
        PinCommand::Transition {
            request: PinTransitionRequestBody {
                operation_id: id("release"),
                pin_id: id("pin"),
                expected: revision("r2"),
                next: PinState::Released {
                    release_evidence: vec![evidence()],
                },
                evidence_refs: vec![],
            },
        },
        revision("r3"),
    )
    .unwrap();
    let after = rows
        .get(&CatalogKey::Pin { id: id("pin") })
        .unwrap()
        .unwrap();
    let CatalogBody::Pin { value: after } = after.body else {
        panic!("pin body");
    };
    assert_eq!(after.owner, before.owner);
    assert_eq!(after.subject, before.subject);
    assert_eq!(
        pin(&mut rows, acquire(), revision("r4")).unwrap_err().code,
        CatalogErrorCode::Conflict
    );
}

#[test]
fn publication_and_member_deletion_fence_serialize_before_any_native_write() {
    let root = ResourceSubject::Artifact {
        artifact: ArtifactRef {
            digest: Digest(format!("sha256:{}", "1".repeat(64))),
            ..evidence()
        },
    };
    let begin = || ResourceCommand::BeginPublication {
        subject: root.clone(),
        original_operation_id: id("root-publish"),
        expected: ExpectedRevision::Absent {},
        closure_members: vec![subject()],
        publication_pin: Box::new(PinAcquireRequestBody {
            operation_id: id("reserve-child"),
            pin_id: id("root-pin"),
            subject: root.clone(),
            owner: PinOwner::Publication {
                operation_id: id("root-publish"),
            },
            expected: ExpectedRevision::Absent {},
            evidence_refs: vec![],
        }),
    };
    let mut deletion_first = rows();
    tombstone(
        &mut deletion_first,
        prepare(),
        &revision("g1"),
        revision("r2"),
    )
    .unwrap();
    let original_len = deletion_first.0.len();
    assert_eq!(
        resource_command(
            &mut deletion_first,
            begin(),
            id("reserve-child"),
            revision("r3")
        )
        .unwrap_err()
        .code,
        CatalogErrorCode::Conflict
    );
    assert_eq!(deletion_first.0.len(), original_len);
    let mut publication_first = rows();
    resource_command(
        &mut publication_first,
        begin(),
        id("reserve-child"),
        revision("r2"),
    )
    .unwrap();
    assert_eq!(
        tombstone(
            &mut publication_first,
            prepare(),
            &revision("g1"),
            revision("r3")
        )
        .unwrap_err()
        .code,
        CatalogErrorCode::Conflict
    );
}

#[test]
fn a_record_can_name_a_version_that_is_not_installed_but_no_other_absent_document() {
    let begin = |kind: &str| {
        let root = ResourceSubject::Artifact {
            artifact: ArtifactRef {
                digest: Digest(format!("sha256:{}", "1".repeat(64))),
                ..evidence()
            },
        };
        ResourceCommand::BeginPublication {
            subject: root.clone(),
            original_operation_id: id("root-publish"),
            expected: ExpectedRevision::Absent {},
            closure_members: vec![
                subject(),
                ResourceSubject::Artifact {
                    artifact: ArtifactRef {
                        kind: kind.into(),
                        digest: Digest(format!("sha256:{}", "2".repeat(64))),
                        ..evidence()
                    },
                },
            ],
            publication_pin: Box::new(PinAcquireRequestBody {
                operation_id: id("reserve-child"),
                pin_id: id("root-pin"),
                subject: root,
                owner: PinOwner::Publication {
                    operation_id: id("root-publish"),
                },
                expected: ExpectedRevision::Absent {},
                evidence_refs: vec![],
            }),
        }
    };
    for kind in ["migra.release", "migra.schemas"] {
        resource_command(
            &mut rows(),
            begin(kind),
            id("reserve-child"),
            revision("r2"),
        )
        .unwrap();
    }
    assert!(
        resource_command(
            &mut rows(),
            begin("migra.plan"),
            id("reserve-child"),
            revision("r2")
        )
        .is_err()
    );
}

#[test]
fn tombstone_fences_new_pins_without_claiming_native_deletion() {
    let mut rows = rows();
    tombstone(&mut rows, prepare(), &revision("g1"), revision("r2")).unwrap();
    assert!(matches!(
        resource(&rows, &subject()).unwrap().state,
        ResourceState::Available {}
    ));
    assert_eq!(
        pin(&mut rows, acquire(), revision("r3")).unwrap_err().code,
        CatalogErrorCode::Conflict
    );
    tombstone(
        &mut rows,
        TombstoneCommand::Resolve {
            id: id("tombstone"),
            expected: revision("r2"),
            next: TombstoneState::DeleteUnknown {
                evidence: vec![evidence()],
            },
        },
        &revision("g2"),
        revision("r3"),
    )
    .unwrap();
    assert!(matches!(
        resource(&rows, &subject()).unwrap().state,
        ResourceState::Available {}
    ));
    assert_eq!(
        pin(&mut rows, acquire(), revision("r4")).unwrap_err().code,
        CatalogErrorCode::Conflict
    );
}

#[test]
fn settled_deletion_can_republish_with_new_generation_and_old_receipt_cannot_touch_it() {
    let mut rows = rows();
    tombstone(&mut rows, prepare(), &revision("g1"), revision("r2")).unwrap();
    let settled = TombstoneState::Deleted {
        evidence: vec![evidence()],
    };
    tombstone(
        &mut rows,
        TombstoneCommand::Resolve {
            id: id("tombstone"),
            expected: revision("r2"),
            next: settled.clone(),
        },
        &revision("g2"),
        revision("r3"),
    )
    .unwrap();
    let pin = PinAcquireRequestBody {
        operation_id: id("republish"),
        pin_id: id("new-pin"),
        subject: subject(),
        owner: PinOwner::Publication {
            operation_id: id("republish"),
        },
        expected: ExpectedRevision::Absent {},
        evidence_refs: vec![],
    };
    resource_command(
        &mut rows,
        ResourceCommand::BeginPublication {
            original_operation_id: id("republish"),
            subject: subject(),
            expected: ExpectedRevision::Exact {
                revision: revision("r3"),
            },
            closure_members: vec![],
            publication_pin: Box::new(pin),
        },
        id("republish"),
        revision("r4"),
    )
    .unwrap();
    let generation = resource(&rows, &subject())
        .unwrap()
        .materialization_generation;
    assert_ne!(generation, revision("materialization-original"));
    tombstone(
        &mut rows,
        TombstoneCommand::Resolve {
            id: id("tombstone"),
            expected: revision("r3"),
            next: settled,
        },
        &revision("g3"),
        revision("r5"),
    )
    .unwrap();
    assert_eq!(
        resource(&rows, &subject())
            .unwrap()
            .materialization_generation,
        generation
    );
    assert!(
        matches!(resource(&rows,&subject()).unwrap().state,ResourceState::Reserved { operation_id } if operation_id==id("republish"))
    );
}

#[test]
fn generic_put_cannot_bypass_resource_lifecycle_and_cas_rejects_stale_reads() {
    let mut rows = rows();
    let put_request = CatalogPut {
        key: CatalogKey::Resource { subject: subject() },
        expected: ExpectedRevision::Exact {
            revision: revision("r1"),
        },
        body: CatalogBody::Content {
            schema: SchemaRef {
                id: "test".into(),
                revision: 1,
                digest: evidence().digest,
            },
            payload: evidence(),
            references: vec![],
        },
    };
    assert_eq!(
        put(&mut rows, put_request, revision("r2"))
            .unwrap_err()
            .code,
        CatalogErrorCode::Invalid
    );
    assert_eq!(
        check(
            &rows,
            &CatalogReadCondition {
                key: CatalogKey::Resource { subject: subject() },
                expected: ExpectedRevision::Exact {
                    revision: revision("wrong")
                }
            }
        )
        .unwrap_err()
        .code,
        CatalogErrorCode::Conflict
    );
    assert_eq!(rows.0.len(), 1);
}

#[test]
fn child_transactions_preserve_the_original_publication_owner() {
    let mut rows = Rows(vec![]);
    resource_command(
        &mut rows,
        ResourceCommand::BeginPublication {
            subject: subject(),
            original_operation_id: id("publication-root"),
            expected: ExpectedRevision::Absent {},
            closure_members: vec![],
            publication_pin: Box::new(PinAcquireRequestBody {
                operation_id: id("reserve-child"),
                pin_id: id("publication-pin"),
                subject: subject(),
                owner: PinOwner::Publication {
                    operation_id: id("publication-root"),
                },
                expected: ExpectedRevision::Absent {},
                evidence_refs: vec![],
            }),
        },
        id("reserve-child"),
        revision("reserved-r1"),
    )
    .unwrap();
    let confirm = |owner| ResourceCommand::ConfirmPublication {
        subject: subject(),
        original_operation_id: id(owner),
        expected: revision("reserved-r1"),
        materialization_evidence: vec![evidence()],
    };
    assert_eq!(
        resource_command(
            &mut rows,
            confirm("different-root"),
            id("finish-child"),
            revision("available-r2")
        )
        .unwrap_err()
        .code,
        CatalogErrorCode::Conflict
    );
    resource_command(
        &mut rows,
        confirm("publication-root"),
        id("finish-child"),
        revision("available-r2"),
    )
    .unwrap();
    let resource = resource(&rows, &subject()).unwrap();
    assert!(matches!(resource.state, ResourceState::Available {}));
    assert_eq!(resource.materialization_generation, revision("reserved-r1"));
}
