//! Pure predicates and stable replay addressing; no native authority is attested.
use super::*;
use migra_core::{ScalarSemantics, StandardScalars};
use w::{cli::*, environment_records::EnvironmentRecordCodec, registry::BuiltinRegistry};
fn id<T>(value: &str) -> c::Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn record(name: &str) -> w::environment_records::FrozenEnvironmentRecord {
    let registry = BuiltinRegistry::load(|cause: CodecFailure| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap();
    EnvironmentRecordCodec::new(&registry)
        .environment(
            &EnvironmentRecord {
                kind: EnvironmentRecordKind::EnvironmentRecord,
                format_revision: FormatRevisionOne(1),
                id: w::OpaqueId("environment".into()),
                state: EnvironmentState::Active {
                    name: name.into(),
                    binding_ids: vec![],
                },
            },
            CodecLimits {
                max_bytes: w::UInt64Decimal("1048576".into()),
                max_depth: 64,
                max_items: w::UInt64Decimal("65536".into()),
            },
        )
        .unwrap()
}
fn call() -> CallContext {
    CallContext {
        correlation_id: id("invocation"),
        deadline: None,
        budget: c::Budget {
            limits: [(StandardScalars.name("store.entries".into()).unwrap(), 32)]
                .into_iter()
                .collect(),
        },
    }
}
#[test]
fn publication_replay_addresses_bind_original_full_artifact_and_phase() {
    let record = record("customer/고객 α");
    let parent = id("original");
    let first = publication(&parent, &record, &[], &call()).unwrap();
    let again = publication(&parent, &record, &[], &call()).unwrap();
    assert_eq!(first.upload, again.upload);
    assert_eq!(first.publish, again.publish);
    assert_ne!(first.upload, first.publish);
    assert_ne!(
        first.publish,
        publication(&id("replacement"), &record, &[], &call())
            .unwrap()
            .publish
    );
    let changed = self::record("customer/다른 환경");
    assert_ne!(
        first.publish,
        publication(&parent, &changed, &[], &call())
            .unwrap()
            .publish
    );
    assert_eq!(
        first.closure.blobs[0].digest,
        w::codec::sha256(record.bytes())
    );
}
#[test]
fn unknown_partial_publication_and_foreign_receipts_never_advance() {
    let record = record("customer/고객 α");
    let planned = publication(&id("original"), &record, &[], &call()).unwrap();
    let reference = ArtifactPublication {
        artifact: record.artifact().clone(),
        closure: planned.closure.clone(),
        publication_pin: None,
        catalog_revision: w::Revision("native-generation".into()),
    };
    let revision = StandardScalars
        .revision("native-generation".into())
        .unwrap();
    let unknown = RecordPublicationOutcome::Original(StoreOperationObservation::Unknown {
        operation_id: planned.publish.clone(),
        evidence_refs: vec![],
        partial: Some(StoreOperationResult::ArtifactPublished {
            publication: reference.clone(),
        }),
    });
    assert!(!publication_confirmed(&unknown, &planned));
    let observed = |publication| {
        RecordPublicationOutcome::Original(StoreOperationObservation::Committed {
            result: StoreOperationResult::ArtifactPublished { publication },
            revision: revision.clone(),
        })
    };
    assert!(publication_confirmed(
        &observed(reference.clone()),
        &planned
    ));
    let mut foreign = reference.clone();
    foreign.catalog_revision.0 = "other-generation".into();
    assert!(!publication_confirmed(&observed(foreign), &planned));
    let mut foreign = reference;
    foreign.artifact.digest = w::codec::sha256(b"foreign");
    assert!(!publication_confirmed(&observed(foreign), &planned));
}
#[test]
fn pending_released_and_foreign_project_pins_are_not_live_retention() {
    let record = record("customer/고객 α");
    let owner = PinOwner::ProjectLock {
        project_id: w::OpaqueId("project".into()),
        worktree_id: w::OpaqueId("worktree".into()),
        lock_digest: w::codec::sha256(b"lock"),
    };
    let subject = ResourceSubject::Artifact {
        artifact: record.artifact().clone(),
    };
    let pin_id = id("pin");
    let mut pin = PinRecord {
        id: w::OpaqueId("pin".into()),
        owner: owner.clone(),
        subject: subject.clone(),
        state: PinState::Active {
            binding_evidence: vec![record.artifact().clone()],
        },
        revision: w::Revision("pin-r1".into()),
        transition_operation_id: w::OpaqueId("activation".into()),
        evidence_refs: vec![],
    };
    assert!(live_pin(&pin, &pin_id, &owner, &subject));
    pin.state = PinState::Pending {
        operation_id: w::OpaqueId("acquisition".into()),
    };
    assert!(!live_pin(&pin, &pin_id, &owner, &subject));
    pin.state = PinState::Released {
        release_evidence: vec![record.artifact().clone()],
    };
    assert!(!live_pin(&pin, &pin_id, &owner, &subject));
    pin.state = PinState::Active {
        binding_evidence: vec![record.artifact().clone()],
    };
    if let PinOwner::ProjectLock { project_id, .. } = &mut pin.owner {
        project_id.0 = "foreign-project".into();
    }
    assert!(!live_pin(&pin, &pin_id, &owner, &subject));
}
