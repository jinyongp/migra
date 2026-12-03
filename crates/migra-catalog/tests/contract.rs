use migra_catalog::{
    CatalogBody, CatalogCommitOutcome, CatalogConformanceRequirement, CatalogErrorCode, CatalogKey,
    CatalogNamespace, CatalogOperationObservation, CatalogTransactionSpec, CatalogViewKind,
    PinCommand, REQUIRED_CATALOG_CONFORMANCE, ResourceCommand, TombstoneCommand, TombstoneState,
};
use migra_contracts::{ArtifactRef, Digest, OpaqueId};
use serde_json::json;

#[allow(dead_code)]
fn positive_transaction_ownership<V: migra_catalog::CatalogView>(
    view: &mut V,
    context: migra_catalog::CatalogContext,
) -> Result<migra_catalog::CatalogRollback, migra_catalog::CatalogError> {
    use migra_catalog::CatalogTransaction;
    let transaction = view.begin(None, context)?;
    Ok(transaction.rollback())
}

#[allow(dead_code)]
fn positive_transaction_commit<T: migra_catalog::CatalogTransaction>(
    transaction: T,
    operation: migra_core::OperationId,
    digest: Digest,
) -> CatalogCommitOutcome<migra_catalog::CatalogCommit> {
    transaction.commit(operation, digest, None)
}

fn artifact() -> ArtifactRef {
    serde_json::from_value(json!({
        "kind":"migra.test_payload", "format_revision":1,
        "digest":format!("sha256:{}", "a".repeat(64)), "byte_length":"5"
    }))
    .unwrap()
}

fn fixture() -> CatalogTransactionSpec {
    serde_json::from_value(json!({
        "view":{"kind":"project","project_id":"project-a"},
        "operation_id":"operation-a", "payload_digest":format!("sha256:{}", "b".repeat(64)),
        "expected_generation":"generation-a",
        "checks":[], "puts":[{
            "key":{"kind":"project","key":{"kind":"draft","id":"draft-a"}},
            "body":{"kind":"content",
                "schema":{"id":"migra.test_payload","revision":1,"digest":format!("sha256:{}", "c".repeat(64))},
                "payload":artifact(), "references":[]},
            "expected":{"kind":"absent"}
        }],
        "pins":[], "resources":[], "tombstones":[]
    })).unwrap()
}

// This is a conformance-fixture interpreter, never a backend or commit executor.
fn transaction_violations(spec: &CatalogTransactionSpec) -> Vec<CatalogErrorCode> {
    let mut violations = Vec::new();
    let mut mutations: Vec<(CatalogKey, serde_json::Value)> = Vec::new();
    for check in &spec.checks {
        if !key_allowed(&spec.view, &check.key) {
            violations.push(CatalogErrorCode::Invalid);
        }
    }
    for put in &spec.puts {
        if !key_allowed(&spec.view, &put.key)
            || matches!(
                put.key,
                CatalogKey::Resource { .. }
                    | CatalogKey::Pin { .. }
                    | CatalogKey::Tombstone { .. }
                    | CatalogKey::Operation { .. }
            )
            || !matches!(put.body, CatalogBody::Content { .. })
        {
            violations.push(CatalogErrorCode::Invalid);
        }
        mutations.push((put.key.clone(), serde_json::to_value(put).unwrap()));
    }
    if matches!(spec.view, CatalogViewKind::Project { .. })
        && (!spec.pins.is_empty() || !spec.resources.is_empty() || !spec.tombstones.is_empty())
    {
        violations.push(CatalogErrorCode::Invalid);
    }
    for pin in &spec.pins {
        let id = match pin {
            PinCommand::Acquire { request } => request.pin_id.clone(),
            PinCommand::Transition { request } => request.pin_id.clone(),
        };
        mutations.push((CatalogKey::Pin { id }, serde_json::to_value(pin).unwrap()));
    }
    for resource in &spec.resources {
        let subject = match resource {
            ResourceCommand::BeginPublication { subject, .. }
            | ResourceCommand::ConfirmPublication { subject, .. }
            | ResourceCommand::AbortPublication { subject, .. } => subject.clone(),
        };
        mutations.push((
            CatalogKey::Resource { subject },
            serde_json::to_value(resource).unwrap(),
        ));
    }
    for tombstone in &spec.tombstones {
        let id = match tombstone {
            TombstoneCommand::Prepare { record, .. } => record.id.clone(),
            TombstoneCommand::Resolve { id, .. } => id.clone(),
        };
        mutations.push((
            CatalogKey::Tombstone { id },
            serde_json::to_value(tombstone).unwrap(),
        ));
    }
    for (index, (key, payload)) in mutations.iter().enumerate() {
        if mutations[..index]
            .iter()
            .any(|(previous_key, previous_payload)| {
                previous_key == key && previous_payload != payload
            })
        {
            violations.push(CatalogErrorCode::Invalid);
        }
    }
    violations
}

fn key_allowed(view: &CatalogViewKind, key: &CatalogKey) -> bool {
    match key {
        CatalogKey::Project { .. } => matches!(view, CatalogViewKind::Project { .. }),
        CatalogKey::Operation { .. } => true,
        _ => matches!(view, CatalogViewKind::Runtime { .. }),
    }
}

fn namespace_allowed(view: &CatalogViewKind, namespace: CatalogNamespace) -> bool {
    match namespace {
        CatalogNamespace::Operation => true,
        CatalogNamespace::Installation
        | CatalogNamespace::Selection
        | CatalogNamespace::Resource
        | CatalogNamespace::Pin
        | CatalogNamespace::Tombstone => matches!(view, CatalogViewKind::Runtime { .. }),
        _ => matches!(view, CatalogViewKind::Project { .. }),
    }
}

#[test]
fn independent_project_transaction_fixture_and_changed_duplicate_are_distinct() {
    let mut value = fixture();
    assert!(transaction_violations(&value).is_empty());
    let mut competing = value.puts[0].clone();
    if let CatalogBody::Content { payload, .. } = &mut competing.body {
        payload.digest = Digest(format!("sha256:{}", "d".repeat(64)));
    }
    value.puts.push(competing);
    assert_eq!(
        transaction_violations(&value),
        vec![CatalogErrorCode::Invalid]
    );
}

#[test]
fn protected_keys_cannot_bypass_typed_commands_through_content_put() {
    for key in [
        CatalogKey::Pin {
            id: OpaqueId("pin-a".into()),
        },
        CatalogKey::Tombstone {
            id: OpaqueId("tombstone-a".into()),
        },
        CatalogKey::Operation {
            id: OpaqueId("operation-a".into()),
        },
        CatalogKey::Resource {
            subject: serde_json::from_value(json!({"kind":"artifact","artifact":artifact()}))
                .unwrap(),
        },
    ] {
        let mut value = fixture();
        value.view = CatalogViewKind::Runtime {
            owner: OpaqueId("owner-a".into()),
        };
        value.puts[0].key = key;
        assert_eq!(
            transaction_violations(&value),
            vec![CatalogErrorCode::Invalid]
        );
    }
}

#[test]
fn project_and_runtime_views_cannot_read_or_scan_each_others_namespaces() {
    let project = CatalogViewKind::Project {
        project_id: OpaqueId("project-a".into()),
    };
    let runtime = CatalogViewKind::Runtime {
        owner: OpaqueId("owner-a".into()),
    };
    for namespace in [
        CatalogNamespace::Installation,
        CatalogNamespace::Selection,
        CatalogNamespace::Resource,
        CatalogNamespace::Pin,
        CatalogNamespace::Tombstone,
    ] {
        assert!(!namespace_allowed(&project, namespace));
        assert!(namespace_allowed(&runtime, namespace));
    }
    for namespace in [
        CatalogNamespace::Draft,
        CatalogNamespace::Environment,
        CatalogNamespace::BindingName,
        CatalogNamespace::ContextForWorktree,
        CatalogNamespace::Squash,
    ] {
        assert!(namespace_allowed(&project, namespace));
        assert!(!namespace_allowed(&runtime, namespace));
    }
    assert!(namespace_allowed(&project, CatalogNamespace::Operation));
    assert!(namespace_allowed(&runtime, CatalogNamespace::Operation));
    let project_key = fixture().puts.remove(0).key;
    assert!(!key_allowed(&runtime, &project_key));
}

#[test]
fn typed_mutations_remain_runtime_only() {
    let mut value = fixture();
    value.pins.push(
        serde_json::from_value(json!({
            "kind":"transition", "request":{"operation_id":"operation-a","pin_id":"pin-a",
                "expected":"revision-a", "next":{"kind":"released","release_evidence":[artifact()]},
                "evidence_refs":[artifact()]}
        }))
        .unwrap(),
    );
    assert_eq!(
        transaction_violations(&value),
        vec![CatalogErrorCode::Invalid]
    );
    value.view = CatalogViewKind::Runtime {
        owner: OpaqueId("owner-a".into()),
    };
    value.puts.clear();
    assert!(transaction_violations(&value).is_empty());
}

#[derive(Debug, PartialEq, Eq)]
enum JournalDecision {
    OriginalResult,
    PayloadConflict,
    ReconcileOriginal,
    CurrentJournalAbsence,
}

fn journal_decision(
    observation: &CatalogOperationObservation,
    requested: &Digest,
) -> JournalDecision {
    match observation {
        CatalogOperationObservation::Committed { payload_digest, .. }
        | CatalogOperationObservation::Rejected { payload_digest, .. } => {
            if payload_digest == requested {
                JournalDecision::OriginalResult
            } else {
                JournalDecision::PayloadConflict
            }
        }
        CatalogOperationObservation::Unknown { .. } => JournalDecision::ReconcileOriginal,
        CatalogOperationObservation::NotRecorded {} => JournalDecision::CurrentJournalAbsence,
    }
}

#[test]
fn same_operation_requires_same_digest_and_returns_original_commit() {
    let digest = Digest(format!("sha256:{}", "b".repeat(64)));
    let observation: CatalogOperationObservation = serde_json::from_value(json!({
        "kind":"committed", "commit":{"generation":"generation-b","changed":[]},
        "payload_digest":digest
    }))
    .unwrap();
    assert_eq!(
        journal_decision(&observation, &digest),
        JournalDecision::OriginalResult
    );
    assert_eq!(
        journal_decision(&observation, &Digest(format!("sha256:{}", "e".repeat(64)))),
        JournalDecision::PayloadConflict
    );
}

#[test]
fn unknown_operation_and_observed_journal_absence_never_collapse() {
    let digest = Digest(format!("sha256:{}", "b".repeat(64)));
    let unknown: CatalogOperationObservation =
        serde_json::from_value(json!({"kind":"unknown","operation_id":"operation-a"})).unwrap();
    let absent: CatalogOperationObservation =
        serde_json::from_value(json!({"kind":"not_recorded"})).unwrap();
    assert_eq!(
        journal_decision(&unknown, &digest),
        JournalDecision::ReconcileOriginal
    );
    assert_eq!(
        journal_decision(&absent, &digest),
        JournalDecision::CurrentJournalAbsence
    );
    let acknowledgement_lost: CatalogCommitOutcome<()> = serde_json::from_value(json!({
        "kind":"unknown","operation_id":"operation-a","reconcile_key":"journal-a"
    }))
    .unwrap();
    assert!(matches!(
        acknowledgement_lost,
        CatalogCommitOutcome::Unknown { .. }
    ));
    assert!(
        serde_json::from_value::<CatalogOperationObservation>(
            json!({"kind":"not_recorded","no_external_effect":true})
        )
        .is_err()
    );
}

#[derive(Debug, PartialEq, Eq)]
enum TombstoneTransition {
    Apply,
    Unchanged,
    Reject,
}

fn tombstone_transition(previous: &TombstoneState, next: &TombstoneState) -> TombstoneTransition {
    if previous == next
        && matches!(
            next,
            TombstoneState::Deleted { .. } | TombstoneState::Missing { .. }
        )
    {
        return TombstoneTransition::Unchanged;
    }
    match (previous, next) {
        (
            TombstoneState::Prepared {},
            TombstoneState::DeleteUnknown { .. }
            | TombstoneState::Deleted { .. }
            | TombstoneState::Missing { .. },
        )
        | (
            TombstoneState::DeleteUnknown { .. },
            TombstoneState::Deleted { .. } | TombstoneState::Missing { .. },
        ) => TombstoneTransition::Apply,
        _ => TombstoneTransition::Reject,
    }
}

#[test]
fn tombstone_resolution_is_one_way_and_preserves_exact_terminal_evidence() {
    let prepared = TombstoneState::Prepared {};
    let unknown = TombstoneState::DeleteUnknown {
        evidence: vec![artifact()],
    };
    let deleted = TombstoneState::Deleted {
        evidence: vec![artifact()],
    };
    let missing = TombstoneState::Missing {
        evidence: vec![artifact()],
    };
    assert_eq!(
        tombstone_transition(&prepared, &unknown),
        TombstoneTransition::Apply
    );
    assert_eq!(
        tombstone_transition(&unknown, &deleted),
        TombstoneTransition::Apply
    );
    assert_eq!(
        tombstone_transition(&prepared, &missing),
        TombstoneTransition::Apply
    );
    assert_eq!(
        tombstone_transition(&deleted, &deleted),
        TombstoneTransition::Unchanged
    );
    assert_eq!(
        tombstone_transition(&deleted, &missing),
        TombstoneTransition::Reject
    );
    assert_eq!(
        tombstone_transition(&missing, &prepared),
        TombstoneTransition::Reject
    );
    assert_eq!(
        tombstone_transition(&deleted, &TombstoneState::Deleted { evidence: vec![] }),
        TombstoneTransition::Reject
    );
}

#[test]
fn read_only_recovery_and_commit_safety_are_explicit_requirements() {
    for requirement in [
        CatalogConformanceRequirement::ReadOnlyNeverCreatesMigratesOrBypassesLiveWal,
        CatalogConformanceRequirement::CreateNewRequiresConfirmedAbsence,
        CatalogConformanceRequirement::CommitAndJournalAreOneDurableTransaction,
        CatalogConformanceRequirement::NewPinAndTombstoneSerializeAtSameGeneration,
        CatalogConformanceRequirement::StaleGenerationNeverSilentlyRebased,
        CatalogConformanceRequirement::AbortPublicationRequiresFinalNameAbsenceEvidence,
        CatalogConformanceRequirement::OldTombstoneCannotDeleteNewIncarnation,
        CatalogConformanceRequirement::DropIsNotConfirmedRollback,
    ] {
        assert!(REQUIRED_CATALOG_CONFORMANCE.contains(&requirement));
    }
    let manifest = include_str!("../Cargo.toml");
    assert!(!manifest.contains("migra-app"));
    assert!(manifest.contains("default = []"));
    assert!(manifest.contains("rusqlite = { workspace = true, optional = true }"));
    assert!(!manifest.contains("sqlx"));
}
