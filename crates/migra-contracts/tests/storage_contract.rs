#![cfg(feature = "schema")]
use migra_contracts::storage::*;
use serde_json::{Value, json};

fn valid<T: schemars::JsonSchema>(value: &Value) -> bool {
    let schema = serde_json::to_value(schemars::schema_for!(T)).unwrap();
    jsonschema::validator_for(&schema).unwrap().is_valid(value)
}
fn artifact() -> Value {
    json!({"kind":"migra.test_payload","format_revision":1,
        "digest":format!("sha256:{}", "a".repeat(64)),"byte_length":"3"})
}
fn blob() -> Value {
    json!({"digest":format!("sha256:{}", "b".repeat(64)),"byte_length":"3"})
}
fn subject() -> Value {
    json!({"kind":"blob","blob":blob()})
}
fn closure() -> Value {
    json!({"root":artifact(),"artifacts":[],"blobs":[blob()],"runtimes":[],
        "protected_dependencies":[],"digest":format!("sha256:{}", "c".repeat(64))})
}

#[test]
fn source_paths_reject_escape_and_keep_legitimate_hidden_or_unicode_names() {
    for path in [
        json!({"segments":[".migra","변경.toml"]}),
        json!({"segments":["changes","a.sql"]}),
    ] {
        assert!(valid::<SourcePath>(&path));
    }
    for path in [
        json!({"segments":[]}),
        json!({"segments":[""]}),
        json!({"segments":["."]}),
        json!({"segments":[".."]}),
        json!({"segments":["a/b"]}),
        json!({"segments":["a\\b"]}),
        json!({"segments":["a\u{0000}b"]}),
    ] {
        assert!(!valid::<SourcePath>(&path), "{path}");
    }
}

#[test]
fn source_input_option_is_omittable_but_explicit_null_is_not_a_digest() {
    let mut value =
        json!({"path":{"segments":["migra.toml"]},"role":"project_config","max_bytes":"4096"});
    assert!(valid::<SourceEntryRequest>(&value));
    value["expected_digest"] = Value::Null;
    assert!(!valid::<SourceEntryRequest>(&value));
    value["expected_digest"] = json!(format!("sha256:{}", "d".repeat(64)));
    assert!(valid::<SourceEntryRequest>(&value));
    value["max_bytes"] = json!(4096);
    assert!(!valid::<SourceEntryRequest>(&value));
}

#[test]
fn verified_per_file_cannot_claim_a_native_atomic_snapshot() {
    assert!(valid::<SnapshotConsistency>(
        &json!({"kind":"verified_per_file"})
    ));
    assert!(!valid::<SnapshotConsistency>(
        &json!({"kind":"verified_per_file","atomic":true})
    ));
    assert!(!valid::<SnapshotConsistency>(
        &json!({"kind":"native_snapshot","profile":"fs-a"})
    ));
    assert!(valid::<SnapshotConsistency>(
        &json!({"kind":"native_snapshot","profile":"fs-a","evidence":artifact()})
    ));
}

#[test]
fn binary_chunks_are_base64_with_decimal_offsets() {
    assert!(valid::<UploadChunk>(&json!({"offset":"0","bytes":"YWJj"})));
    assert!(!valid::<UploadChunk>(
        &json!({"offset":"0","bytes":[97,98,99]})
    ));
    assert!(!valid::<UploadChunk>(&json!({"offset":0,"bytes":"YWJj"})));
    assert!(!valid::<ReadChunk>(&json!({"offset":"0","bytes":"YWJj"})));
    assert!(valid::<ReadChunk>(
        &json!({"offset":"0","bytes":"YWJj","end":true})
    ));
}

#[test]
fn portable_archive_subject_never_contains_local_installation_identity() {
    let runtime = json!({"installation_id":"local-install-a","requirement":{
        "release_manifest":artifact(),"executable_digest":format!("sha256:{}", "e".repeat(64)),"native_target":"arbitrary-native-target"}});
    assert!(valid::<ResourceSubject>(
        &json!({"kind":"runtime","runtime":runtime})
    ));
    assert!(!valid::<ArchiveSubject>(
        &json!({"kind":"runtime","runtime":runtime})
    ));
    assert!(valid::<ArchiveSubject>(
        &json!({"kind":"runtime_bytes","requirement":runtime["requirement"]})
    ));
}

#[test]
fn stored_closure_set_members_cannot_repeat() {
    let mut value = closure();
    assert!(valid::<StoredClosure>(&value));
    value["blobs"] = json!([blob(), blob()]);
    assert!(!valid::<StoredClosure>(&value));
}

#[test]
fn released_pin_and_archive_hold_need_explicit_release_evidence() {
    for value in [
        json!({"kind":"released"}),
        json!({"kind":"released","release_evidence":[]}),
    ] {
        assert!(!valid::<PinState>(&value));
        assert!(!valid::<ArchiveHoldState>(&value));
    }
    let evidence = json!({"kind":"released","release_evidence":[artifact()]});
    assert!(valid::<PinState>(&evidence));
    assert!(valid::<ArchiveHoldState>(&evidence));
    assert!(!valid::<PinState>(
        &json!({"kind":"released","release_evidence":[artifact()],"ttl_expired":true})
    ));
}

#[test]
fn pin_transition_table_separates_no_effect_proof_from_obligation_end() {
    let allowed = |from, to, proof| {
        PIN_TRANSITION_RULES
            .iter()
            .any(|r| r.from == from && r.to == to && r.evidence == proof)
    };
    assert!(allowed(
        PinPhase::Pending,
        PinPhase::Released,
        PinTransitionEvidence::OriginalEffectConfirmedAbsent
    ));
    assert!(!allowed(
        PinPhase::Pending,
        PinPhase::Released,
        PinTransitionEvidence::ObligationEnded
    ));
    assert!(allowed(
        PinPhase::Held,
        PinPhase::Released,
        PinTransitionEvidence::ObligationEnded
    ));
    for phase in [PinPhase::Pending, PinPhase::Active, PinPhase::Held] {
        assert!(
            !PIN_TRANSITION_RULES
                .iter()
                .any(|r| r.from == PinPhase::Released && r.to == phase)
        );
    }
    assert!(allowed(
        PinPhase::Held,
        PinPhase::Active,
        PinTransitionEvidence::BindingEstablished
    ));
}

#[test]
fn pin_gc_race_is_serialized_in_both_orders() {
    assert!(
        GC_RACE_RULES
            .iter()
            .any(|r| r.winner == GcRaceWinner::PinAcquired
                && r.result == GcRaceResult::PinCommittedPruneConflicts)
    );
    assert!(
        GC_RACE_RULES
            .iter()
            .any(|r| r.winner == GcRaceWinner::TombstonePrepared
                && r.result == GcRaceResult::TombstoneCommittedPinAndPublicationConflict)
    );
}

#[test]
fn project_names_are_arbitrary_case_sensitive_values_not_environment_enum_or_paths() {
    for name in [
        "Prod",
        "prod",
        "고객/서울/검증",
        "blue-47",
        "e\u{0301}",
        "é",
    ] {
        let value = json!({"kind":"migra.environment_name","format_version":1,"name":name,"environment_id":"env-a","state":{"kind":"bound"}});
        assert!(valid::<EnvironmentNameIndexRecord>(&value));
        let decoded: EnvironmentNameIndexRecord = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.name, name);
    }
}

#[test]
fn persistent_index_and_materialization_marker_cannot_change_kind_or_version() {
    let mut value = json!({"kind":"migra.environment_name","format_version":1,"name":"arbitrary","environment_id":"env-a","state":{"kind":"released","operation_id":"operation-a"}});
    assert!(valid::<EnvironmentNameIndexRecord>(&value));
    value["format_version"] = json!(2);
    assert!(!valid::<EnvironmentNameIndexRecord>(&value));
    value["format_version"] = json!(1);
    value["kind"] = json!("migra.target_name");
    assert!(!valid::<EnvironmentNameIndexRecord>(&value));
    let mut marker = json!({"kind":"migra.materialization_marker","format_version":1,"subject":subject(),"materialization_generation":"generation-a","content":blob(),"fs_profile":"fs-a"});
    assert!(valid::<MaterializationMarker>(&marker));
    marker["resource_revision"] = json!("mutable-cas-revision");
    assert!(!valid::<MaterializationMarker>(&marker));
}

#[test]
fn archive_missing_and_unobserved_are_different_and_closed() {
    assert!(valid::<ArchiveVerification>(
        &json!({"kind":"incomplete","missing":[{"kind":"blob","blob":blob()}],"diagnostics":[]})
    ));
    assert!(valid::<ArchiveVerification>(
        &json!({"kind":"unknown","unobserved":[{"kind":"blob","blob":blob()}],"diagnostics":[]})
    ));
    assert!(!valid::<ArchiveVerification>(
        &json!({"kind":"unknown","missing":[{"kind":"blob","blob":blob()}],"diagnostics":[]})
    ));
    assert!(!valid::<ArchiveVerification>(
        &json!({"kind":"complete","evidence":[artifact()]})
    ));
}

#[test]
fn unknown_source_and_store_operation_cannot_be_reported_as_absent_or_rolled_back() {
    let mut value = json!({"kind":"unknown","operation_id":"operation-a","evidence_refs":[]});
    assert!(valid::<StoreOperationObservation>(&value));
    value["partial"] = Value::Null;
    assert!(!valid::<StoreOperationObservation>(&value));
    assert!(!valid::<SourceFileWriteOutcome>(
        &json!({"kind":"unknown","evidence":[],"rolled_back":true})
    ));
    assert!(!valid::<StoreOperationObservation>(
        &json!({"kind":"not_recorded","effect_status":"none"})
    ));
}

#[test]
fn publication_confirmation_or_abort_requires_nonempty_materialization_evidence() {
    for kind in ["confirm_publication", "abort_publication"] {
        let mut value = json!({"kind":kind,"subject":subject(),"expected":"revision-a","original_operation_id":"operation-a"});
        let field = if kind == "confirm_publication" {
            "materialization_evidence"
        } else {
            "no_publication_evidence"
        };
        value[field] = json!([]);
        assert!(!valid::<ResourceCommand>(&value));
        value[field] = json!([artifact()]);
        assert!(valid::<ResourceCommand>(&value));
    }
}

#[test]
fn batch_requirements_prohibit_sequential_partial_commits_or_detached_name_changes() {
    for requirement in [
        ProjectBatchRequirement::NonemptyWrites,
        ProjectBatchRequirement::UniqueWriteKeys,
        ProjectBatchRequirement::InnerOperationMatches,
        ProjectBatchRequirement::InnerProjectMatches,
        ProjectBatchRequirement::InnerCallContextMatches,
        ProjectBatchRequirement::ReadConditionsAgree,
        ProjectBatchRequirement::WriteAndReadExpectationsAgree,
        ProjectBatchRequirement::EntityAndIndexTransitionsTogether,
        ProjectBatchRequirement::RuntimePinsPresecured,
        ProjectBatchRequirement::AllCasInOneTransaction,
        ProjectBatchRequirement::ReturnRecordsInInputOrder,
        ProjectBatchRequirement::ResultRevisionEqualsCommit,
    ] {
        assert!(PROJECT_BATCH_REQUIREMENTS.contains(&requirement));
    }
}

#[test]
fn full_storage_schema_is_closed_and_all_declared_values_are_serializable() {
    let wrapped = json!({"kind":"stored_closure","value":closure()});
    assert!(valid::<StorageProtocolDocument>(&wrapped));
    assert!(!valid::<StorageProtocolDocument>(
        &json!({"kind":"backend","value":{"sql":"delete everything"}})
    ));
    let mut unknown = wrapped.clone();
    unknown["provider"] = json!("latest");
    assert!(!valid::<StorageProtocolDocument>(&unknown));
}

#[test]
fn empty_object_variants_reject_unknown_fields_in_serde_as_well_as_schema() {
    fn reject_extra<T: serde::de::DeserializeOwned + schemars::JsonSchema>(kind: &str) {
        let value = json!({"kind":kind});
        assert!(serde_json::from_value::<T>(value.clone()).is_ok());
        assert!(valid::<T>(&value));
        let extra = json!({"kind":kind,"no_external_effect":true});
        assert!(
            serde_json::from_value::<T>(extra.clone()).is_err(),
            "{kind}"
        );
        assert!(!valid::<T>(&extra), "{kind}");
    }
    reject_extra::<ExpectedRevision>("absent");
    reject_extra::<SnapshotConsistency>("verified_per_file");
    reject_extra::<SourceFileWriteOutcome>("not_attempted");
    reject_extra::<StagingDisposition>("removed");
    reject_extra::<UniqueIndexState>("bound");
    reject_extra::<ArchiveHoldState>("held");
    reject_extra::<StoreOperationObservation>("not_recorded");
    reject_extra::<ResourceState>("available");
    reject_extra::<TombstoneState>("prepared");
    reject_extra::<CatalogOperationObservation>("not_recorded");
    reject_extra::<CatalogRollback>("confirmed");
}

#[test]
fn large_payload_indirection_keeps_exact_json_object_shape() {
    fn unchanged<T: serde::de::DeserializeOwned + serde::Serialize + schemars::JsonSchema>(
        value: Value,
    ) {
        assert!(valid::<T>(&value));
        let decoded: T = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    }
    let mut entity_payload = artifact();
    entity_payload["kind"] = json!("migra.environment");
    let record = json!({"key":{"kind":"environment","id":"env-a"},
        "schema":{"id":"migra.environment","revision":1,"digest":format!("sha256:{}","d".repeat(64))},
        "payload":entity_payload,"references":[],"revision":"revision-a"});
    let mut index_payload = artifact();
    index_payload["kind"] = json!("migra.environment_name");
    let index = json!({"key":{"kind":"environment_name","name":"arbitrary-env"},
        "schema":{"id":"migra.environment_name","revision":1,"digest":format!("sha256:{}","e".repeat(64))},
        "payload":index_payload,"references":[],"revision":"revision-b"});
    unchanged::<ProjectNameLookup>(
        json!({"kind":"bound","index":index,"record":record,"generation":"generation-a"}),
    );
    let receipt = json!({"id":"archive-a","profile":{"id":"profile-a","revision":"revision-a","descriptor":artifact()},
        "closure":closure(),"objects":[
            {"subject":{"kind":"artifact","artifact":artifact()},"object_key":"artifact/root","object_version":"version-a","checksum":blob()["digest"],"byte_length":"3"},
            {"subject":{"kind":"blob","blob":blob()},"object_key":"blob/backing","object_version":"version-b","checksum":blob()["digest"],"byte_length":"3"}],
        "manifest":artifact(),"protection_evidence":[],"revision":"revision-a"});
    unchanged::<ArchiveVerification>(
        json!({"kind":"complete","receipt":receipt,"evidence":[artifact()]}),
    );
    unchanged::<ResourceCommand>(
        json!({"kind":"begin_publication","subject":subject(),"original_operation_id":"operation-a","expected":{"kind":"absent"},
        "closure_members":[],"publication_pin":{"operation_id":"operation-a","pin_id":"pin-a","subject":subject(),
            "owner":{"kind":"publication","operation_id":"operation-a"},"expected":{"kind":"absent"},"evidence_refs":[]}}),
    );
    unchanged::<CatalogError>(
        json!({"code":"conflict","message":"Catalog revision changed.",
        "record_key":{"kind":"project","key":{"kind":"environment","id":"env-a"}},
        "observed_revision":"revision-b","phase":"transaction_open","retry":"never"}),
    );
}

#[test]
fn the_catalog_record_schema_stays_the_one_published_releases_wrote() {
    // Every installed version shares the local catalogs, and a writer opens
    // them only under its own record schema. A different digest makes the
    // catalogs of published releases unwritable after an update, so a change
    // here needs a storage contract decision, not a new fixture value.
    let schema = migra_contracts::storage_codec::catalog_record_schema().unwrap();
    // v0.1.0 through v0.3.0.
    assert_eq!(
        schema.digest.0,
        "sha256:1639f0c4dc121304a49328ba5fcdfd08c958fe319272c8b25ce4c73419466d6f"
    );
}
