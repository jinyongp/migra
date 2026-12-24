//! Pure consistency fixtures. They do not authenticate a native catalog or
//! assert that constructing a receipt DTO proves a real commit.
use super::*;
use crate::{
    UInt64Decimal,
    cli::*,
    codec,
    commands::{CodecError, CodecErrorCode, CodecLimits, ContractId},
    domain::{
        self, ProjectRequestRecord, ProjectRequestResult, ProjectRequestState,
        ProjectRequestWorkflow,
    },
    environment_records::EnvironmentRecordCodec,
    raw_core,
    registry::BuiltinRegistry,
    storage::{
        EnvironmentNameIndexRecord, EnvironmentNameKind, ProjectBatchResult, ProjectRecord,
        ProjectRecordKey, UniqueIndexState,
    },
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
const MEANING: &str = "migra/project_request_meaning/1/jcs-rfc8785-v1";
fn registry() -> BuiltinRegistry<impl Fn(codec::CodecFailure) -> CodecError> {
    BuiltinRegistry::load(|cause| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .unwrap()
}
fn limits() -> CodecLimits {
    CodecLimits {
        max_bytes: UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: UInt64Decimal("65536".into()),
    }
}
fn name(value: &str) -> c::Name {
    StandardScalars.name(value.into()).unwrap()
}
fn reference() -> ArtifactRef {
    ArtifactRef {
        kind: "migra.source_closure".into(),
        format_revision: 1,
        digest: codec::sha256(b"fixture"),
        byte_length: UInt64Decimal("7".into()),
    }
}
fn record<E: Fn(codec::CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
) -> ManagementResultRecord {
    let env = EnvironmentRecordCodec::new(registry)
        .environment(
            &EnvironmentRecord {
                kind: EnvironmentRecordKind::EnvironmentRecord,
                format_revision: FormatRevisionOne(1),
                id: OpaqueId("env-A".into()),
                state: EnvironmentState::Active {
                    name: "customer/Preview".into(),
                    binding_ids: vec![],
                },
            },
            limits(),
        )
        .unwrap();
    let index = EnvironmentRecordCodec::new(registry)
        .name(
            &EnvironmentNameIndexRecord {
                kind: EnvironmentNameKind::EnvironmentName,
                format_version: 1,
                name: "customer/Preview".into(),
                environment_id: OpaqueId("env-A".into()),
                state: UniqueIndexState::Bound {},
            },
            limits(),
        )
        .unwrap();
    ManagementResultRecord {
        kind: ManagementResultKind::ManagementResult,
        format_revision: FormatRevisionOne(1),
        project_id: OpaqueId("project-A".into()),
        request_id: OpaqueId("request-A".into()),
        operation_id: OpaqueId("operation-A".into()),
        commit_operation_id: commit_operation(&OpaqueId("operation-A".into())).unwrap(),
        meaning_digest: codec::domain_digest(MEANING, b"original-command").unwrap(),
        command: ManagementResultCommand::EnvCreate,
        input_closure: reference(),
        request_revision: Revision("request-reserved-r1".into()),
        writes: vec![
            ManagementWrittenRecord {
                key: ManagementRecordKey::Environment {
                    id: OpaqueId("env-A".into()),
                },
                schema: env.schema().clone(),
                payload: env.artifact().clone(),
                references: vec![],
                expected: ManagementExpectedRevision::Absent {},
            },
            ManagementWrittenRecord {
                key: ManagementRecordKey::EnvironmentName {
                    name: "customer/Preview".into(),
                },
                schema: index.schema().clone(),
                payload: index.artifact().clone(),
                references: vec![],
                expected: ManagementExpectedRevision::Absent {},
            },
        ],
        read_conditions: vec![],
        revision: ManagementRevisionSource::Written {
            key: ManagementRecordKey::Environment {
                id: OpaqueId("env-A".into()),
            },
        },
        resource: Nullable::Value(ManagementResourceSnapshot::Environment {
            id: OpaqueId("env-A".into()),
            name: "customer/Preview".into(),
            bindings: vec![],
        }),
    }
}
struct Original {
    project: c::ProjectId,
    request: c::RequestId,
    operation: c::OperationId,
    meaning: c::Digest,
    input: c::ArtifactRef,
}
impl Original {
    fn new() -> Self {
        Self {
            project: StandardScalars.identity("project-A".into()).unwrap(),
            request: StandardScalars.identity("request-A".into()).unwrap(),
            operation: StandardScalars.identity("operation-A".into()).unwrap(),
            meaning: raw_core::digest(
                &codec::domain_digest(MEANING, b"original-command").unwrap(),
                MEANING,
            )
            .unwrap(),
            input: raw_core::artifact(&reference()).unwrap(),
        }
    }
    fn expected(&self, command: ManagementResultCommand) -> ExpectedManagementResult<'_> {
        ExpectedManagementResult {
            project_id: &self.project,
            request_id: &self.request,
            operation_id: &self.operation,
            meaning_digest: &self.meaning,
            command,
            input_closure: &self.input,
        }
    }
}
fn completed(frozen: &FrozenManagementResult) -> ProjectRequestRecord {
    ProjectRequestRecord {
        kind: domain::ProjectRequestKind::MigraProjectRequest,
        format_version: 1,
        request_id: OpaqueId("request-A".into()),
        meaning_digest: codec::domain_digest(MEANING, b"original-command").unwrap(),
        workflow: ProjectRequestWorkflow::Management {
            command_id: domain::Name(frozen.record.command.id().into()),
        },
        state: ProjectRequestState::Completed {
            result: Box::new(ProjectRequestResult::Management {
                result: frozen.artifact().clone(),
            }),
            observed_at: domain::Timestamp("2026-11-04T00:00:00Z".into()),
        },
    }
}
fn batch<E: Fn(codec::CodecFailure) -> CodecError>(
    codec: &ManagementResultCodec<'_, E>,
    frozen: &FrozenManagementResult,
    completed: &ProjectRequestRecord,
) -> ProjectBatchResult {
    let revision = Revision("catalog-932".into());
    let mut records: Vec<_> = frozen
        .record
        .writes
        .iter()
        .enumerate()
        .map(|(index, declared)| ProjectRecord {
            key: declared.key.native(),
            schema: declared.schema.clone(),
            payload: declared.payload.clone(),
            references: declared.references.clone(),
            revision: Revision(format!("catalog-932:r:{}", index + 1)),
        })
        .collect();
    let (payload, schema, bytes) = codec
        .document("migra.project_request", completed, limits())
        .unwrap();
    records.push(ProjectRecord {
        key: ProjectRecordKey::RequestReceipt {
            id: OpaqueId("request-A".into()),
        },
        schema,
        references: codec
            .codec
            .artifact_references(&payload, &bytes, limits())
            .unwrap(),
        payload,
        revision: Revision("catalog-932:r:request".into()),
    });
    ProjectBatchResult { records, revision }
}
#[test]
fn commit_generated_revision_is_resolved_from_the_original_batch_and_round_trips_exactly() {
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, name(MEANING)).unwrap();
    let frozen = codec.freeze(&record(&registry), limits()).unwrap();
    assert!(
        !std::str::from_utf8(frozen.bytes())
            .unwrap()
            .contains("catalog-932")
    );
    let restored = codec
        .read(frozen.artifact(), frozen.bytes(), limits())
        .unwrap();
    assert_eq!(restored.bytes(), frozen.bytes());
    assert_eq!(restored.schema(), frozen.schema());
    let completed = completed(&restored);
    let batch = batch(&codec, &restored, &completed);
    let original = Original::new();
    let result = codec
        .bind(
            &restored,
            original.expected(ManagementResultCommand::EnvCreate),
            &completed,
            &batch,
            true,
        )
        .unwrap();
    let CommandData::EnvCreate(value) = result else {
        panic!("wrong command projection")
    };
    assert_eq!(
        value.revision,
        Nullable::Value(Revision("catalog-932:r:1".into()))
    );
    assert!(
        matches!(value.resource, Nullable::Value(EnvironmentView { revision, name, .. }) if revision.0 == "catalog-932:r:1" && name == "customer/Preview")
    );
    assert!(value.replayed);
    assert_eq!(
        value.receipt_ref,
        Nullable::Value(frozen.artifact().clone())
    );
}

#[test]
fn a_completion_written_with_an_older_schema_digest_still_binds() {
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, name(MEANING)).unwrap();
    let frozen = codec.freeze(&record(&registry), limits()).unwrap();
    let completed = completed(&frozen);
    let original = Original::new();
    let mut observed = batch(&codec, &frozen, &completed);
    let bind = |observed: &ProjectBatchResult| {
        codec.bind(
            &frozen,
            original.expected(ManagementResultCommand::EnvCreate),
            &completed,
            observed,
            true,
        )
    };
    // The digest v0.1.0 through v0.3.0 stored with each request.
    observed.records.last_mut().unwrap().schema.digest =
        Digest("sha256:e5d4a93f49e12e7faab062917f0fcba900878432d0b519cdce7830e3031d6621".into());
    assert!(bind(&observed).is_ok());
    observed.records.last_mut().unwrap().schema.revision = 2;
    assert!(bind(&observed).is_err());
}

#[test]
fn completion_payload_is_frozen_from_original_identity_and_observed_time() {
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, name(MEANING)).unwrap();
    let frozen = codec.freeze(&record(&registry), limits()).unwrap();
    let original = Original::new();
    let observed = StandardScalars
        .timestamp("2026-11-04T00:00:00Z".into())
        .unwrap();
    let completion = codec
        .completion(
            &frozen,
            &original.expected(ManagementResultCommand::EnvCreate),
            &observed,
        )
        .unwrap();
    assert_eq!(completion.record(), &completed(&frozen));
    let receipt = batch(&codec, &frozen, completion.record());
    let row = receipt.records.last().unwrap();
    assert_eq!(completion.artifact(), &row.payload);
    assert_eq!(completion.schema(), &row.schema);
    assert_eq!(completion.references(), row.references);
    assert_eq!(
        completion.bytes(),
        codec
            .document("migra.project_request", completion.record(), limits())
            .unwrap()
            .2
    );
    assert!(
        codec
            .completion(
                &frozen,
                &original.expected(ManagementResultCommand::EnvRemove),
                &observed
            )
            .is_err()
    );
}
#[test]
fn changed_receipts_missing_completion_and_foreign_original_context_reject_without_current_row_fallback()
 {
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, name(MEANING)).unwrap();
    let frozen = codec.freeze(&record(&registry), limits()).unwrap();
    let completed = completed(&frozen);
    let original = Original::new();
    for mutation in 0..5 {
        let mut observed = batch(&codec, &frozen, &completed);
        match mutation {
            0 => observed.records[0].payload.digest = codec::sha256(b"different"),
            1 => observed.records[0].revision.0.clear(),
            2 => {
                observed.records.pop();
            }
            3 => observed.records.last_mut().unwrap().references.clear(),
            4 => observed.records.swap(0, 1),
            _ => unreachable!(),
        }
        assert!(
            codec
                .bind(
                    &frozen,
                    original.expected(ManagementResultCommand::EnvCreate),
                    &completed,
                    &observed,
                    false
                )
                .is_err()
        );
    }
    let mut foreign = Original::new();
    foreign.project = StandardScalars.identity("other-project".into()).unwrap();
    assert!(
        codec
            .bind(
                &frozen,
                foreign.expected(ManagementResultCommand::EnvCreate),
                &completed,
                &batch(&codec, &frozen, &completed),
                false
            )
            .is_err()
    );
}
#[test]
fn unchanged_results_keep_the_original_observed_entity_revision_and_fence_it_explicitly() {
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, name(MEANING)).unwrap();
    let mut record = record(&registry);
    record.command = ManagementResultCommand::EnvUpdate;
    record.writes.clear();
    let key = ManagementRecordKey::Environment {
        id: OpaqueId("env-A".into()),
    };
    record.read_conditions.push(ManagementReadCondition {
        key: key.clone(),
        expected: ManagementExpectedRevision::Exact {
            revision: Revision("entity-r7".into()),
        },
    });
    record.revision = ManagementRevisionSource::Observed {
        key,
        revision: Revision("entity-r7".into()),
    };
    let frozen = codec.freeze(&record, limits()).unwrap();
    let completed = completed(&frozen);
    let original = Original::new();
    let result = codec
        .bind(
            &frozen,
            original.expected(ManagementResultCommand::EnvUpdate),
            &completed,
            &batch(&codec, &frozen, &completed),
            false,
        )
        .unwrap();
    assert!(
        matches!(result, CommandData::EnvUpdate(value) if value.revision == Nullable::Value(Revision("entity-r7".into())) && value.disposition == MutationDisposition::Unchanged)
    );
    record.read_conditions.clear();
    assert!(codec.freeze(&record, limits()).is_err());
}
#[test]
fn expected_digest_and_codec_cannot_retag_a_frozen_original_meaning_domain() {
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, name(MEANING)).unwrap();
    let frozen = codec.freeze(&record(&registry), limits()).unwrap();
    let completed = completed(&frozen);
    let observed = batch(&codec, &frozen, &completed);
    let mut original = Original::new();
    original.meaning = StandardScalars
        .digest(
            name("fixture/different-domain"),
            c::DigestAlgorithm::Sha256,
            *original.meaning.bytes(),
        )
        .unwrap();
    assert!(
        codec
            .bind(
                &frozen,
                original.expected(ManagementResultCommand::EnvCreate),
                &completed,
                &observed,
                false
            )
            .is_err()
    );
    let other = ManagementResultCodec::new(&registry, name("fixture/different-domain")).unwrap();
    assert!(
        other
            .bind(
                &frozen,
                original.expected(ManagementResultCommand::EnvCreate),
                &completed,
                &observed,
                false
            )
            .is_err()
    );
}
#[test]
fn invalid_commit_locators_duplicate_keys_conflicting_cas_and_noncanonical_input_are_rejected() {
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, name(MEANING)).unwrap();
    for mutation in 0..3 {
        let mut record = record(&registry);
        match mutation {
            0 => record.commit_operation_id.0 = "caller-substituted-commit".into(),
            1 => record.writes.push(record.writes[0].clone()),
            2 => record.read_conditions.push(ManagementReadCondition {
                key: record.writes[0].key.clone(),
                expected: ManagementExpectedRevision::Exact {
                    revision: Revision("wrong-expected".into()),
                },
            }),
            _ => unreachable!(),
        }
        assert!(codec.freeze(&record, limits()).is_err());
    }
    let frozen = codec.freeze(&record(&registry), limits()).unwrap();
    let mut spaced = frozen.bytes().to_vec();
    spaced.push(b'\n');
    assert_eq!(
        codec
            .read(frozen.artifact(), &spaced, limits())
            .err()
            .unwrap()
            .code,
        CodecErrorCode::NoncanonicalValue
    );
    let mut unsupported = frozen.artifact().clone();
    unsupported.format_revision = 2;
    assert_eq!(
        codec
            .read(&unsupported, frozen.bytes(), limits())
            .err()
            .unwrap()
            .code,
        CodecErrorCode::UnsupportedContract
    );
    let reference = registry
        .contract(&ContractId {
            kind: "migra.management_result".into(),
            revision: 1,
        })
        .unwrap();
    assert_eq!(reference, frozen.schema());
}
