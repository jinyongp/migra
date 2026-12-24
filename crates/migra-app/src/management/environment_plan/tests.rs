use super::*;
use crate::management::environments::{self, EnvironmentLimits};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use w::{cli::*, storage::*};

const DOMAIN: &str = "migra/project_request_meaning/1/jcs-rfc8785-v1";

#[test]
fn worktree_context_preparation_preserves_original_bytes_and_requires_exact_updates() {
    use crate::management::{
        context_plan::{ContextChange, ContextPlanFailure},
        context_read::ContextObservation,
    };
    let fixture = Fixture::new();
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, StandardScalars.name(DOMAIN.into()).unwrap())
        .unwrap();
    let absent = || ContextObservation {
        view: ContextView {
            worktree_id: w::OpaqueId("worktree".into()),
            selection: SelectionInput::default(),
            revision: w::Nullable::Null,
            origin: ContextOrigin::Absent,
        },
        index: None,
        record: None,
        cleared: false,
    };
    let selection = SelectionInput {
        env: Some("tenant/고객 β".into()),
        ..Default::default()
    };
    let original = fixture.original(ManagementResultCommand::ContextSet);
    let plan = EnvironmentChangePlan::prepare_context(
        &registry,
        &codec,
        &original,
        &fixture.entry(original.command),
        absent(),
        ContextChange::Set {
            selection: selection.clone(),
            if_revision: None,
        },
        &fixture.call,
    )
    .unwrap_or_else(|_| panic!("valid context creation"));
    assert_eq!(plan.documents().len(), 2);
    assert_eq!(plan.result().record().writes.len(), 2);
    assert_eq!(
        original.command.action(),
        c::ManagementAction::ManageContext
    );
    let bounds = || CodecLimits {
        max_bytes: w::UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: w::UInt64Decimal("65536".into()),
    };
    let at = StandardScalars
        .timestamp("2026-11-05T00:00:00Z".into())
        .unwrap();
    let frozen = codec
        .prepare(plan.result(), plan.documents(), &original, &at, bounds())
        .unwrap();
    let restored = codec
        .restore_preparation(frozen.value(), &original, bounds())
        .unwrap();
    assert_eq!(restored.result().bytes(), plan.result().bytes());
    let protocol = ProtocolCodec::new(&registry);
    let rows = plan
        .documents()
        .iter()
        .enumerate()
        .map(|(ordinal, document)| ProjectRecord {
            key: document.key().clone(),
            schema: document.schema().clone(),
            payload: document.artifact().clone(),
            references: protocol
                .artifact_references(document.artifact(), document.bytes(), bounds())
                .unwrap(),
            revision: w::Revision(format!("entity-r{ordinal}")),
        })
        .collect::<Vec<_>>();
    let observed = || ContextObservation {
        view: ContextView {
            worktree_id: w::OpaqueId("worktree".into()),
            selection: selection.clone(),
            revision: w::Nullable::Value(rows[0].revision.clone()),
            origin: ContextOrigin::Worktree,
        },
        record: Some(rows[0].clone()),
        index: Some(rows[1].clone()),
        cleared: false,
    };
    let mut committed = rows.clone();
    committed.push(ProjectRecord {
        key: ProjectRecordKey::RequestReceipt {
            id: w::OpaqueId(fixture.request.as_str().into()),
        },
        schema: frozen.completion().schema().clone(),
        payload: frozen.completion().artifact().clone(),
        references: frozen.completion().references().to_vec(),
        revision: w::Revision("request-completed-r3".into()),
    });
    let output = codec
        .bind(
            plan.result(),
            fixture.original(ManagementResultCommand::ContextSet),
            frozen.completion().record(),
            &ProjectBatchResult {
                records: committed,
                revision: w::Revision("batch-generation".into()),
            },
            true,
        )
        .unwrap();
    let CommandData::ContextSet(output) = output else {
        panic!("typed context result")
    };
    assert!(output.replayed);
    assert_eq!(
        output.revision,
        w::Nullable::Value(rows[0].revision.clone())
    );
    let unchanged = EnvironmentChangePlan::prepare_context(
        &registry,
        &codec,
        &original,
        &fixture.entry(original.command),
        observed(),
        ContextChange::Set {
            selection: selection.clone(),
            if_revision: Some(rows[0].revision.clone()),
        },
        &fixture.call,
    )
    .unwrap_or_else(|_| panic!("unchanged context"));
    assert!(unchanged.documents().is_empty());
    assert!(
        matches!(&unchanged.result().record().revision, ManagementRevisionSource::Observed { revision, .. } if revision == &rows[0].revision)
    );
    assert!(matches!(
        EnvironmentChangePlan::prepare_context(
            &registry,
            &codec,
            &original,
            &fixture.entry(original.command),
            observed(),
            ContextChange::Set {
                selection: selection.clone(),
                if_revision: None
            },
            &fixture.call
        ),
        Err(ContextPlanFailure::Conflict)
    ));
    let clear = fixture.original(ManagementResultCommand::ContextClear);
    let cleared = EnvironmentChangePlan::prepare_context(
        &registry,
        &codec,
        &clear,
        &fixture.entry(clear.command),
        observed(),
        ContextChange::Clear {
            if_revision: rows[0].revision.clone(),
        },
        &fixture.call,
    )
    .unwrap_or_else(|_| panic!("clear exact context"));
    assert_eq!(cleared.documents().len(), 1);
    assert!(
        cleared
            .result()
            .record()
            .read_conditions
            .iter()
            .any(|fence| {
                matches!(&fence.key, ManagementRecordKey::ContextForWorktree { worktree_id }
            if worktree_id.0 == "worktree")
                    && matches!(&fence.expected, ManagementExpectedRevision::Exact { revision }
                if revision == &rows[1].revision)
            })
    );
    let prepared = codec
        .prepare(cleared.result(), cleared.documents(), &clear, &at, bounds())
        .unwrap();
    codec
        .restore_preparation(prepared.value(), &clear, bounds())
        .unwrap();
    let mut cleared_observation = observed();
    cleared_observation.cleared = true;
    cleared_observation.view.selection = SelectionInput::default();
    assert!(matches!(
        EnvironmentChangePlan::prepare_context(
            &registry,
            &codec,
            &original,
            &fixture.entry(original.command),
            cleared_observation,
            ContextChange::Set {
                selection: SelectionInput::default(),
                if_revision: None
            },
            &fixture.call
        ),
        Err(ContextPlanFailure::Conflict)
    ));
    assert!(
        cleared.result().record().writes[0]
            .references
            .contains(&ResourceSubject::Artifact {
                artifact: rows[0].payload.clone()
            })
    );
    assert!(matches!(
        EnvironmentChangePlan::prepare_context(
            &registry,
            &codec,
            &clear,
            &fixture.entry(clear.command),
            absent(),
            ContextChange::Clear {
                if_revision: rows[0].revision.clone()
            },
            &fixture.call
        ),
        Err(ContextPlanFailure::NotFound)
    ));
    let mut foreign = fixture.entry(original.command);
    foreign.record.request_id = id("foreign-request");
    assert!(matches!(
        EnvironmentChangePlan::prepare_context(
            &registry,
            &codec,
            &original,
            &foreign,
            absent(),
            ContextChange::Set {
                selection,
                if_revision: None
            },
            &fixture.call
        ),
        Err(ContextPlanFailure::Preparation(
            EnvironmentPlanFailure::InvalidOriginal
        ))
    ));
}

fn id<T>(value: &str) -> c::Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
struct Fixture {
    project: c::ProjectId,
    request: c::RequestId,
    operation: c::OperationId,
    meaning: c::Digest,
    input: c::ArtifactRef,
    call: CallContext,
}
impl Fixture {
    fn new() -> Self {
        Self {
            project: id("project"),
            request: id("original-request"),
            operation: id("original-operation"),
            meaning: StandardScalars
                .digest(
                    StandardScalars.name(DOMAIN.into()).unwrap(),
                    c::DigestAlgorithm::Sha256,
                    [1; 32],
                )
                .unwrap(),
            input: w::raw_core::artifact(&w::ArtifactRef {
                kind: "migra.source_closure".into(),
                format_revision: 1,
                digest: w::codec::sha256(b"fixture"),
                byte_length: w::UInt64Decimal("7".into()),
            })
            .unwrap(),
            call: CallContext {
                correlation_id: id("invocation"),
                deadline: None,
                budget: c::Budget {
                    limits: [
                        ("store.artifact_bytes", 1_048_576),
                        ("store.write_bytes", 4_194_304),
                        ("store.document_depth", 64),
                        ("store.document_items", 65_536),
                        ("store.entries", 32),
                    ]
                    .into_iter()
                    .map(|(key, value)| (StandardScalars.name(key.into()).unwrap(), value))
                    .collect(),
                },
            },
        }
    }
    fn original(&self, command: ManagementResultCommand) -> ExpectedManagementResult<'_> {
        ExpectedManagementResult {
            project_id: &self.project,
            request_id: &self.request,
            operation_id: &self.operation,
            meaning_digest: &self.meaning,
            command,
            input_closure: &self.input,
        }
    }
    fn entry(&self, command: ManagementResultCommand) -> ProjectRequestEntry {
        ProjectRequestEntry {
            record: crate::planning::ProjectRequestRecord {
                request_id: self.request.clone(),
                meaning_digest: self.meaning.clone(),
                workflow: ProjectRequestWorkflow::Management {
                    command_id: StandardScalars.name(command.id().into()).unwrap(),
                },
                state: ProjectRequestState::Prepared {
                    operation_id: self.operation.clone(),
                    closure: self.input.clone(),
                    compile_attempt: None,
                },
            },
            revision: StandardScalars
                .revision("request-reservation-r1".into())
                .unwrap(),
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
fn create() -> EnvironmentChange {
    environments::create(
        id("environment"),
        "customer/고객 ✨".into(),
        None,
        &EnvironmentLimits {
            max_name_bytes: 1024,
            max_bindings: 8,
        },
    )
    .unwrap_or_else(|_| panic!("valid create"))
}
#[test]
fn creation_freezes_exact_records_and_original_request_without_predicting_revisions() {
    let fixture = Fixture::new();
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, StandardScalars.name(DOMAIN.into()).unwrap())
        .unwrap();
    let plan = EnvironmentChangePlan::prepare(
        &registry,
        &codec,
        &fixture.original(ManagementResultCommand::EnvCreate),
        &fixture.entry(ManagementResultCommand::EnvCreate),
        create(),
        &fixture.call,
    )
    .unwrap_or_else(|_| panic!("prepared creation"));
    assert_eq!(plan.documents().len(), 2);
    let result = plan.result().record();
    assert_eq!(result.operation_id.0, "original-operation");
    assert_eq!(result.request_revision.0, "request-reservation-r1");
    assert_eq!(result.writes.len(), 2);
    assert!(
        matches!(&result.revision, ManagementRevisionSource::Written { key: ManagementRecordKey::Environment { id } } if id.0 == "environment")
    );
    for (document, write) in plan.documents().iter().zip(&result.writes) {
        assert_eq!(document.key(), &write.key.native());
        assert_eq!(document.artifact(), &write.payload);
        assert!(matches!(
            write.expected,
            ManagementExpectedRevision::Absent {}
        ));
    }
    assert!(
        matches!(&result.resource, w::Nullable::Value(ManagementResourceSnapshot::Environment {name, bindings,..}) if name == "customer/고객 ✨" && bindings.is_empty())
    );
    let at = StandardScalars
        .timestamp("2026-11-05T00:00:00Z".into())
        .unwrap();
    let bounds = || CodecLimits {
        max_bytes: w::UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: w::UInt64Decimal("65536".into()),
    };
    let original = fixture.original(ManagementResultCommand::EnvCreate);
    let prepared = codec
        .prepare(plan.result(), plan.documents(), &original, &at, bounds())
        .unwrap();
    let restored = codec
        .restore_preparation(prepared.value(), &original, bounds())
        .unwrap();
    assert_eq!(restored.result().bytes(), plan.result().bytes());
    assert_eq!(restored.completion().bytes(), prepared.completion().bytes());
    assert_eq!(restored.value().completed_at.0, "2026-11-05T00:00:00Z");
    // The independent native snapshot anchor is encoded through the actual
    // request writer codec, not derived from the candidate result template.
    let request_codec = crate::project_requests::ProjectRequestCodec::new(
        StandardScalars.name(DOMAIN.into()).unwrap(),
        StandardScalars
            .name("migra/coverage/1/jcs-rfc8785-v1".into())
            .unwrap(),
    );
    let entry = fixture.entry(ManagementResultCommand::EnvCreate);
    let request = request_codec
        .encode(&entry.record, &|_| Ok(vec![]))
        .unwrap();
    let bytes = w::codec::canonical_json(
        "migra/project_request/1/jcs-rfc8785-v1",
        &serde_json::to_value(request).unwrap(),
    )
    .unwrap();
    let reference = w::ArtifactRef {
        kind: "migra.project_request".into(),
        format_revision: 1,
        digest: bytes.digest,
        byte_length: w::UInt64Decimal(bytes.bytes.len().to_string()),
    };
    let protocol = ProtocolCodec::new(&registry);
    let reserved = ProjectRecord {
        key: ProjectRecordKey::RequestReceipt {
            id: w::OpaqueId(fixture.request.as_str().into()),
        },
        schema: registry
            .contract(&w::commands::ContractId {
                kind: "migra.project_request".into(),
                revision: 1,
            })
            .unwrap()
            .clone(),
        references: protocol
            .artifact_references(&reference, &bytes.bytes, bounds())
            .unwrap(),
        payload: reference,
        revision: w::Revision(entry.revision.as_str().into()),
    };
    let recovered = codec
        .recover_preparation(
            prepared.value(),
            &fixture.project,
            &fixture.request,
            &reserved,
            bounds(),
        )
        .unwrap();
    assert_eq!(recovered.expected().operation_id, &fixture.operation);
    assert_eq!(recovered.expected().meaning_digest, &fixture.meaning);
    assert_eq!(
        recovered.prepared().completion().bytes(),
        prepared.completion().bytes()
    );
    // A reservation keeps the schema digest of the release that wrote it.
    let mut published = reserved.clone();
    published.schema.digest =
        w::Digest("sha256:e5d4a93f49e12e7faab062917f0fcba900878432d0b519cdce7830e3031d6621".into());
    assert!(
        codec
            .recover_preparation(
                prepared.value(),
                &fixture.project,
                &fixture.request,
                &published,
                bounds()
            )
            .is_ok()
    );
    let mut foreign = reserved.clone();
    foreign.payload.digest = w::codec::sha256(b"foreign-original");
    assert!(
        codec
            .recover_preparation(
                prepared.value(),
                &fixture.project,
                &fixture.request,
                &foreign,
                bounds()
            )
            .is_err()
    );
    let mut forged = prepared.value().clone();
    let mut candidate = prepared.result().record().clone();
    candidate.operation_id = w::OpaqueId("substituted-operation".into());
    candidate.commit_operation_id = commit_operation(&candidate.operation_id).unwrap();
    let candidate = codec.freeze(&candidate, bounds()).unwrap();
    forged.result = candidate.artifact().clone();
    forged.result_bytes = candidate.bytes().to_vec();
    assert!(
        codec
            .recover_preparation(
                &forged,
                &fixture.project,
                &fixture.request,
                &reserved,
                bounds()
            )
            .is_err()
    );
    for scenario in ["body", "key", "result", "missing", "time", "order"] {
        let mut corrupt = prepared.value().clone();
        match scenario {
            "body" => corrupt.documents[0].bytes.push(b'\n'),
            "key" => {
                corrupt.documents[0].key = ProjectRecordKey::Environment {
                    id: w::OpaqueId("foreign".into()),
                }
            }
            "result" => corrupt.result_bytes.push(b'\n'),
            "missing" => {
                corrupt.documents.pop();
            }
            "time" => corrupt.completed_at.0 = "not-a-timestamp".into(),
            "order" => corrupt.documents.reverse(),
            _ => unreachable!(),
        }
        assert!(
            codec
                .restore_preparation(&corrupt, &original, bounds())
                .is_err(),
            "{scenario}"
        );
    }
}
#[test]
fn foreign_or_unresolved_original_and_exhausted_budgets_cannot_prepare_publications() {
    for scenario in [
        "request",
        "meaning",
        "operation",
        "command",
        "running",
        "bytes",
        "entries",
        "deadline",
    ] {
        let mut fixture = Fixture::new();
        let mut entry = fixture.entry(ManagementResultCommand::EnvCreate);
        match scenario {
            "request" => entry.record.request_id = id("foreign"),
            "meaning" => {
                entry.record.meaning_digest = StandardScalars
                    .digest(
                        StandardScalars.name(DOMAIN.into()).unwrap(),
                        c::DigestAlgorithm::Sha256,
                        [2; 32],
                    )
                    .unwrap()
            }
            "operation" => {
                entry.record.state = ProjectRequestState::Prepared {
                    operation_id: id("proposal"),
                    closure: fixture.input.clone(),
                    compile_attempt: None,
                }
            }
            "command" => {
                entry.record.workflow = ProjectRequestWorkflow::Management {
                    command_id: StandardScalars.name("env_remove".into()).unwrap(),
                }
            }
            "running" => {
                entry.record.state = ProjectRequestState::Running {
                    operation_id: fixture.operation.clone(),
                    closure: fixture.input.clone(),
                    compile_attempt: None,
                }
            }
            "bytes" => {
                *fixture
                    .call
                    .budget
                    .limits
                    .get_mut(&StandardScalars.name("store.write_bytes".into()).unwrap())
                    .unwrap() = 1
            }
            "entries" => {
                *fixture
                    .call
                    .budget
                    .limits
                    .get_mut(&StandardScalars.name("store.entries".into()).unwrap())
                    .unwrap() = 1
            }
            "deadline" => fixture.call.deadline = Some(std::time::Instant::now()),
            _ => unreachable!(),
        }
        let registry = registry();
        let codec =
            ManagementResultCodec::new(&registry, StandardScalars.name(DOMAIN.into()).unwrap())
                .unwrap();
        let result = EnvironmentChangePlan::prepare(
            &registry,
            &codec,
            &fixture.original(ManagementResultCommand::EnvCreate),
            &entry,
            create(),
            &fixture.call,
        );
        match scenario {
            "bytes" | "entries" => assert!(matches!(
                result,
                Err(EnvironmentPlanFailure::BudgetExceeded)
            )),
            "deadline" => assert!(matches!(result, Err(EnvironmentPlanFailure::Deadline))),
            _ => assert!(matches!(
                result,
                Err(EnvironmentPlanFailure::InvalidOriginal)
            )),
        }
    }
}
#[test]
fn unchanged_update_fences_original_revision_and_omits_unobserved_bindings() {
    let fixture = Fixture::new();
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, StandardScalars.name(DOMAIN.into()).unwrap())
        .unwrap();
    let change = EnvironmentChange {
        result: EnvironmentRecord {
            kind: EnvironmentRecordKind::EnvironmentRecord,
            format_revision: FormatRevisionOne(1),
            id: w::OpaqueId("environment".into()),
            state: EnvironmentState::Active {
                name: "customer/고객 ✨".into(),
                binding_ids: vec![w::OpaqueId("unobserved-binding".into())],
            },
        },
        expected: None,
        names: vec![],
        reads: vec![ProjectReadCondition {
            key: ProjectRecordKey::Environment {
                id: w::OpaqueId("environment".into()),
            },
            expected: ExpectedRevision::Exact {
                revision: w::Revision("environment-r7".into()),
            },
        }],
    };
    let plan = EnvironmentChangePlan::prepare(
        &registry,
        &codec,
        &fixture.original(ManagementResultCommand::EnvUpdate),
        &fixture.entry(ManagementResultCommand::EnvUpdate),
        change,
        &fixture.call,
    )
    .unwrap_or_else(|_| panic!("unchanged original"));
    assert!(plan.documents().is_empty());
    assert!(plan.result().record().writes.is_empty());
    assert!(
        matches!(&plan.result().record().revision, ManagementRevisionSource::Observed { revision,.. } if revision.0 == "environment-r7")
    );
    assert!(matches!(plan.result().record().resource, w::Nullable::Null));
}

#[test]
fn removal_keeps_previous_body_and_evidence_in_the_frozen_reference_inventory() {
    let fixture = Fixture::new();
    let registry = registry();
    let codec = ManagementResultCodec::new(&registry, StandardScalars.name(DOMAIN.into()).unwrap())
        .unwrap();
    let previous = w::ArtifactRef {
        kind: "migra.environment_record".into(),
        format_revision: 1,
        digest: w::codec::sha256(b"previous"),
        byte_length: w::UInt64Decimal("8".into()),
    };
    let evidence = w::semantic_json::artifact_ref(&fixture.input).unwrap();
    let mut change = create();
    change.result.state = EnvironmentState::Removed {
        removal: RemovalPayload {
            previous: previous.clone(),
            request_id: w::OpaqueId(fixture.request.as_str().into()),
            operation_id: w::OpaqueId(fixture.operation.as_str().into()),
            evidence_refs: vec![evidence.clone()],
        },
    };
    change.expected = Some(ExpectedRevision::Exact {
        revision: w::Revision("environment-r7".into()),
    });
    change.names[0].record.state = UniqueIndexState::Released {
        operation_id: w::OpaqueId(fixture.operation.as_str().into()),
    };
    change.names[0].expected = ExpectedRevision::Exact {
        revision: w::Revision("name-r7".into()),
    };
    let plan = EnvironmentChangePlan::prepare(
        &registry,
        &codec,
        &fixture.original(ManagementResultCommand::EnvRemove),
        &fixture.entry(ManagementResultCommand::EnvRemove),
        change,
        &fixture.call,
    )
    .unwrap_or_else(|_| panic!("frozen removal"));
    let references = &plan.result().record().writes[0].references;
    assert!(references.contains(&ResourceSubject::Artifact { artifact: previous }));
    assert!(references.contains(&ResourceSubject::Artifact { artifact: evidence }));
    assert!(
        matches!(&plan.result().record().resource, w::Nullable::Value(ManagementResourceSnapshot::Removed {id}) if id.0 == "environment")
    );
}
