//! Real native original-selection/fencing fixture. Its authorization decisions
//! are controlled and do not attest host policy. Execution is deferred.
use super::*;
use migra_app::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationQuery, AuthorizationRecheck,
        DeniedVerdict, HandleIssuer, PermitVerdict,
    },
    foundation::UseCaseContext,
    management::{
        environment_plan::EnvironmentChangePlan,
        environments::{self, EnvironmentLimits},
    },
    storage::ProjectRequestEntry,
};
use migra_store::management::preparation::*;
use wire::{
    commands::{CodecError, CodecLimits},
    management_result::*,
};

struct Authorization {
    actor: core::ActorScope,
    allowed: bool,
}
fn id<T>(value: &str) -> core::Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
impl AuthorizationPort for Authorization {
    fn snapshot<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<core::AuthorizationSnapshot, PortError>> {
        panic!("revalidate required")
    }
    fn authorize<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        panic!("revalidate required")
    }
    fn revalidate<'a>(
        &'a self,
        query: AuthorizationRecheck<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        assert_eq!(
            query.actions,
            vec![
                core::AuthorizationAction::Read,
                core::AuthorizationAction::Management {
                    operation: core::ManagementAction::ManageEnvironment
                }
            ]
        );
        let stamp = core::ObservationStamp {
            observed_at: StandardScalars
                .timestamp("2026-11-05T00:00:00Z".into())
                .unwrap(),
            evidence: vec![],
        };
        let snapshot = Box::new(core::AuthorizationSnapshot {
            actor: self.actor.clone(),
            scope: query.scope.clone(),
            actions: query.actions.clone(),
            rules: vec![],
            trust: core::CheckResult::Satisfied {
                stamp: stamp.clone(),
            },
            revocation: core::CheckResult::Satisfied {
                stamp: stamp.clone(),
            },
            revocation_revision: StandardScalars.revision("policy-r1".into()).unwrap(),
            evaluated_at: stamp.observed_at.clone(),
            source_policy: self.actor.policy.clone(),
            stamp,
        });
        let decision = if self.allowed {
            AuthorizationDecision::Allowed {
                snapshot,
                handle: HandleIssuer::create().issue_authorization(()),
                verdict: Box::new(PermitVerdict {
                    scope: query.scope,
                    actions: query.actions,
                }),
            }
        } else {
            AuthorizationDecision::Denied {
                snapshot,
                verdict: DeniedVerdict::Deny {
                    diagnostics: vec![],
                },
            }
        };
        Box::pin(std::future::ready(Ok(decision)))
    }
}
pub(super) fn verify_original_preparation<E: Fn(wire::codec::CodecFailure) -> CodecError>(
    catalog: &Arc<CatalogSession<SqliteView>>,
    project: &core::ProjectId,
    original: &ProjectRequestEntry,
    authority: &core::ArtifactRef,
    registry: &wire::registry::BuiltinRegistry<E>,
    stores: &migra_store::management::LocalManagementStore,
) {
    let actor = core::ActorScope {
        actor: id("actor"),
        principal: id("principal"),
        issuer: id("issuer"),
        audience: "controlled-fixture".into(),
        policy: authority.clone(),
        policy_revision: StandardScalars.revision("policy-r1".into()).unwrap(),
    };
    let context = UseCaseContext {
        call: call(),
        auth: HandleIssuer::create().issue_authorization(()),
        actor: actor.clone(),
    };
    let authorization = Authorization {
        actor: actor.clone(),
        allowed: true,
    };
    let denied = Authorization {
        actor,
        allowed: false,
    };
    let migra_app::planning::ProjectRequestState::Prepared {
        operation_id,
        closure,
        ..
    } = &original.record.state
    else {
        panic!("original preparation");
    };
    let expected = ExpectedManagementResult {
        project_id: project,
        request_id: &original.record.request_id,
        operation_id,
        meaning_digest: &original.record.meaning_digest,
        command: ManagementResultCommand::EnvCreate,
        input_closure: closure,
    };
    let codec = ManagementResultCodec::new(
        registry,
        StandardScalars
            .name("migra/project_request_meaning/1/jcs-rfc8785-v1".into())
            .unwrap(),
    )
    .unwrap();
    let limits = || CodecLimits {
        max_bytes: wire::UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: wire::UInt64Decimal("10000".into()),
    };
    let make = |entry: &ProjectRequestEntry, at: &str| {
        let change = environments::create(
            StandardScalars
                .identity("prepared-environment".into())
                .unwrap(),
            "customer/고객 α".into(),
            None,
            &EnvironmentLimits {
                max_name_bytes: 1024,
                max_bindings: 8,
            },
        )
        .unwrap_or_else(|_| panic!("change"));
        let plan = EnvironmentChangePlan::prepare(
            registry,
            &codec,
            &expected,
            entry,
            change,
            &context.call,
        )
        .unwrap_or_else(|_| panic!("original result plan"));
        codec
            .prepare(
                plan.result(),
                plan.documents(),
                &expected,
                &StandardScalars.timestamp(at.into()).unwrap(),
                limits(),
            )
            .unwrap()
    };
    let journal = ManagementPreparationJournal::new(
        Arc::new(StoreCoordinator::new(
            catalog.clone(),
            Arc::new(Diagnostics),
            authority.clone(),
        )),
        project.clone(),
    )
    .unwrap();
    assert!(matches!(
        journal
            .observe(&expected, &codec, limits(), &context.call)
            .unwrap_or_else(|_| panic!("lookup")),
        PreparationObservation::NotRecorded { .. }
    ));
    assert!(matches!(
        ready(journal.bind(
            &context,
            &denied,
            &expected,
            &codec,
            make(original, "2026-11-05T00:00:00Z"),
            limits()
        )),
        Err(PreparationFailure::Denied { .. })
    ));
    assert!(matches!(
        journal
            .observe(&expected, &codec, limits(), &context.call)
            .unwrap_or_else(|_| panic!("lookup")),
        PreparationObservation::NotRecorded { .. }
    ));
    let mut stale = ProjectRequestEntry {
        record: migra_app::planning::ProjectRequestRecord {
            request_id: original.record.request_id.clone(),
            meaning_digest: original.record.meaning_digest.clone(),
            workflow: migra_app::planning::ProjectRequestWorkflow::Management {
                command_id: StandardScalars.name(expected.command.id().into()).unwrap(),
            },
            state: migra_app::planning::ProjectRequestState::Prepared {
                operation_id: operation_id.clone(),
                closure: closure.clone(),
                compile_attempt: None,
            },
        },
        revision: StandardScalars
            .revision("stale-reservation".into())
            .unwrap(),
    };
    let rejected = ready(journal.bind(
        &context,
        &authorization,
        &expected,
        &codec,
        make(&stale, "2026-11-05T00:00:00Z"),
        limits(),
    ))
    .unwrap_or_else(|_| panic!("retained stale submission"));
    assert!(rejected.selected().is_none());
    assert!(matches!(
        rejected,
        PreparationBinding::Submitted {
            original: CatalogCommitOutcome::Rejected { .. },
            ..
        }
    ));
    assert!(matches!(
        journal
            .observe(&expected, &codec, limits(), &context.call)
            .unwrap_or_else(|_| panic!("confirmed rolled-back lookup")),
        PreparationObservation::NotRecorded { .. }
    ));
    stale.revision = original.revision.clone();
    let selected = ready(journal.bind(
        &context,
        &authorization,
        &expected,
        &codec,
        make(&stale, "2026-11-05T00:00:00Z"),
        limits(),
    ))
    .unwrap_or_else(|_| panic!("first result"));
    let selected = selected.selected().expect("native selected first result");
    let original_completion = selected.completion().bytes().to_vec();
    assert_eq!(selected.value().completed_at.0, "2026-11-05T00:00:00Z");
    let replay = ready(journal.bind(
        &context,
        &authorization,
        &expected,
        &codec,
        make(original, "2026-11-05T01:00:00Z"),
        limits(),
    ))
    .unwrap_or_else(|_| panic!("original selection replay"));
    assert_eq!(
        replay
            .selected()
            .expect("restored first result")
            .completion()
            .bytes(),
        original_completion
    );
    drop(journal);
    let journal = ManagementPreparationJournal::new(
        Arc::new(StoreCoordinator::new(
            catalog.clone(),
            Arc::new(Diagnostics),
            authority.clone(),
        )),
        project.clone(),
    )
    .unwrap();
    let PreparationObservation::Prepared { original: cold, .. } = journal
        .observe(&expected, &codec, limits(), &context.call)
        .unwrap_or_else(|_| panic!("cold result lookup"))
    else {
        panic!("retained original bytes");
    };
    assert_eq!(cold.completion().bytes(), original_completion);
    let PreparationRecovery::Prepared {
        original: recovered,
        ..
    } = journal
        .recover(expected.request_id, &codec, limits(), &context.call)
        .unwrap_or_else(|_| panic!("native original recovery"))
    else {
        panic!("independently anchored original");
    };
    assert_eq!(recovered.expected().operation_id, expected.operation_id);
    assert_eq!(recovered.expected().meaning_digest, expected.meaning_digest);
    assert_eq!(
        recovered.prepared().completion().bytes(),
        original_completion
    );
    let execution = ready(journal.execute_prepared(
        &context,
        &authorization,
        &expected,
        &codec,
        registry,
        stores,
        limits(),
    ))
    .unwrap_or_else(|_| panic!("actual publication and atomic business workflow"));
    let ManagementExecution::Started(report) = execution else {
        panic!("prepared original");
    };
    assert!(report.stop.is_none());
    assert_eq!(report.publications.len(), 4);
    for outcome in [&report.acquisition, &report.activation] {
        assert!(
            matches!(outcome, Some(MutationOutcome::Committed { value, revision } | MutationOutcome::Unchanged { value, revision }) if value.revision.0 == revision.as_str())
        );
    }
    let Some(Ok(migra_app::management::commit::ManagementCommitOutcome::Submitted(
        MutationOutcome::Committed { value: batch, .. },
    ))) = report.commit.as_ref()
    else {
        panic!("original business batch committed");
    };
    let output = report
        .output(
            &codec,
            ExpectedManagementResult {
                project_id: expected.project_id,
                request_id: expected.request_id,
                operation_id: expected.operation_id,
                meaning_digest: expected.meaning_digest,
                command: expected.command,
                input_closure: expected.input_closure,
            },
        )
        .unwrap_or_else(|_| panic!("original output"))
        .expect("committed output");
    let wire::cli::CommandData::EnvCreate(value) = output else {
        panic!("created environment projection");
    };
    assert_eq!(
        value.revision,
        wire::Nullable::Value(batch.records[0].revision.clone())
    );
    assert_ne!(batch.records[0].revision, batch.revision);
    assert_ne!(batch.records.last().unwrap().revision, batch.revision);
    assert!(!value.replayed);
    let document = &report.prepared.documents()[0];
    let closure = wire::storage_codec::seal_stored_closure(StoredClosure {
        root: document.artifact().clone(),
        artifacts: vec![],
        blobs: vec![wire::BlobRef {
            digest: codec::sha256(document.bytes()),
            byte_length: document.artifact().byte_length.clone(),
        }],
        runtimes: vec![],
        protected_dependencies: vec![],
        digest: codec::sha256(b""),
    })
    .unwrap();
    let expected_resource = stores
        .publication_expected(&closure, &context.call)
        .unwrap();
    assert!(matches!(
        expected_resource,
        core::ExpectedRevision::Exact { .. }
    ));
    let reused = ready(
        migra_app::management::publication::RecordPublicationPlan {
            upload_operation: operation("reuse-env-bytes"),
            publication_operation: operation("reuse-env-artifact"),
            record: document,
            closure: closure.clone(),
        }
        .execute_expected(stores.artifacts.as_ref(), &context.call, expected_resource),
    );
    assert!(matches!(
        reused,
        migra_app::management::publication::RecordPublicationOutcome::ArtifactSubmitted {
            original: MutationOutcome::Committed { .. } | MutationOutcome::Unchanged { .. },
            ..
        }
    ));
    let mut foreign_graph = closure;
    foreign_graph
        .artifacts
        .push(wire::semantic_json::artifact_ref(authority).unwrap());
    let foreign_graph = wire::storage_codec::seal_stored_closure(foreign_graph).unwrap();
    assert!(
        matches!(stores.publication_expected(&foreign_graph, &context.call), Err(error) if error.code == core::ErrorCode::Conflict)
    );
    let current = ready(stores.projects.lookup_request(
        project.clone(),
        expected.request_id.clone(),
        context.call.clone(),
    ))
    .unwrap()
    .unwrap();
    assert!(matches!(
        current.record.state,
        migra_app::planning::ProjectRequestState::Completed { .. }
    ));
    let PreparationRecovery::Prepared {
        original: recovered,
        ..
    } = journal
        .recover(expected.request_id, &codec, limits(), &context.call)
        .unwrap_or_else(|_| panic!("recover after mutable request completion"))
    else {
        panic!("original reserved operation remains recoverable");
    };
    assert_eq!(recovered.expected().operation_id, expected.operation_id);
    assert_eq!(
        recovered.prepared().completion().bytes(),
        original_completion
    );
    let replay = ready(journal.execute_prepared(
        &context,
        &authorization,
        &expected,
        &codec,
        registry,
        stores,
        limits(),
    ))
    .unwrap_or_else(|_| panic!("completed original replay"));
    let ManagementExecution::Started(replay) = replay else {
        panic!("original result");
    };
    assert!(replay.stop.is_none());
    assert!(replay.publications.is_empty());
    assert!(replay.acquisition.is_none());
    let replayed = replay
        .output(
            &codec,
            ExpectedManagementResult {
                project_id: expected.project_id,
                request_id: expected.request_id,
                operation_id: expected.operation_id,
                meaning_digest: expected.meaning_digest,
                command: expected.command,
                input_closure: expected.input_closure,
            },
        )
        .unwrap_or_else(|_| panic!("original replay output"))
        .expect("completed original");
    let wire::cli::CommandData::EnvCreate(replayed) = replayed else {
        panic!("same command");
    };
    assert!(replayed.replayed);
    assert_eq!(replayed.revision, value.revision);
    assert_eq!(replayed.resource, value.resource);
    assert!(matches!(
        replay.commit,
        Some(Ok(
            migra_app::management::commit::ManagementCommitOutcome::Original(
                StoreOperationObservation::Committed {
                    result: StoreOperationResult::ProjectBatchWritten { .. },
                    ..
                }
            )
        ))
    ));
}
