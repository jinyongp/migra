//! Execute the builtin forward scenario profile in an existing private fixture.
use super::Suite;
use crate::{
    apply_command, artifact_command, build_artifacts as objects, environment_outcome::Progress,
    initialization_command::Publications, local_project::LocalProjectOwner, plan_observation,
};
use migra_adapter_postgres::ledger::AuthorityIdentity;
use migra_app::{
    foundation::{CallContext, PortError, UseCaseContext},
    planning::{ProjectRequestRecord, ProjectRequestState, ProjectRequestWorkflow},
    storage::{ProjectRecordRead, ProjectRequestEntry, ProjectRequestReserve},
};
use migra_contracts::{
    self as w, ArtifactRef, ConditionStatus, EffectStatus, HistoryKey, Nullable, OpaqueId,
    cli::{
        ApplyInput, ArtifactInput, CheckResult, GateResult, PlanCreateData, PlanCreateInput,
        PlanIntentInput, PlanRefInput, PlanSelectionInput, RunStatus, TestCaseResult,
        TestResultRecord as Receipt, TestRunData, TestSetupRecord as Setup,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    documents::{ScenarioCheck, TestCandidate, TestCleanup, TestEntry, TestExpectation, TestPhase},
    registry::BuiltinRegistry,
    storage::ProjectRecordKey,
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationFault, connection_policy::RegisteredConnectionPolicy,
    fixture_registration::FixtureLease, local_authorization::LocalAuthorizationFault,
};
use migra_store::management::LocalManagementStore;
use serde_json::json;
use std::sync::Arc;

const COMMAND: &str = "test_run";

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "test.retained-result")
}

fn result_key(operation: &c::OperationId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!(
            "migra.test.{}",
            &w::codec::sha256(operation.as_str().as_bytes()).0[7..]
        ),
    }
}

pub(crate) fn handles(entry: &ProjectRequestEntry) -> bool {
    matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == COMMAND)
}

pub(crate) async fn request_view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<w::cli::RequestData, PortError> {
    let ProjectRequestState::Prepared {
        operation_id,
        closure,
        compile_attempt: None,
    } = &entry.record.state
    else {
        return Err(invalid(publications));
    };
    let reference = w::semantic_json::artifact_ref(closure).map_err(|_| invalid(publications))?;
    let setup: Setup =
        serde_json::from_value(retained(registry, stores, &reference, call, publications).await?)
            .map_err(|_| invalid(publications))?;
    let result = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: result_key(operation_id),
            ctx: call.clone(),
        })
        .await?;
    let (disposition, run_id, receipt_ref) = if let Some(row) = result {
        let receipt: Receipt = serde_json::from_value(
            retained(registry, stores, &row.payload, call, publications).await?,
        )
        .map_err(|_| invalid(publications))?;
        if receipt.setup != reference
            || receipt.fixture != setup.fixture
            || receipt.suite_ref != setup.suite
        {
            return Err(invalid(publications));
        }
        (
            w::cli::RequestDisposition::Committed,
            receipt
                .cases
                .into_iter()
                .flat_map(|case| case.run_ids)
                .next()
                .map_or(Nullable::Null, Nullable::Value),
            Nullable::Value(row.payload),
        )
    } else {
        let apply_id = objects::address(operation_id, "test-child", "apply");
        let existing = stores
            .projects
            .lookup_request(
                stores.project_id().clone(),
                StandardScalars
                    .identity(apply_id.as_str().into())
                    .map_err(|_| invalid(publications))?,
                call.clone(),
            )
            .await?;
        let disposition = if existing.is_some() {
            w::cli::RequestDisposition::Unknown
        } else {
            w::cli::RequestDisposition::Accepted
        };
        (disposition, Nullable::Null, Nullable::Null)
    };
    let now = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "test.result-clock"))?;
    Ok(w::cli::RequestData {
        request_id: OpaqueId(entry.record.request_id.as_str().into()),
        semantic_digest: w::semantic_json::digest(
            &entry.record.meaning_digest,
            crate::plan_publication::MEANING,
        )
        .map_err(|_| invalid(publications))?,
        resource_refs: vec![setup.fixture.0],
        run_id,
        receipt_ref,
        disposition,
        observed_at: w::foundation::Timestamp(now.utc.as_str().into()),
        replayed: false,
    })
}

async fn retained<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<serde_json::Value, PortError> {
    let ArtifactDocument::Data(data) =
        objects::document(stores, registry, reference, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    serde_json::to_value(data).map_err(|_| invalid(publications))
}

fn view(receipt: Receipt, result_ref: ArtifactRef) -> TestRunData {
    TestRunData {
        suite_ref: receipt.suite_ref,
        fixture: receipt.fixture,
        cases: receipt.cases,
        result_ref,
        fixture_retained: true,
    }
}

fn gate(code: &str, case: &str, passed: bool, evidence: Vec<ArtifactRef>) -> GateResult {
    GateResult {
        checks: vec![CheckResult {
            code: code.into(),
            status: if passed {
                ConditionStatus::Satisfied
            } else {
                ConditionStatus::Unsatisfied
            },
            subject_ref: case.into(),
            evidence_refs: evidence,
            diagnostics: vec![],
        }],
        checked_layers: vec![code.into()],
        unchecked_layers: vec![],
    }
}

pub(crate) async fn run<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    suite: Suite,
    fixture: &OpaqueId,
    request_id: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<TestRunData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let crate::local_project_session::ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *command_project;
    let unsupported = || publications.error(ErrorCode::Unsupported, "test.builtin-forward-profile");
    let [case] = suite.document.scenarios.as_slice() else {
        return Err(unsupported());
    };
    let [expectation] = case.expectations.as_slice() else {
        return Err(unsupported());
    };
    if !matches!(case.entry, TestEntry::Empty)
        || !matches!(case.cleanup, TestCleanup::Retain)
        || !case.fixtures.is_empty()
        || case.checks != [ScenarioCheck::Forward]
        || case.runner.runtime_ref.0 != "migra.builtin"
        || case.runner.executable.0 != "migra"
        || case.runner.cwd.0 != "fixture"
        || !case.runner.argv.is_empty()
        || !case.runner.env.is_empty()
        || !case.runner.effects.is_empty()
        || !matches!(
            expectation,
            TestExpectation::Success {
                phase: TestPhase::Migration
            } | TestExpectation::Failure {
                phase: TestPhase::Migration,
                predicate: None,
                ..
            }
        )
    {
        return Err(unsupported());
    }
    let candidate = match &case.candidate {
        TestCandidate::Artifact { artifact } => ArtifactInput::Exact {
            artifact: artifact.clone(),
        },
        TestCandidate::Registered { reference } => ArtifactInput::Registered {
            id: reference.0.clone(),
            expected_revision: None,
        },
        TestCandidate::Source { .. } => return Err(unsupported()),
    };
    let call = &context.call;
    let operation =
        artifact_command::operation(stores, "test-run", request_id, call, publications)?;
    let request = w::raw_core::identity(request_id.as_ref().expect("assigned request"))
        .map_err(|_| publications.error(ErrorCode::InvalidInput, "test.request-id"))?;
    let address = crate::plan_set::writer_address(stores, request.as_str(), publications)?;
    let native = crate::local_initialization::native(call);
    let _writer = host
        .roots()
        .state()
        .acquire_resource_writer(&address.0[7..], &native)
        .map_err(|error| {
            publications.error(
                crate::local_errors::native(&error.code),
                "test.request-writer",
            )
        })?;
    let meaning_digest = w::codec::canonical_json(
        crate::plan_publication::MEANING,
        &json!({"command":COMMAND,"suite":suite.reference,"fixture":fixture,
            "worktree":host.roots().worktree_id().as_str()}),
    )
    .map_err(|_| invalid(publications))?
    .digest;
    let meaning = w::raw_core::digest(&meaning_digest, crate::plan_publication::MEANING)
        .map_err(|_| invalid(publications))?;
    let original = stores
        .projects
        .lookup_request(stores.project_id().clone(), request.clone(), call.clone())
        .await?;
    let setup_ref = if let Some(entry) = original.as_ref() {
        if !handles(entry) || entry.record.meaning_digest != meaning {
            return Err(publications.error(ErrorCode::Conflict, "test.request-meaning"));
        }
        let ProjectRequestState::Prepared {
            operation_id,
            closure,
            compile_attempt: None,
        } = &entry.record.state
        else {
            return Err(invalid(publications));
        };
        if operation_id != &operation {
            return Err(invalid(publications));
        }
        let reference =
            w::semantic_json::artifact_ref(closure).map_err(|_| invalid(publications))?;
        if let Some(row) = stores
            .projects
            .read(ProjectRecordRead {
                project_id: stores.project_id().clone(),
                key: result_key(&operation),
                ctx: call.clone(),
            })
            .await?
        {
            let result: Receipt = serde_json::from_value(
                retained(registry, stores, &row.payload, call, publications).await?,
            )
            .map_err(|_| invalid(publications))?;
            if result.setup != reference
                || result.fixture != *fixture
                || result.suite_ref != suite.reference
            {
                return Err(invalid(publications));
            }
            progress.completed = true;
            progress.replayed = true;
            progress.effect = Some(EffectStatus::None);
            return Ok(view(result, row.payload));
        }
        Some(reference)
    } else {
        None
    };
    let lease = FixtureLease::open(
        host.roots(),
        stores.project_id(),
        fixture,
        &suite.reference,
        &native,
    )
    .map_err(|code| publications.error(code, "test.fixture-enrollment"))?;
    let history = check_fixture(
        registry,
        stores,
        host,
        context,
        &lease,
        setup_ref.is_none(),
        publications,
    )
    .await?;
    let (setup_ref, setup) = match setup_ref {
        Some(reference) => {
            let setup: Setup = serde_json::from_value(
                retained(registry, stores, &reference, call, publications).await?,
            )
            .map_err(|_| invalid(publications))?;
            if setup.fixture != *fixture
                || setup.suite != suite.reference
                || setup.enrollment != lease.enrollment
                || setup.history != history
                || setup.selection != lease.registration.selection
            {
                return Err(publications.error(ErrorCode::Conflict, "test.fixture-revision"));
            }
            (reference, setup)
        }
        None => {
            let (candidate, _) =
                artifact_command::resolve(registry, stores, &candidate, call, publications).await?;
            let setup = Setup {
                fixture: fixture.clone(),
                suite: suite.reference.clone(),
                enrollment: lease.enrollment.clone(),
                history,
                selection: lease.registration.selection.clone(),
                candidate,
            };
            let fixed = objects::freeze(
                registry,
                "migra.data",
                serde_json::to_value(&setup).map_err(|_| invalid(publications))?,
                publications,
            )?;
            objects::publish(
                stores,
                registry,
                &operation,
                &fixed,
                call,
                publications,
                progress,
            )
            .await?;
            let closure =
                w::raw_core::artifact(fixed.artifact()).map_err(|_| invalid(publications))?;
            let state = ProjectRequestState::Prepared {
                operation_id: operation.clone(),
                closure: closure.clone(),
                compile_attempt: None,
            };
            let saved = crate::build_command::effect(
                stores
                    .projects
                    .reserve_request(ProjectRequestReserve {
                        project_id: stores.project_id().clone(),
                        ctx: call.clone(),
                        record: ProjectRequestRecord {
                            request_id: request.clone(),
                            meaning_digest: meaning,
                            state,
                            workflow: ProjectRequestWorkflow::Management {
                                command_id: StandardScalars.name(COMMAND.into()).expect("command"),
                            },
                        },
                    })
                    .await,
                publications,
                progress,
            )?;
            if !matches!(saved.record.state, ProjectRequestState::Prepared {
                operation_id, closure: retained, compile_attempt: None,
            } if operation_id == operation && retained == closure)
            {
                return Err(invalid(publications));
            }
            (fixed.artifact().clone(), setup)
        }
    };
    let mut child_progress = Progress::default();
    let mut plan_id = Some(OpaqueId(
        objects::address(&operation, "test-child", "plan")
            .as_str()
            .into(),
    ));
    let selected = PlanSelectionInput::Scalar {
        selection: setup.selection,
    };
    let created = crate::plan_command::create_with_history(
        command_project,
        &PlanCreateInput {
            intent: PlanIntentInput::Forward {
                to: Some(ArtifactInput::Exact {
                    artifact: setup.candidate,
                }),
            },
            selection: selected,
            check: false,
            values: None,
        },
        Some(Some(&setup.history)),
        &mut plan_id,
        publications,
        &mut child_progress,
    )
    .await;
    let mut migration = Progress::default();
    let applied = match created {
        Ok(PlanCreateData::Single { plan }) => {
            let (fixed, _) = crate::squash_history::fixed_plan(
                registry,
                stores,
                &plan.r#ref,
                call,
                publications,
            )
            .await?;
            let ArtifactDocument::PostgresPlanObservation(issued) =
                objects::document(stores, registry, &fixed.policy, call, publications).await?
            else {
                return Err(invalid(publications));
            };
            if issued.authority_revision.0 != "1" {
                return Err(
                    publications.error(ErrorCode::Conflict, "test.initial-authority-revision")
                );
            }
            lease
                .revalidate(&native)
                .map_err(|code| publications.error(code, "test.fixture-enrollment"))?;
            let mut apply_id = Some(OpaqueId(
                objects::address(&operation, "test-child", "apply")
                    .as_str()
                    .into(),
            ));
            apply_command::execute(
                command_project,
                &ApplyInput {
                    plan: PlanRefInput::Stored { plan_id: plan.id },
                    detach: false,
                    runner: None,
                    allow_data_loss: None,
                },
                &mut apply_id,
                publications,
                &mut migration,
            )
            .await
        }
        Ok(PlanCreateData::Set { .. }) => return Err(invalid(publications)),
        Err(error) => Err(error),
    };
    if migration.effect == Some(EffectStatus::Unknown) {
        progress.effect = Some(EffectStatus::Unknown);
        return Err(publications.error(ErrorCode::Unavailable, "test.original-effect"));
    }
    let mut run_ids = Vec::new();
    let mut evidence = vec![setup_ref.clone()];
    let (exit, effect, diagnostics) = match applied {
        Ok(result) => {
            let Nullable::Value(run) = result.run else {
                return Err(invalid(publications));
            };
            let exit = match run.status {
                RunStatus::Succeeded => 0,
                RunStatus::Failed | RunStatus::Cancelled => 5,
                _ => {
                    progress.effect = Some(EffectStatus::Unknown);
                    return Err(publications.error(ErrorCode::Unavailable, "test.original-effect"));
                }
            };
            run_ids.push(run.id);
            if let Nullable::Value(receipt) = result.receipt_ref {
                evidence.push(receipt);
            }
            (
                exit,
                run.effect_status,
                publications.run_outcome(run.status),
            )
        }
        Err(error) => {
            let phase = match error.phase {
                c::Phase::BeforeDispatch => w::Phase::BeforeDispatch,
                c::Phase::Observation => w::Phase::Observation,
                c::Phase::Materialization => w::Phase::Materialization,
                c::Phase::Reporting => w::Phase::Reporting,
            };
            let facts = migration.facts(true, false, Some((error.code, phase)), false);
            let assessment = w::classifier::AssessmentEngine::builtin()
                .and_then(|engine| engine.assess(&facts))
                .map_err(|_| invalid(publications))?;
            (
                assessment.assessment.code,
                assessment.effect_status,
                publications.wire(&error),
            )
        }
    };
    let codes = diagnostics
        .into_iter()
        .map(|diagnostic| diagnostic.code)
        .collect::<Vec<_>>();
    let passed = match expectation {
        TestExpectation::Success { .. } => exit == 0,
        TestExpectation::Failure {
            exit_code,
            diagnostic_code,
            effect: expected,
            ..
        } => {
            exit == *exit_code
                && effect == *expected
                && effect != EffectStatus::Unknown
                && codes.contains(diagnostic_code)
        }
        TestExpectation::Predicate { .. } => return Err(invalid(publications)),
    };
    progress.effect = Some(effect);
    let case_id = &case.id.0;
    let observation = objects::freeze(
        registry,
        "migra.data",
        json!({
            "kind": "migra.test_migration_observation", "setup": setup_ref, "case": case_id,
            "exit_code": exit, "effect_status": effect, "diagnostic_codes": codes, "runs": run_ids,
        }),
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        &operation,
        &observation,
        call,
        publications,
        progress,
    )
    .await?;
    evidence.push(observation.artifact().clone());
    let result = Receipt {
        setup: setup_ref.clone(),
        fixture: fixture.clone(),
        suite_ref: suite.reference,
        cases: vec![TestCaseResult {
            id: case_id.clone(),
            setup: gate("test.isolated_fixture", case_id, true, vec![setup_ref]),
            assertion: gate(
                "test.migration_expectation",
                case_id,
                passed,
                evidence.clone(),
            ),
            cleanup: gate("test.fixture_retained", case_id, true, vec![]),
            run_ids,
            evidence_refs: evidence,
        }],
    };
    let document = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(&result).map_err(|_| invalid(publications))?,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        &operation,
        &document,
        call,
        publications,
        progress,
    )
    .await?;
    let row = artifact_command::put(
        registry,
        stores,
        &operation,
        result_key(&operation),
        &document,
        c::ExpectedRevision::Absent,
        progress.reporting(call, publications),
    )
    .await?;
    progress.completed = true;
    progress.effect = Some(effect);
    Ok(view(result, row.payload))
}

async fn check_fixture<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    host: &LocalProjectOwner<S, P>,
    context: &UseCaseContext,
    lease: &FixtureLease,
    empty: bool,
    publications: &Publications,
) -> Result<HistoryKey, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let call = &context.call;
    let denied = || publications.error(ErrorCode::Denied, "test.fixture-isolation");
    let declaration = &lease.registration;
    let (registered, extent, profile, observation) = crate::state_query::observe_postgres(
        registry,
        host,
        stores,
        context,
        &declaration.selection,
        crate::plan_observation::ObservationExtent::RegisteredScope,
        publications,
    )
    .await?;
    let c::IdentityObservation::Observed { value, .. } = &observation.inspection.actual_identity
    else {
        return Err(denied());
    };
    let c::ObservedTargetIdentity::Database {
        physical_target_id,
        target_incarnation: Some(incarnation),
        authority_presence: c::AuthorityPresence::Present,
    } = value.as_ref()
    else {
        return Err(denied());
    };
    if physical_target_id.as_str() != declaration.physical_target_id.0
        || incarnation.as_str() != declaration.target_incarnation.0
    {
        return Err(denied());
    }
    let policy = Arc::new(
        RegisteredConnectionPolicy::load(
            host.roots().state().clone(),
            stores.project_id(),
            &w::raw_core::identity(&registered.selected.target).map_err(|_| denied())?,
            &w::raw_core::identity(&registered.selected.scope).map_err(|_| denied())?,
            call,
        )
        .map_err(|code| publications.error(code, "test.fixture-policy"))?,
    );
    let (prepared, credentials) = plan_observation::prepare(
        policy,
        host.shared_policy_source(),
        plan_observation::TargetBoundary {
            project: stores.project_id(),
            registration: &registered,
            scope: extent.artifact(),
            profile: &profile,
        },
        vec![],
        plan_observation::Access::Observe,
        call,
        publications,
    )
    .await?;
    let authority = AuthorityIdentity {
        physical_target_id: physical_target_id.clone(),
        target_incarnation: incarnation.clone(),
    };
    let failure = |fault, _: &CallContext| {
        publications.error(
            migra_adapter_postgres::inspection::InspectionFailure::Driver(fault).code(),
            "test.fixture-isolation",
        )
    };
    let scope = apply_command::scoped_target(&prepared).ok_or_else(denied)?;
    let (mut postgres, deadline) = apply_command::connect(&prepared, credentials, &failure).await?;
    if !postgres
        .inspect_private_fixture(&authority, scope, empty, deadline)
        .await
        .map_err(|error| failure(error, call))?
    {
        return Err(denied());
    }
    prepared.revalidate_observation(publications).await?;
    Ok(HistoryKey {
        project_id: declaration.project_id.clone(),
        physical_target_id: declaration.physical_target_id.clone(),
        target_incarnation: declaration.target_incarnation.clone(),
        scope_id: registered.selected.scope,
        graph_id: registered.selected.graph,
    })
}
