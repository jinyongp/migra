//! Read-only request observation over native initialization ancestry and
//! original project management journals. Observation resumes no work.
use crate::{
    ParsedInvocation,
    initialization_command::{Publications, StoreReporting, absolute, call, native},
    local_initialization::LocalInitializationHost,
    pipeline,
    project_config::ProjectConfig,
    session::RuntimeFailure,
    text,
};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, cli::*, codec::CodecFailure, commands::*, diagnostic_archive::DiagnosticArchive,
    diagnostics::DiagnosticCatalog, registry::BuiltinRegistry, text::TextPresentationContext, *,
};
use migra_core as c;
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_platform::input::ExplicitInputs;
use migra_store::{
    diagnostics::{PublishedStoreDiagnostics, StoreDiagnosticOrigin, StoreDiagnosticRequest},
    initialization::{
        InitializationReservationObservation, completion::InitialCompletionObservation,
        supersession::InitializationRequestObservation,
    },
};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
};

pub async fn execute<E: Fn(CodecFailure) -> CodecError, R: Read + Send>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    inputs: &ExplicitInputs<R>,
    invocation: ParsedInvocation,
    invocation_id: OpaqueId,
    catalog: Arc<DiagnosticCatalog>,
    presentation: &TextPresentationContext,
) -> Result<pipeline::StaticResult, RuntimeFailure> {
    let preparation = || -> Result<_, CodecFailure> {
        let CommandInput::RequestShow(request) = &invocation.request else {
            return Err(CodecErrorCode::InvalidValue.into());
        };
        let (source, config) = ProjectConfig::resolve(
            inputs,
            invocation
                .options
                .project
                .as_ref()
                .map(|path| path.0.as_str()),
            invocation
                .options
                .config
                .as_ref()
                .map(|path| path.0.as_str()),
        )?;
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(absolute)
            .ok_or_else(|| CodecFailure::from(CodecErrorCode::InvalidValue))?;
        let state = home.join(".migra");
        if source.starts_with(&state) || state.starts_with(&source) {
            return Err(CodecErrorCode::InvalidValue.into());
        }
        let target: c::RequestId = w::raw_core::identity(&request.body.request_id)?;
        Ok((source, config, state, target, call(&invocation_id)?))
    };
    let (source, config, state, target, call) = match preparation() {
        Ok(value) => value,
        Err(cause) => {
            return Err(admission(
                registry,
                &catalog,
                invocation,
                invocation_id,
                cause,
            ));
        }
    };
    let engine = match w::classifier::AssessmentEngine::builtin() {
        Ok(engine) => engine,
        Err(_) => {
            return Err(admission(
                registry,
                &catalog,
                invocation,
                invocation_id,
                CodecErrorCode::UnresolvedSchema.into(),
            ));
        }
    };
    let mut facts = catalog.input_facts(
        invocation_id.clone(),
        Program::Migra,
        vec!["request".into(), "show".into()],
    );
    facts.origin = DiagnosticOrigin::Builtin {
        component: "migra-cli.request-history".into(),
    };
    let mut publications = match Publications::new(
        catalog.clone(),
        Arc::new(DiagnosticArchive::new(4096, 8 * 1024 * 1024)),
        facts,
    ) {
        Ok(value) => value,
        Err(_) => {
            return Err(admission(
                registry,
                &catalog,
                invocation,
                invocation_id,
                CodecErrorCode::UnresolvedSchema.into(),
            ));
        }
    };
    publications.error_phase = Phase::Observation;
    let source_publications = publications.clone();
    let policy_publications = publications.clone();
    let result=async {
        let host=LocalInitializationHost::open_history(native(&source),native(&state),call.clone(),None,
            move |fault:LocalAuthorizationFault,_:&CallContext|source_publications.error(crate::local_errors::policy(&fault),"local.history-owner"),
            move |fault:AuthorizationFault,_:&CallContext|policy_publications.error(fault.code,"local.history-policy"),
        ).await.map_err(|failure|publications.error(crate::local_errors::host(&failure),"local.existing-history"))?;
        let context=host.authorize().await.map_err(|failure|publications.error(crate::local_errors::host(&failure),"local.history-read"))?;
        let authority=w::semantic_json::artifact_ref(&context.actor.policy)
            .map_err(|_|publications.error(c::ErrorCode::Internal,"local.history-authority"))?;
        let mut scoped=publications.facts.clone();
        scoped.responsibility=DiagnosticScope::Store {authority:authority.clone()};
        scoped.context_slots.insert(w::catalog::ContextSlot::ResponsibilityScope,ContextSlotValue::Observed {
            value:Box::new(ContextObservedValue::Scope {value:scoped.responsibility.clone()}) });
        let fallback=Publications::new(catalog.clone(),publications.archive.clone(),scoped.clone())
            .map_err(|_|publications.fallback.clone())?;
        let memory_facts=move |request:&StoreDiagnosticRequest| {
            let mut facts=scoped.clone();
            if let Some(operation)=&request.operation_id {
                facts.context_slots.insert(w::catalog::ContextSlot::Operation,ContextSlotValue::Observed {
                    value:Box::new(ContextObservedValue::Identity {namespace:w::catalog::ContextSlot::Operation,value:OpaqueId(operation.as_str().into())}) });
            }
            facts
        };
        let diagnostics=Arc::new(PublishedStoreDiagnostics::new(catalog.clone(),publications.archive.clone(),StoreDiagnosticOrigin {
            invocation:call.correlation_id.clone(),command:vec!["request".into(),"show".into()],authority,
        },memory_facts,fallback.fallback.clone(),128)
            .map_err(|_|publications.fallback.clone())?);
        let _reporting=StoreReporting {publisher:diagnostics.as_ref(),failed:publications.failed.as_ref()};
        let journal=host.history(diagnostics.clone()).await.map_err(|_|publications.error(c::ErrorCode::Unavailable,"local.history-journal"))?;
        let observed=journal.find_request(&target,&call);
        if diagnostics.publication_failed() {publications.failed.store(true,Ordering::Release);}
        let original=match observed? {
            InitializationRequestObservation::Recorded {original,..}=>*original,
            InitializationRequestObservation::NotRecorded=>return Ok(None),
            InitializationRequestObservation::Unresolved {..}=>return Err(publications.error(c::ErrorCode::Unavailable,"request.initialization-history")),
        };
        config.verify_id(&original.project_id.0, &publications)?;
        let mut resources=vec![format!("project:{}",original.project_id.0),format!("source:{}",original.source_root.0),format!("operation:{}",original.operation_id.0)];
        let current=journal.observe(&call)?;
        let is_current=matches!(&current,InitializationReservationObservation::Reserved {original:head,..} if head.as_ref()==&original);
        let (disposition,receipt)=if is_current {
            match journal.observe_completion(&call).map_err(|_|publications.error(c::ErrorCode::Unavailable,"request.initialization-completion"))? {
                InitialCompletionObservation::Completed {receipt,..}=>{
                    if !matches!(receipt.document(),ArtifactDocument::ProjectCreation(value) if value.reservation==original) {
                        return Err(publications.error(c::ErrorCode::Conflict,"request.observation-changed"));
                    }
                    (RequestDisposition::Committed,Nullable::Value(receipt.artifact().clone()))
                },
                InitialCompletionObservation::NotRecorded {..}|InitialCompletionObservation::ResultUnconfirmed(
                    migra_store::initialization::result::InitialResultObservation::NotRecorded {..})=>(RequestDisposition::Accepted,Nullable::Null),
                _=>(RequestDisposition::Unknown,Nullable::Null),
            }
        } else {
            match current {
                InitializationReservationObservation::Reserved {original:head,..}=> {
                    resources.push(format!("current-request:{}",head.request_id.0));
                    (RequestDisposition::Accepted,Nullable::Null)
                },
                InitializationReservationObservation::NotRecorded=>return Err(publications.error(c::ErrorCode::IntegrityFailed,"request.original-history")),
                _=>(RequestDisposition::Unknown,Nullable::Null),
            }
        };
        if diagnostics.publication_failed() {publications.failed.store(true,Ordering::Release);}
        let observed_at=migra_host::clock::observe().map_err(|_|publications.error(c::ErrorCode::Unavailable,"local.observation-clock"))?;
        Ok::<_,PortError>(Some(RequestData {request_id:original.request_id,semantic_digest:original.intent_digest,resource_refs:resources,
            run_id:Nullable::Null,receipt_ref:receipt,disposition,observed_at:w::foundation::Timestamp(observed_at.utc.as_str().into()),replayed:false}))
    }.await;
    // All initialization SQLite owners leave the preceding future before a
    // project owner reopens these files. Never open a duplicate connection
    // while a process-local native owner is still live (POSIX lock semantics).
    let result = match result {
        Ok(Some(data)) => Ok(data),
        Ok(None) => {
            project_request(
                registry,
                &source,
                &config,
                &state,
                &target,
                &call,
                &publications,
            )
            .await
        }
        Err(error) => Err(error),
    };
    let failure = result.as_ref().err().map(|error| error.code);
    let (data, diagnostics) = match result {
        Ok(data) => (Some(data), vec![]),
        Err(error) => (None, publications.wire(&error)),
    };
    let reporting_failed = publications.failed.load(Ordering::Acquire);
    let diagnostics = if reporting_failed && diagnostics.is_empty() {
        publications.fallback_wire.clone()
    } else {
        diagnostics
    };
    let mut failures = vec![];
    if let Some(cause) = failure {
        let (basis, category) = match cause {
            c::ErrorCode::Denied => (FailureBasis::AuthorityDenied, FailureCategory::Authority),
            c::ErrorCode::InvalidInput => (FailureBasis::InvalidInput, FailureCategory::Input),
            c::ErrorCode::Conflict => (FailureBasis::StateConflict, FailureCategory::Conflict),
            c::ErrorCode::Unsupported => (FailureBasis::Unsupported, FailureCategory::Unsupported),
            c::ErrorCode::Internal => (FailureBasis::InternalFailure, FailureCategory::Internal),
            _ => (
                FailureBasis::UnavailableDependency,
                FailureCategory::Dependency,
            ),
        };
        failures.push(TypedFailureFact {
            basis,
            category,
            phase: Phase::Observation,
            causal_rank: 0,
            obligation: FailureObligation::Contract,
        });
    }
    if reporting_failed {
        failures.push(TypedFailureFact {
            basis: FailureBasis::ReportingFailure,
            category: FailureCategory::Internal,
            phase: Phase::Reporting,
            causal_rank: 1,
            obligation: FailureObligation::Contract,
        });
    }
    let facts = TypedFailureFacts {
        contract: w::CompletionContract::Query,
        completion: if data.is_some() {
            CompletionFact::Met
        } else {
            CompletionFact::NotReached
        },
        dispatch: DispatchStage::NotApplicable,
        effect: EffectStatus::None,
        effect_resolution: EffectResolution::NotApplicable,
        condition: ConditionStatus::NotChecked,
        output: OutputKnowledge::Available,
        required_effect: false,
        required_condition: false,
        required_completion: false,
        same_request_verified: false,
        reporting_failed,
        failures,
        queried_subject_effect: None,
    };
    let messages = text::diagnostic_messages(&diagnostics);
    let receipt = data.as_ref().and_then(|data| match &data.receipt_ref {
        Nullable::Value(receipt) => Some(receipt.clone()),
        Nullable::Null => None,
    });
    let mut consequences = vec![text::Detail::exact("Request", target.as_str())];
    if let Some(data) = &data {
        consequences.push(
            match data.disposition {
                RequestDisposition::Committed => "This request completed.",
                RequestDisposition::Accepted => "This request was accepted and has not completed.",
                RequestDisposition::Rejected => "The original request was rejected.",
                RequestDisposition::Unknown => "The original outcome is unresolved.",
            }
            .into(),
        );
    }
    let action = data
        .as_ref()
        .and_then(|value| match (&value.disposition, &value.run_id) {
            (RequestDisposition::Accepted | RequestDisposition::Unknown, Nullable::Value(run)) => {
                Some(crate::views::advice(
                    &invocation.options,
                    &["run", "show"],
                    &run.0,
                    "Read the run linked to this request.",
                ))
            }
            _ => None,
        });
    let found = data.is_some();
    let outcome = migra_app::UseCaseResult::assess(
        &engine,
        facts,
        data.map(|data| CommandData::RequestShow(Box::new(data))),
        diagnostics,
        vec![],
    )
    .expect("read-only request observation facts");
    let assessed = outcome.assessment();
    let transcript = text::summary(
        &text::Summary {
            profile: w::text::TextProfile::Summary,
            status: text::status(assessed.outcome, assessed.effect_status),
            headline: if found {
                "Request observed"
            } else {
                "Request history unavailable"
            },
            context: None,
            consequences: &consequences,
            diagnostics: &messages,
            action: action.as_ref(),
        },
        &invocation.options,
        presentation,
    );
    pipeline::prepare_application(
        registry,
        codec,
        &invocation,
        outcome,
        pipeline::ApplicationPresentation {
            transcript: Some(transcript),
            result_receipt: receipt,
        },
        pipeline::Presentation {
            invocation_id,
            context: presentation,
        },
        &engine,
    )
    .map_err(RuntimeFailure::Reporting)
}
async fn project_request<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    source: &Path,
    config: &ProjectConfig,
    state: &Path,
    target: &c::RequestId,
    call: &CallContext,
    publications: &Publications,
) -> Result<RequestData, PortError> {
    use crate::local_project_session::{Access, Session};
    use migra_app::{
        planning::{ProjectRequestState, ProjectRequestWorkflow},
        storage::StoreOperationObservation,
    };
    use migra_contracts::{
        management_result::ManagementResultCodec, storage::StoreOperationResult,
    };
    use migra_core::{ScalarSemantics, StandardScalars};
    use migra_store::management::preparation::PreparationRecovery;
    const DOMAIN: &str = "migra/project_request_meaning/1/jcs-rfc8785-v1";
    let Session {
        owner,
        context,
        stores,
    } = crate::local_project_session::open(
        native(source),
        native(state),
        call.clone(),
        publications,
        Access::Read,
    )
    .await?;
    config.verify(owner.project_id(), publications)?;
    let codec = ManagementResultCodec::new(
        registry,
        StandardScalars.name(DOMAIN.into()).expect("fixed domain"),
    )
    .map_err(|_| publications.error(c::ErrorCode::Internal, "fixed.management-reader"))?;
    let diagnostics = publications.store(&context.actor.policy, &context.call)?;
    let journal = owner
        .preparation_history(diagnostics)
        .await
        .map_err(|cause| crate::local_project_session::failure(publications, cause))?;
    let limits = CodecLimits {
        max_bytes: UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: UInt64Decimal("10000".into()),
    };
    let observation =
        journal
            .recover(target, &codec, limits, call)
            .map_err(|cause| match cause {
                migra_store::management::preparation::PreparationFailure::Port(error) => error,
                _ => publications.error(
                    c::ErrorCode::IntegrityFailed,
                    "request.original-preparation",
                ),
            })?;
    let (meaning, mut resources, disposition, receipt) = match observation {
        PreparationRecovery::Prepared { original, .. } => {
            let expected = original.expected();
            let result = original.prepared().result();
            let commit =
                w::raw_core::identity(&result.record().commit_operation_id).map_err(|_| {
                    publications.error(c::ErrorCode::IntegrityFailed, "request.original-commit")
                })?;
            let resources = vec![
                format!("project:{}", owner.project_id().as_str()),
                format!("operation:{}", expected.operation_id.as_str()),
            ];
            let (disposition, receipt) = match stores
                .projects
                .resolve_operation(commit, call.clone())
                .await?
            {
                StoreOperationObservation::Committed {
                    result: StoreOperationResult::ProjectBatchWritten { batch },
                    revision,
                } => {
                    if batch.revision.0 != revision.as_str() {
                        return Err(publications
                            .error(c::ErrorCode::IntegrityFailed, "request.original-commit"));
                    }
                    codec
                        .bind(
                            result,
                            expected,
                            original.prepared().completion().record(),
                            &batch,
                            true,
                        )
                        .map_err(|_| {
                            publications
                                .error(c::ErrorCode::IntegrityFailed, "request.original-result")
                        })?;
                    (
                        RequestDisposition::Committed,
                        Nullable::Value(result.artifact().clone()),
                    )
                }
                StoreOperationObservation::Committed { .. } => {
                    return Err(publications
                        .error(c::ErrorCode::IntegrityFailed, "request.original-commit"));
                }
                StoreOperationObservation::Rejected { .. } => {
                    (RequestDisposition::Rejected, Nullable::Null)
                }
                StoreOperationObservation::Unknown { .. } => {
                    (RequestDisposition::Unknown, Nullable::Null)
                }
                StoreOperationObservation::NotRecorded => {
                    let current = stores
                        .projects
                        .lookup_request(owner.project_id().clone(), target.clone(), call.clone())
                        .await?;
                    let disposition = match current {
                        Some(entry)
                            if entry.record.request_id == *target
                                && entry.record.meaning_digest
                                    == *original.expected().meaning_digest
                                && matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == original.expected().command.id()) =>
                        {
                            match entry.record.state {
                                ProjectRequestState::Prepared {
                                    operation_id,
                                    closure,
                                    compile_attempt: None,
                                }
                                | ProjectRequestState::Running {
                                    operation_id,
                                    closure,
                                    compile_attempt: None,
                                } if operation_id == *original.expected().operation_id
                                    && closure == *original.expected().input_closure =>
                                {
                                    RequestDisposition::Accepted
                                }
                                ProjectRequestState::Rejected { .. } => {
                                    RequestDisposition::Rejected
                                }
                                _ => RequestDisposition::Unknown,
                            }
                        }
                        _ => RequestDisposition::Unknown,
                    };
                    (disposition, Nullable::Null)
                }
            };
            (
                result.record().meaning_digest.clone(),
                resources,
                disposition,
                receipt,
            )
        }
        PreparationRecovery::NotRecorded { .. } => {
            let Some(entry) = stores
                .projects
                .lookup_request(owner.project_id().clone(), target.clone(), call.clone())
                .await?
            else {
                return Err(publications.error(c::ErrorCode::NotFound, "request.project-history"));
            };
            if let ProjectRequestWorkflow::Build { draft_id, .. } = &entry.record.workflow {
                let mut resources = vec![
                    format!("project:{}", owner.project_id().as_str()),
                    format!("draft:{}", draft_id.as_str()),
                    "workflow:static-build".into(),
                ];
                let (disposition, receipt_ref) = match &entry.record.state {
                    ProjectRequestState::Completed { .. } => {
                        let data = crate::build_command::recover(
                            &stores,
                            registry,
                            &entry,
                            owner.project_id(),
                            &owner.roots().worktree_id(),
                            call,
                            publications,
                        )
                        .await?;
                        (RequestDisposition::Committed, data.receipt_ref)
                    }
                    ProjectRequestState::Prepared {
                        operation_id,
                        closure,
                        ..
                    } => {
                        let reference = w::semantic_json::artifact_ref(closure).map_err(|_| {
                            publications
                                .error(c::ErrorCode::IntegrityFailed, "request.original-input")
                        })?;
                        crate::build_command::read_input(
                            &stores,
                            registry,
                            &reference,
                            &entry,
                            crate::build_command::BuildInputIdentity {
                                project: owner.project_id(),
                                worktree: &owner.roots().worktree_id(),
                            },
                            call,
                            publications,
                        )
                        .await?;
                        resources.push(format!("operation:{}", operation_id.as_str()));
                        (RequestDisposition::Accepted, Nullable::Null)
                    }
                    ProjectRequestState::Rejected { .. } => {
                        (RequestDisposition::Rejected, Nullable::Null)
                    }
                    _ => (RequestDisposition::Unknown, Nullable::Null),
                };
                let semantic_digest = w::semantic_json::digest(
                    &entry.record.meaning_digest,
                    DOMAIN,
                )
                .map_err(|_| {
                    publications.error(c::ErrorCode::IntegrityFailed, "request.original-meaning")
                })?;
                let observed = migra_host::clock::observe().map_err(|_| {
                    publications.error(c::ErrorCode::Unavailable, "local.observation-clock")
                })?;
                return Ok(RequestData {
                    request_id: OpaqueId(target.as_str().into()),
                    semantic_digest,
                    resource_refs: resources,
                    run_id: Nullable::Null,
                    receipt_ref,
                    disposition,
                    observed_at: w::foundation::Timestamp(observed.utc.as_str().into()),
                    replayed: false,
                });
            }
            if matches!(&entry.record.workflow, ProjectRequestWorkflow::Plan { .. }) {
                let mut resources = vec![
                    format!("project:{}", owner.project_id().as_str()),
                    "workflow:plan".into(),
                ];
                let (disposition, receipt_ref) = match &entry.record.state {
                    ProjectRequestState::Completed { result, .. } => {
                        crate::plan_publication::recover(
                            registry,
                            &stores,
                            &entry,
                            call,
                            publications,
                        )
                        .await?;
                        let migra_app::planning::ProjectRequestResult::Plan { receipt } =
                            result.as_ref()
                        else {
                            return Err(publications
                                .error(c::ErrorCode::IntegrityFailed, "request.original-plan"));
                        };
                        resources.push(format!("plan:{}", crate::plan_publication::id(target).0));
                        let artifact =
                            w::semantic_json::artifact_ref(&receipt.receipt).map_err(|_| {
                                publications.error(
                                    c::ErrorCode::IntegrityFailed,
                                    "request.original-plan-receipt",
                                )
                            })?;
                        (RequestDisposition::Committed, Nullable::Value(artifact))
                    }
                    ProjectRequestState::Prepared { .. } | ProjectRequestState::Running { .. } => {
                        (RequestDisposition::Accepted, Nullable::Null)
                    }
                    ProjectRequestState::Rejected { .. } => {
                        (RequestDisposition::Rejected, Nullable::Null)
                    }
                    ProjectRequestState::Unknown { .. } => {
                        (RequestDisposition::Unknown, Nullable::Null)
                    }
                };
                let semantic_digest = w::semantic_json::digest(
                    &entry.record.meaning_digest,
                    DOMAIN,
                )
                .map_err(|_| {
                    publications.error(c::ErrorCode::IntegrityFailed, "request.original-meaning")
                })?;
                let observed = migra_host::clock::observe().map_err(|_| {
                    publications.error(c::ErrorCode::Unavailable, "local.observation-clock")
                })?;
                return Ok(RequestData {
                    request_id: OpaqueId(target.as_str().into()),
                    semantic_digest,
                    resource_refs: resources,
                    run_id: Nullable::Null,
                    receipt_ref,
                    disposition,
                    observed_at: w::foundation::Timestamp(observed.utc.as_str().into()),
                    replayed: false,
                });
            }
            if matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == crate::recovery_plan::APPLY)
            {
                return crate::recovery_plan::request_view(
                    registry,
                    &stores,
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if crate::run_store::activation::is_alias(&entry) {
                return crate::run_store::activation::request_view(
                    registry,
                    &stores,
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == "apply")
            {
                use migra_app::planning::ProjectRequestResult;
                let invalid =
                    || publications.error(c::ErrorCode::IntegrityFailed, "request.original-run");
                let request_id = OpaqueId(target.as_str().into());
                let run_id = crate::run_store::run_id(&request_id);
                let original =
                    crate::run_store::read(registry, &stores, &run_id, call, publications)
                        .await?
                        .ok_or_else(invalid)?;
                let meaning = w::semantic_json::digest(&entry.record.meaning_digest, DOMAIN)
                    .map_err(|_| invalid())?;
                let original_artifact = match &entry.record.state {
                    ProjectRequestState::Completed { result, .. } => {
                        let ProjectRequestResult::Management { result } = result.as_ref() else {
                            return Err(invalid());
                        };
                        result
                    }
                    ProjectRequestState::Prepared { closure, .. } => closure,
                    _ => return Err(invalid()),
                };
                if original.run.request_id != request_id
                    || original.run.meaning_digest != meaning
                    || w::semantic_json::artifact_ref(original_artifact).map_err(|_| invalid())?
                        != original.row.payload
                {
                    return Err(invalid());
                }
                let view = crate::run_store::project(
                    registry,
                    &stores,
                    &original,
                    false,
                    call,
                    publications,
                )
                .await?;
                let Nullable::Value(run) = view.run else {
                    return Err(invalid());
                };
                let disposition = match run.status {
                    w::cli::RunStatus::Succeeded => RequestDisposition::Committed,
                    w::cli::RunStatus::Failed | w::cli::RunStatus::Cancelled => {
                        RequestDisposition::Rejected
                    }
                    w::cli::RunStatus::Unknown | w::cli::RunStatus::CancelRequested => {
                        RequestDisposition::Unknown
                    }
                    w::cli::RunStatus::Accepted => RequestDisposition::Accepted,
                    _ => return Err(invalid()),
                };
                let observed = migra_host::clock::observe().map_err(|_| {
                    publications.error(c::ErrorCode::Unavailable, "local.observation-clock")
                })?;
                return Ok(RequestData {
                    request_id,
                    semantic_digest: meaning,
                    resource_refs: vec![
                        format!("project:{}", owner.project_id().as_str()),
                        format!("plan:{}", run.plan_id.0),
                    ],
                    run_id: Nullable::Value(run_id),
                    receipt_ref: view.receipt_ref,
                    disposition,
                    observed_at: w::foundation::Timestamp(observed.utc.as_str().into()),
                    replayed: false,
                });
            }
            if matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if matches!(command_id.as_str(), "document_format" | "document_upgrade"))
            {
                return crate::documents::mutation::show(
                    registry,
                    &stores,
                    owner.roots(),
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == crate::draft_edit::COMMAND)
            {
                return crate::draft_edit::show(
                    registry,
                    &stores,
                    owner.roots(),
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if crate::draft_rebase::is_rebase(&entry) {
                return crate::draft_rebase::request_view(
                    registry,
                    &stores,
                    owner.roots(),
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if crate::draft_split::is_split(&entry) {
                return crate::draft_split::request_view(
                    registry,
                    &stores,
                    owner.roots(),
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if crate::prune_apply::is_apply(&entry) {
                return crate::prune_apply::request_view(
                    registry,
                    &stores,
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if crate::squash_command::is_restore(&entry) {
                return crate::squash_command::restore_view(
                    registry,
                    &stores,
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if crate::scenario_command::native::handles(&entry) {
                return crate::scenario_command::native::request_view(
                    registry,
                    &stores,
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if crate::adapter_command::is_install(&entry) {
                return crate::adapter_command::install_view(
                    registry,
                    &stores,
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if crate::lock_update::is_pin_update(&entry) {
                return crate::lock_update::show(
                    registry,
                    &stores,
                    owner.roots(),
                    &entry,
                    call,
                    publications,
                )
                .await;
            }
            if !matches!(
                &entry.record.workflow,
                ProjectRequestWorkflow::Management { command_id } if matches!(command_id.as_str(), "env_create" | "env_update" | "env_remove" | "env_bind" | "env_unbind" | "context_set" | "context_clear" | "target_register" | "target_update" | "target_remove" | "change_new" | "change_remove")
            ) {
                return Err(
                    publications.error(c::ErrorCode::Unsupported, "request.workflow-reader")
                );
            }
            let mut resources = vec![format!("project:{}", owner.project_id().as_str())];
            let disposition = match &entry.record.state {
                ProjectRequestState::Prepared {
                    operation_id,
                    compile_attempt: None,
                    ..
                }
                | ProjectRequestState::Running {
                    operation_id,
                    compile_attempt: None,
                    ..
                } => {
                    resources.push(format!("operation:{}", operation_id.as_str()));
                    RequestDisposition::Accepted
                }
                ProjectRequestState::Rejected { .. } => RequestDisposition::Rejected,
                _ => RequestDisposition::Unknown,
            };
            let meaning =
                w::semantic_json::digest(&entry.record.meaning_digest, DOMAIN).map_err(|_| {
                    publications.error(c::ErrorCode::IntegrityFailed, "request.original-meaning")
                })?;
            (meaning, resources, disposition, Nullable::Null)
        }
        PreparationRecovery::Rejected { error } => return Err(error),
        PreparationRecovery::Unknown { operation_id } => {
            let mut observed = publications.clone();
            let slot = w::catalog::ContextSlot::Operation;
            observed.facts.context_slots.insert(
                slot,
                ContextSlotValue::Observed {
                    value: Box::new(ContextObservedValue::Identity {
                        namespace: slot,
                        value: OpaqueId(operation_id.as_str().into()),
                    }),
                },
            );
            return Err(observed.error(c::ErrorCode::Unavailable, "request.original-preparation"));
        }
    };
    resources.push("workflow:environment-management".into());
    let observed = migra_host::clock::observe()
        .map_err(|_| publications.error(c::ErrorCode::Unavailable, "local.observation-clock"))?;
    Ok(RequestData {
        request_id: OpaqueId(target.as_str().into()),
        semantic_digest: meaning,
        resource_refs: resources,
        run_id: Nullable::Null,
        receipt_ref: receipt,
        disposition,
        observed_at: w::foundation::Timestamp(observed.utc.as_str().into()),
        replayed: false,
    })
}
fn admission<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    catalog: &Arc<DiagnosticCatalog>,
    invocation: ParsedInvocation,
    id: OpaqueId,
    cause: CodecFailure,
) -> RuntimeFailure {
    let issue = || -> Result<CodecError, CodecError> {
        let selected = registry.lookup(
            &CommandKey {
                executable: Program::Migra,
                path: vec!["request".into(), "show".into()],
            },
            1,
        )?;
        crate::diagnostics::InvocationDiagnostics::new(catalog.clone(), id, Some(selected))
            .map_err(|_| registry.rejection(cause.code))?
            .codec(cause, crate::diagnostics::AdmissionBoundary::Arguments)
            .map_err(|_| registry.rejection(CodecErrorCode::InvalidValue))
    };
    let failure = issue().unwrap_or_else(|cause| cause);
    RuntimeFailure::Admission {
        invocation: Box::new(invocation),
        failure: Box::new(failure.into()),
    }
}
