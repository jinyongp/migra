//! Read-only request observation over the registered source's native init
//! ancestry. Other request families are not inferred from repository files.
use crate::{
    ParsedInvocation,
    initialization_command::{Publications, StoreReporting, absolute, call, native},
    local_initialization::LocalInitializationHost,
    pipeline,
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
    diagnostics::{PublishedStoreDiagnostics, StoreDiagnosticRequest},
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
        if invocation.options.config.is_some() {
            return Err(CodecErrorCode::UnsupportedContract.into());
        }
        let source = inputs
            .path(Path::new(
                invocation
                    .options
                    .project
                    .as_ref()
                    .map_or(".", |path| path.0.as_str()),
            ))
            .ok()
            .and_then(absolute)
            .ok_or_else(|| CodecFailure::from(CodecErrorCode::InvalidValue))?;
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(absolute)
            .ok_or_else(|| CodecFailure::from(CodecErrorCode::InvalidValue))?;
        let state = home.join(".migra");
        if source.starts_with(&state) || state.starts_with(&source) {
            return Err(CodecErrorCode::InvalidValue.into());
        }
        let target: c::RequestId = w::raw_core::identity(&request.body.request_id)?;
        Ok((source, state, target, call(&invocation_id)?))
    };
    let (source, state, target, call) = match preparation() {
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
        let diagnostics=Arc::new(PublishedStoreDiagnostics::new(catalog.clone(),publications.archive.clone(),call.correlation_id.clone(),
            vec!["request".into(),"show".into()],authority,memory_facts,fallback.fallback.clone(),128)
            .map_err(|_|publications.fallback.clone())?);
        let _reporting=StoreReporting {publisher:diagnostics.as_ref(),failed:publications.failed.as_ref()};
        let journal=host.history(diagnostics.clone()).await.map_err(|_|publications.error(c::ErrorCode::Unavailable,"local.history-journal"))?;
        let observed=journal.find_request(&target,&call);
        if diagnostics.publication_failed() {publications.failed.store(true,Ordering::Release);}
        let original=match observed? {
            InitializationRequestObservation::Recorded {original,..}=>original,
            InitializationRequestObservation::NotRecorded=>return Err(publications.error(c::ErrorCode::NotFound,"request.initialization-ancestry")),
            InitializationRequestObservation::Unresolved {..}=>return Err(publications.error(c::ErrorCode::Unavailable,"request.initialization-history")),
        };
        let mut resources=vec![format!("project:{}",original.project_id.0),format!("source:{}",original.source_root.0),format!("operation:{}",original.operation_id.0)];
        let current=journal.observe(&call)?;
        let is_current=matches!(&current,InitializationReservationObservation::Reserved {original:head,..} if head==&original);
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
        Ok::<_,PortError>(RequestData {request_id:original.request_id,semantic_digest:original.intent_digest,resource_refs:resources,
            run_id:Nullable::Null,receipt_ref:receipt,disposition,observed_at:w::foundation::Timestamp(observed_at.utc.as_str().into()),replayed:false})
    }.await;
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
    let messages = diagnostics
        .iter()
        .map(|diagnostic| diagnostic.message.clone())
        .collect::<Vec<_>>();
    let receipt = data.as_ref().and_then(|data| match &data.receipt_ref {
        Nullable::Value(receipt) => Some(receipt.clone()),
        Nullable::Null => None,
    });
    let consequences =
        vec!["Observed initialization history for this source; no work was resumed.".into()];
    let transcript = text::summary(
        &text::Summary {
            status: if data.is_some() {
                w::text::TextStatus::Ok
            } else {
                w::text::TextStatus::Failed
            },
            headline: if data.is_some() {
                "Request observed"
            } else {
                "Request history unavailable"
            },
            context: Some(target.as_str()),
            consequences: &consequences,
            diagnostics: &messages,
            action: None,
        },
        &invocation.options,
        presentation,
    );
    let outcome = migra_app::UseCaseResult::assess(
        &engine,
        facts,
        data.map(|data| CommandData::RequestShow(Box::new(data))),
        diagnostics,
        vec![],
    )
    .expect("read-only request observation facts");
    pipeline::prepare_application(
        registry,
        codec,
        &invocation,
        invocation_id,
        outcome,
        Some(transcript),
        receipt,
        presentation,
        &engine,
    )
    .map_err(RuntimeFailure::Reporting)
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
