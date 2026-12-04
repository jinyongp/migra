//! Environment mutations over current native owners and original request facts.
use crate::{
    ParsedInvocation, initialization_command::Publications, local_project::LocalProjectOwner,
};
use migra_app::{
    foundation::{CallContext, ManagementContext, MutationOutcome, PortError, UseCaseContext},
    management::{
        AllocatedIdentity, IdentityPurpose, IdentitySourcePort,
        commit::{ManagementCommitFailure, ManagementCommitOutcome},
        environment_plan::{EnvironmentChangePlan, EnvironmentPlanFailure},
        environment_read::{EnvironmentLookup, EnvironmentReader, EnvironmentSelector},
        environments::{self, EnvironmentChangeFailure, EnvironmentLimits, NameObservation},
        journal::{
            ManagementIntentReservation, ManagementJournal, ManagementReservation,
            ManagementReservationFailure,
        },
        publication::{RecordPublicationOutcome, RecordPublicationPlan},
    },
    planning::ProjectRequestState,
};
use migra_contracts::{
    self as w,
    cli::*,
    codec::CodecFailure,
    commands::{CodecError, CodecLimits},
    management_result::*,
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::*,
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::{LocalManagementStore, preparation::*};
mod bindings;

const MEANING: &str = "migra/project_request_meaning/1/jcs-rfc8785-v1";
pub(crate) use crate::environment_outcome::Progress;
pub(crate) fn link(
    publications: &mut Publications,
    request: &c::RequestId,
    operation: Option<&c::OperationId>,
    revision: Option<w::Revision>,
) {
    let request = w::OpaqueId(request.as_str().into());
    let operation = operation.map(|id| w::OpaqueId(id.as_str().into()));
    publications.facts.request = Some(w::RequestLink {
        request_id: request.clone(),
        operation_id: operation.clone(),
        run_id: None,
        effect_ids: vec![],
        attempt_id: None,
        session_generation: None,
        expected_revision: None,
        observed_revision: revision.clone(),
    });
    for (slot, value) in [
        (w::catalog::ContextSlot::Request, Some(request)),
        (w::catalog::ContextSlot::Operation, operation),
    ] {
        if let Some(value) = value {
            publications.facts.context_slots.insert(
                slot,
                w::ContextSlotValue::Observed {
                    value: Box::new(w::ContextObservedValue::Identity {
                        namespace: slot,
                        value,
                    }),
                },
            );
        }
    }
    if let Some(value) = revision {
        publications.facts.context_slots.insert(
            w::catalog::ContextSlot::ObservedRevision,
            w::ContextSlotValue::Observed {
                value: Box::new(w::ContextObservedValue::Revision { value }),
            },
        );
    }
}
pub(crate) fn is_mutation(input: &CommandInput) -> bool {
    matches!(
        input,
        CommandInput::EnvCreate(_)
            | CommandInput::EnvUpdate(_)
            | CommandInput::EnvRemove(_)
            | CommandInput::EnvBind(_)
            | CommandInput::EnvUnbind(_)
            | CommandInput::ContextSet(_)
            | CommandInput::ContextClear(_)
            | CommandInput::TargetRegister(_)
            | CommandInput::TargetUpdate(_)
            | CommandInput::TargetRemove(_)
            | CommandInput::ChangeNew(_)
            | CommandInput::ChangeRemove(_)
    )
}
fn bounds() -> CodecLimits {
    CodecLimits {
        max_bytes: w::UInt64Decimal("1048576".into()),
        max_depth: 64,
        max_items: w::UInt64Decimal("10000".into()),
    }
}
fn preparation_error(publications: &Publications, failure: PreparationFailure) -> PortError {
    match failure {
        PreparationFailure::Port(error) => error,
        PreparationFailure::WrongAuthority
        | PreparationFailure::Denied { .. }
        | PreparationFailure::InvalidAuthorization { .. } => {
            publications.error(c::ErrorCode::Denied, "environment.management")
        }
        PreparationFailure::Deadline => {
            publications.error(c::ErrorCode::Unavailable, "environment.deadline")
        }
        _ => publications.error(
            c::ErrorCode::IntegrityFailed,
            "environment.original-preparation",
        ),
    }
}
fn finish<E: Fn(CodecFailure) -> CodecError>(
    report: ManagementExecutionReport,
    expected: ExpectedManagementResult<'_>,
    codec: &ManagementResultCodec<'_, E>,
    publications: &Publications,
    progress: &mut Progress,
    prior: Option<w::EffectStatus>,
) -> Result<CommandData, PortError> {
    match report.output(codec, expected) {
        Ok(Some(data)) => {
            let replayed = match &data {
                CommandData::EnvCreate(value) | CommandData::EnvUpdate(value) => value.replayed,
                CommandData::EnvRemove(value) => value.replayed,
                CommandData::EnvBind(value) => value.replayed,
                CommandData::EnvUnbind(value) => value.replayed,
                CommandData::ContextSet(value) => value.replayed,
                CommandData::ContextClear(value) => value.replayed,
                CommandData::TargetRegister(value) | CommandData::TargetUpdate(value) => {
                    value.replayed
                }
                CommandData::TargetRemove(value) => value.replayed,
                CommandData::ChangeNew(value) => value.replayed,
                CommandData::ChangeRemove(value) => value.replayed,
                _ => false,
            };
            progress.completed = true;
            progress.replayed = replayed;
            progress.effect = Some(
                if replayed && prior.is_none() && report.publications.is_empty() {
                    w::EffectStatus::None
                } else {
                    w::EffectStatus::Complete
                },
            );
            return Ok(data);
        }
        Err(_) => {
            // A mismatching receipt cannot establish the requested completion,
            // even if a native catalog reports that some batch committed.
            progress.effect = Some(w::EffectStatus::Unknown);
            return Err(
                publications.error(c::ErrorCode::IntegrityFailed, "environment.original-output")
            );
        }
        Ok(None) => {}
    }
    if let Some(ManagementExecutionStop::Authority(failure)) = report.stop {
        progress.effect = if report.publications.is_empty() {
            prior
        } else {
            Some(w::EffectStatus::Partial)
        };
        return Err(preparation_error(publications, failure));
    }
    if let Some(ManagementExecutionStop::PublicationObservation { error, .. }) = report.stop {
        progress.effect = if report.publications.is_empty() {
            prior
        } else {
            Some(w::EffectStatus::Partial)
        };
        return Err(error);
    }
    if let Some(Ok(ManagementCommitOutcome::Submitted(MutationOutcome::Rejected { error }))) =
        &report.commit
    {
        progress.effect = Some(if error.retry == c::Retry::ReconcileFirst {
            w::EffectStatus::Unknown
        } else {
            w::EffectStatus::Partial
        });
        return Err(error.clone());
    }
    if let Some(Err(failure)) = report.commit {
        progress.effect = Some(w::EffectStatus::Partial);
        return Err(match failure {
            ManagementCommitFailure::Port(error) => error,
            ManagementCommitFailure::AuthorizationDenied { .. }
            | ManagementCommitFailure::InvalidAuthorization { .. } => {
                publications.error(c::ErrorCode::Denied, "environment.commit")
            }
            _ => publications.error(c::ErrorCode::IntegrityFailed, "environment.commit"),
        });
    }
    if matches!(
        report.commit,
        Some(Ok(ManagementCommitOutcome::RequestChanged(_)))
    ) {
        progress.effect = Some(w::EffectStatus::Partial);
        return Err(publications.error(c::ErrorCode::Conflict, "environment.request-changed"));
    }
    if let Some(Err(error)) = report.observed_pin {
        return Err(error);
    }
    Err(publications.error(c::ErrorCode::Unavailable, "environment.original-operation"))
}
pub(crate) async fn run<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    context: &UseCaseContext,
    stores: &LocalManagementStore,
    invocation: &mut ParsedInvocation,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<CommandData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let id_errors = publications.clone();
    let identities = migra_host::identities::RandomIdentities {
        diagnostics: move |fault: migra_platform::PlatformError, _: &CallContext| {
            id_errors.error(crate::local_errors::native(&fault.code), "local.identities")
        },
    };
    let request_slot = match &mut invocation.request {
        CommandInput::EnvCreate(request) => &mut request.request_id,
        CommandInput::EnvUpdate(request) => &mut request.request_id,
        CommandInput::EnvRemove(request) => &mut request.request_id,
        CommandInput::EnvBind(request) => &mut request.request_id,
        CommandInput::EnvUnbind(request) => &mut request.request_id,
        CommandInput::ContextSet(request) => &mut request.request_id,
        CommandInput::ContextClear(request) => &mut request.request_id,
        CommandInput::TargetRegister(request) => &mut request.request_id,
        CommandInput::TargetUpdate(request) => &mut request.request_id,
        CommandInput::TargetRemove(request) => &mut request.request_id,
        CommandInput::ChangeNew(request) => &mut request.request_id,
        CommandInput::ChangeRemove(request) => &mut request.request_id,
        _ => return Err(publications.error(c::ErrorCode::Internal, "environment.command")),
    };
    if request_slot.is_none() {
        let AllocatedIdentity::Request(id) =
            identities.allocate(&context.call, IdentityPurpose::Request)?
        else {
            return Err(publications.error(c::ErrorCode::Internal, "local.request-identity"));
        };
        *request_slot = Some(w::OpaqueId(id.as_str().into()));
    }
    let request_id: c::RequestId =
        w::raw_core::identity(request_slot.as_ref().expect("selected request"))
            .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "environment.request"))?;
    link(publications, &request_id, None, None);
    let history_errors = publications.clone();
    let initialization = host
        .initialization_request(&request_id, move |authority, call| {
            history_errors.store(authority, call)
        })
        .await
        .map_err(|cause| crate::local_project_session::failure(publications, cause))?;
    match initialization {
        migra_store::initialization::supersession::InitializationRequestObservation::Recorded { .. } => return Err(publications.error(c::ErrorCode::Conflict, "request.initialization-identity-in-use")),
        migra_store::initialization::supersession::InitializationRequestObservation::Unresolved { .. } => return Err(publications.error(c::ErrorCode::Unavailable, "request.initialization-history")),
        migra_store::initialization::supersession::InitializationRequestObservation::NotRecorded => {}
    }
    let (command, body) = match &invocation.request {
        CommandInput::EnvCreate(request) => (
            ManagementResultCommand::EnvCreate,
            serde_json::to_value(&request.body),
        ),
        CommandInput::EnvUpdate(request) => (
            ManagementResultCommand::EnvUpdate,
            serde_json::to_value(&request.body),
        ),
        CommandInput::EnvRemove(request) => (
            ManagementResultCommand::EnvRemove,
            serde_json::to_value(&request.body),
        ),
        CommandInput::EnvBind(request) => (
            ManagementResultCommand::EnvBind,
            serde_json::to_value(&request.body),
        ),
        CommandInput::EnvUnbind(request) => (
            ManagementResultCommand::EnvUnbind,
            serde_json::to_value(&request.body),
        ),
        CommandInput::ContextSet(request) => (
            ManagementResultCommand::ContextSet,
            serde_json::to_value(&request.body),
        ),
        CommandInput::ContextClear(request) => (
            ManagementResultCommand::ContextClear,
            serde_json::to_value(&request.body),
        ),
        CommandInput::TargetRegister(request) => (
            ManagementResultCommand::TargetRegister,
            serde_json::to_value(&request.body),
        ),
        CommandInput::TargetUpdate(request) => (
            ManagementResultCommand::TargetUpdate,
            serde_json::to_value(&request.body),
        ),
        CommandInput::TargetRemove(request) => (
            ManagementResultCommand::TargetRemove,
            serde_json::to_value(&request.body),
        ),
        CommandInput::ChangeNew(request) => (
            ManagementResultCommand::ChangeNew,
            serde_json::to_value(&request.body),
        ),
        CommandInput::ChangeRemove(request) => (
            ManagementResultCommand::ChangeRemove,
            serde_json::to_value(&request.body),
        ),
        _ => unreachable!("admitted mutation"),
    };
    let body =
        body.map_err(|_| publications.error(c::ErrorCode::InvalidInput, "environment.input"))?;
    let mut input = serde_json::json!({"api_version":invocation.request.header().api_version,"command":invocation.request.header().command,"project_id":host.project_id().as_str(),"body":body});
    if matches!(
        command,
        ManagementResultCommand::ContextSet
            | ManagementResultCommand::ContextClear
            | ManagementResultCommand::TargetRegister
            | ManagementResultCommand::TargetUpdate
            | ManagementResultCommand::ChangeNew
            | ManagementResultCommand::ChangeRemove
    ) {
        input["worktree_id"] =
            serde_json::Value::String(host.roots().worktree_id().as_str().into());
    }
    let canonical = w::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &input)
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "environment.input"))?;
    let meaning = w::codec::canonical_json(MEANING, &input)
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "environment.meaning"))?;
    let meaning = w::raw_core::digest(&meaning.digest, MEANING)
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "environment.meaning"))?;
    let reference = w::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: canonical.digest,
        byte_length: w::UInt64Decimal(canonical.bytes.len().to_string()),
    };
    let input_ref = w::raw_core::artifact(&reference)
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "environment.input"))?;
    let codec = ManagementResultCodec::new(
        registry,
        StandardScalars.name(MEANING.into()).expect("fixed domain"),
    )
    .map_err(|_| publications.error(c::ErrorCode::Internal, "fixed.management-reader"))?;
    let diagnostics = publications.store(&context.actor.policy, &context.call)?;
    let journal = host.preparations(diagnostics).await.map_err(|failure| {
        publications.error(
            crate::environment_command::project_failure(&failure),
            "environment.preparation-owner",
        )
    })?;
    match journal
        .recover(&request_id, &codec, bounds(), &context.call)
        .map_err(|failure| preparation_error(publications, failure))?
    {
        PreparationRecovery::Prepared { original, .. } => {
            let expected = original.expected();
            link(
                publications,
                &request_id,
                Some(expected.operation_id),
                Some(
                    original
                        .prepared()
                        .result()
                        .record()
                        .request_revision
                        .clone(),
                ),
            );
            if expected.command != command
                || expected.meaning_digest != &meaning
                || expected.input_closure != &input_ref
            {
                return Err(
                    publications.error(c::ErrorCode::Conflict, "environment.original-meaning")
                );
            }
            let prior = progress.effect;
            progress.effect = Some(w::EffectStatus::Unknown);
            let execution = match journal
                .execute_prepared(
                    context,
                    host.authorization(),
                    &expected,
                    &codec,
                    stores,
                    bounds(),
                )
                .await
            {
                Ok(value) => value,
                Err(failure) => {
                    progress.effect = prior;
                    return Err(preparation_error(publications, failure));
                }
            };
            return match execution {
                ManagementExecution::Started(report) => {
                    finish(*report, expected, &codec, publications, progress, prior)
                }
                ManagementExecution::Unprepared(_) => Err(publications.error(
                    c::ErrorCode::Unavailable,
                    "environment.original-preparation",
                )),
            };
        }
        PreparationRecovery::NotRecorded { .. } => {}
        PreparationRecovery::Rejected { error } => return Err(error),
        PreparationRecovery::Unknown { .. } => {
            progress.effect = Some(w::EffectStatus::Unknown);
            return Err(publications.error(
                c::ErrorCode::Unavailable,
                "environment.original-preparation",
            ));
        }
    }
    let reader = EnvironmentReader {
        project: stores.projects.as_ref(),
        artifacts: stores.artifacts.as_ref(),
        authorization: host.authorization(),
        registry,
    };
    let existing = stores
        .projects
        .lookup_request(
            host.project_id().clone(),
            request_id.clone(),
            context.call.clone(),
        )
        .await?;
    let entry = if let Some(entry) = existing {
        if entry.record.meaning_digest != meaning
            || !matches!(&entry.record.workflow, migra_app::planning::ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == command.id())
        {
            return Err(publications.error(c::ErrorCode::Conflict, "environment.original-meaning"));
        }
        if !matches!(&entry.record.state, ProjectRequestState::Prepared { closure, compile_attempt: None, .. } if closure == &input_ref)
        {
            return Err(publications.error(c::ErrorCode::Unavailable, "environment.original-state"));
        }
        entry
    } else {
        // Preflight the name/revision before reserving a new request. Final
        // business CAS still fences the independently observed exact rows.
        preflight(
            &reader,
            context,
            host.project_id(),
            host.roots(),
            &invocation.request,
            publications,
        )
        .await?;
        let protocol = ProtocolCodec::new(registry);
        let record = protocol
            .freeze_artifact(&reference, &canonical.bytes, bounds())
            .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "environment.input"))?;
        let address = |phase| -> Result<c::OperationId, PortError> {
            let value = w::codec::canonical_json("migra/management-input/1/jcs-rfc8785-v1", &serde_json::json!({"project_id":host.project_id().as_str(),"request_id":request_id.as_str(),"input":reference,"phase":phase})).map_err(|_| publications.error(c::ErrorCode::InvalidInput, "environment.input-operation"))?;
            w::raw_core::identity(&w::OpaqueId(format!(
                "management-input:{}",
                &value.digest.0[7..]
            )))
            .map_err(|_| publications.error(c::ErrorCode::Internal, "environment.input-operation"))
        };
        let closure = w::storage_codec::seal_stored_closure(StoredClosure {
            root: reference.clone(),
            artifacts: vec![],
            blobs: vec![w::BlobRef {
                digest: w::codec::sha256(&canonical.bytes),
                byte_length: reference.byte_length.clone(),
            }],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: w::codec::sha256(b""),
        })
        .map_err(|_| publications.error(c::ErrorCode::Internal, "environment.input-closure"))?;
        let plan = RecordPublicationPlan {
            upload_operation: address("upload")?,
            publication_operation: address("publish")?,
            record: &record,
            closure: closure.clone(),
        };
        let expected_resource = stores.publication_expected(&closure, &context.call)?;
        progress.effect = Some(w::EffectStatus::Unknown);
        let publication = plan
            .execute_expected(stores.artifacts.as_ref(), &context.call, expected_resource)
            .await;
        if !confirmed(&publication, &reference, &closure) {
            return Err(publications.error(c::ErrorCode::Unavailable, "environment.original-input"));
        }
        progress.effect = Some(w::EffectStatus::Partial);
        let intent = ManagementIntentReservation {
            project_id: host.project_id().clone(),
            request_id: request_id.clone(),
            meaning_digest: meaning.clone(),
            command_id: StandardScalars
                .name(command.id().into())
                .expect("fixed command"),
            action: command.action(),
            closure: input_ref.clone(),
        };
        progress.effect = Some(w::EffectStatus::Unknown);
        match (ManagementJournal {
            project: stores.projects.as_ref(),
            authorization: host.authorization(),
            identities: &identities,
        })
        .reserve(context, intent)
        .await
        {
            Ok(ManagementReservation::Existing(entry)) => {
                progress.effect = Some(w::EffectStatus::Partial);
                entry
            }
            Ok(ManagementReservation::Submitted {
                outcome:
                    MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. },
                ..
            }) => {
                progress.effect = Some(w::EffectStatus::Partial);
                value
            }
            Ok(ManagementReservation::Submitted {
                outcome: MutationOutcome::Rejected { error },
                ..
            }) => {
                progress.effect = Some(if error.retry == c::Retry::ReconcileFirst {
                    w::EffectStatus::Unknown
                } else {
                    w::EffectStatus::Partial
                });
                return Err(error);
            }
            Ok(ManagementReservation::Submitted {
                outcome: MutationOutcome::Unknown { operation_id, .. },
                ..
            }) => {
                link(publications, &request_id, Some(&operation_id), None);
                return Err(publications.error(
                    c::ErrorCode::Unavailable,
                    "environment.original-reservation",
                ));
            }
            Err(ManagementReservationFailure::Port(error)) => {
                progress.effect = Some(w::EffectStatus::Partial);
                return Err(error);
            }
            Err(ManagementReservationFailure::Conflict { .. }) => {
                progress.effect = Some(w::EffectStatus::Partial);
                return Err(
                    publications.error(c::ErrorCode::Conflict, "environment.original-request")
                );
            }
            Err(
                ManagementReservationFailure::AuthorizationDenied { .. }
                | ManagementReservationFailure::InvalidAuthorization { .. },
            ) => {
                progress.effect = Some(w::EffectStatus::Partial);
                return Err(publications.error(c::ErrorCode::Denied, "environment.reservation"));
            }
            Err(ManagementReservationFailure::Deadline) => {
                progress.effect = Some(w::EffectStatus::Partial);
                return Err(publications.error(c::ErrorCode::Unavailable, "environment.deadline"));
            }
            Err(ManagementReservationFailure::InvalidIdentity { .. }) => {
                progress.effect = Some(w::EffectStatus::Partial);
                return Err(publications.error(c::ErrorCode::Internal, "local.operation-identity"));
            }
        }
    };
    let ProjectRequestState::Prepared {
        operation_id,
        closure,
        compile_attempt: None,
    } = &entry.record.state
    else {
        return Err(publications.error(c::ErrorCode::Unavailable, "environment.original-state"));
    };
    if entry.record.meaning_digest != meaning || closure != &input_ref {
        return Err(publications.error(c::ErrorCode::Conflict, "environment.original-meaning"));
    }
    link(
        publications,
        &request_id,
        Some(operation_id),
        Some(w::Revision(entry.revision.as_str().into())),
    );
    let management = ManagementContext {
        use_case: host.authorize().await.map_err(|failure| {
            publications.error(
                crate::environment_command::project_failure(&failure),
                "environment.management",
            )
        })?,
        request_id: request_id.clone(),
        meaning_digest: meaning.clone(),
        operation_id: operation_id.clone(),
    };
    let expected = ExpectedManagementResult {
        project_id: host.project_id(),
        request_id: &request_id,
        operation_id,
        meaning_digest: &meaning,
        command,
        input_closure: &input_ref,
    };
    let plan = if matches!(
        command,
        ManagementResultCommand::ChangeNew | ManagementResultCommand::ChangeRemove
    ) {
        let (draft, prior) = match &invocation.request {
            CommandInput::ChangeNew(request) => (
                crate::drafts::register(
                    stores,
                    host.roots(),
                    &context.call,
                    operation_id,
                    &request.body,
                    publications,
                    progress,
                )
                .await?,
                None,
            ),
            CommandInput::ChangeRemove(request) => {
                let (mut draft, revision) = draft_removal(
                    &reader,
                    context,
                    host.project_id(),
                    host.roots(),
                    &request.body,
                    publications,
                )
                .await?;
                draft.status = w::domain::DraftStatus::Removed;
                (*draft, Some(revision))
            }
            _ => unreachable!("draft command selected"),
        };
        migra_app::management::drafts::prepare(
            registry,
            &codec,
            &expected,
            &entry,
            draft,
            prior,
            &context.call,
        )
        .map_err(|failure| match failure {
            EnvironmentPlanFailure::BudgetExceeded => {
                publications.error(c::ErrorCode::BudgetExceeded, "draft.preparation")
            }
            _ => publications.error(c::ErrorCode::IntegrityFailed, "draft.preparation"),
        })?
    } else if let CommandInput::TargetRegister(request) = &invocation.request {
        let name_expected = crate::target_registration::check_name(
            reader.project,
            host.project_id(),
            &management.use_case,
            &request.body,
            publications,
        )
        .await?;
        let captured = crate::target_registration::capture(
            stores,
            host.roots(),
            &host.config,
            operation_id,
            &request.body,
            progress.reporting(&management.use_case.call, publications),
        )
        .await?;
        migra_app::management::target_plan::prepare(
            registry,
            &codec,
            &expected,
            &entry,
            captured,
            name_expected,
            &context.call,
        )
        .map_err(|failure| match failure {
            EnvironmentPlanFailure::BudgetExceeded => {
                publications.error(c::ErrorCode::BudgetExceeded, "target.preparation")
            }
            _ => publications.error(c::ErrorCode::IntegrityFailed, "target.preparation"),
        })?
    } else if bindings::selection(&invocation.request).is_some() {
        let (environment, change) = bindings::resolve(
            &reader,
            &management.use_case,
            host.project_id(),
            &invocation.request,
            publications,
        )
        .await?;
        migra_app::management::environment_binding::prepare(
            registry,
            &codec,
            &expected,
            &entry,
            environment,
            change,
            &context.call,
        )
        .map_err(|failure| match failure {
            EnvironmentPlanFailure::BudgetExceeded => {
                publications.error(c::ErrorCode::BudgetExceeded, "binding.preparation")
            }
            EnvironmentPlanFailure::InvalidChange => {
                publications.error(c::ErrorCode::Conflict, "binding.preparation")
            }
            _ => publications.error(c::ErrorCode::IntegrityFailed, "binding.preparation"),
        })?
    } else if let Some((target, revision)) = lifecycle_selection(&invocation.request) {
        let observed = crate::target_registration::current_target(
            &migra_app::management::target_read::TargetReader {
                project: reader.project,
                artifacts: reader.artifacts,
                registry,
                authorization: reader.authorization,
            },
            &management.use_case,
            host.project_id(),
            target,
            revision,
            publications,
        )
        .await?;
        let change = match &invocation.request {
            CommandInput::TargetUpdate(request) => {
                crate::target_registration::update(
                    stores,
                    host.roots(),
                    &host.config,
                    operation_id,
                    &observed,
                    &request.body,
                    progress.reporting(&management.use_case.call, publications),
                )
                .await?
            }
            CommandInput::TargetRemove(_) => {
                migra_app::management::target_lifecycle::TargetChange::Remove
            }
            _ => unreachable!("selected target lifecycle"),
        };
        migra_app::management::target_lifecycle::prepare(
            registry,
            &codec,
            &expected,
            &entry,
            (observed, revision),
            change,
            &context.call,
        )
        .map_err(|failure| match failure {
            EnvironmentPlanFailure::BudgetExceeded => {
                publications.error(c::ErrorCode::BudgetExceeded, "target.preparation")
            }
            EnvironmentPlanFailure::InvalidChange => {
                publications.error(c::ErrorCode::Conflict, "target.preparation")
            }
            _ => publications.error(c::ErrorCode::IntegrityFailed, "target.preparation"),
        })?
    } else if matches!(
        command,
        ManagementResultCommand::ContextSet | ManagementResultCommand::ContextClear
    ) {
        use migra_app::management::{
            context_plan::{ContextChange, ContextPlanFailure},
            context_read::ContextReader,
        };
        let reader = ContextReader {
            project: reader.project,
            artifacts: reader.artifacts,
            authorization: reader.authorization,
            registry,
        };
        let observed = reader
            .observe(context, host.project_id(), &host.roots().worktree_id())
            .await
            .map_err(|failure| crate::environment_command::read_failure(publications, failure))?;
        let change = match &invocation.request {
            CommandInput::ContextSet(request) => ContextChange::Set {
                selection: request.body.selection.clone(),
                if_revision: request.body.if_revision.clone(),
            },
            CommandInput::ContextClear(request) => ContextChange::Clear {
                if_revision: request.body.if_revision.clone(),
            },
            _ => unreachable!("context command selected"),
        };
        EnvironmentChangePlan::prepare_context(
            registry,
            &codec,
            &expected,
            &entry,
            observed,
            change,
            &context.call,
        )
        .map_err(|failure| match failure {
            ContextPlanFailure::Conflict => {
                publications.error(c::ErrorCode::Conflict, "context.revision")
            }
            ContextPlanFailure::NotFound => {
                publications.error(c::ErrorCode::NotFound, "context.worktree")
            }
            ContextPlanFailure::InvalidSelection => {
                publications.error(c::ErrorCode::InvalidInput, "context.selection")
            }
            ContextPlanFailure::Preparation(EnvironmentPlanFailure::BudgetExceeded) => {
                publications.error(c::ErrorCode::BudgetExceeded, "context.preparation")
            }
            _ => publications.error(c::ErrorCode::IntegrityFailed, "context.preparation"),
        })?
    } else {
        let change = change(
            &reader,
            context,
            host.project_id(),
            &invocation.request,
            (&management, &input_ref),
            &identities,
            publications,
        )
        .await?;
        EnvironmentChangePlan::prepare(registry, &codec, &expected, &entry, change, &context.call)
            .map_err(|failure| match failure {
            EnvironmentPlanFailure::BudgetExceeded => {
                publications.error(c::ErrorCode::BudgetExceeded, "environment.preparation")
            }
            _ => publications.error(c::ErrorCode::IntegrityFailed, "environment.preparation"),
        })?
    };
    let stamp = migra_host::clock::observe()
        .map_err(|_| publications.error(c::ErrorCode::Unavailable, "local.clock"))?;
    let timestamp = StandardScalars
        .timestamp(stamp.utc.as_str().into())
        .map_err(|_| publications.error(c::ErrorCode::Internal, "local.clock"))?;
    let proposed = codec
        .prepare(
            plan.result(),
            plan.documents(),
            &expected,
            &timestamp,
            bounds(),
        )
        .map_err(|_| {
            publications.error(c::ErrorCode::IntegrityFailed, "environment.preparation")
        })?;
    let before_binding = progress.effect;
    progress.effect = Some(w::EffectStatus::Unknown);
    let binding = match journal
        .bind(
            context,
            host.authorization(),
            &expected,
            &codec,
            proposed,
            bounds(),
        )
        .await
    {
        Ok(value) => value,
        Err(failure) => {
            progress.effect = before_binding;
            return Err(preparation_error(publications, failure));
        }
    };
    if binding.selected().is_none() {
        match &binding {
            PreparationBinding::Original(PreparationObservation::Rejected { error }) => {
                progress.effect = before_binding;
                return Err(error.clone());
            }
            PreparationBinding::Submitted {
                original,
                observed: Some(Ok(PreparationObservation::NotRecorded { operation_id })),
                ..
            } if let CatalogCommitOutcome::Rejected { error } = original.as_ref() => {
                // Native rollback plus the scoped original lookup confirmed
                // no preparation commit; retain the actual catalog error.
                progress.effect = before_binding;
                let publisher = publications.store(&context.actor.policy, &context.call)?;
                return Err(migra_store::diagnostics::StoreDiagnostics::issue(
                    publisher.as_ref(),
                    migra_store::diagnostics::StoreDiagnosticRequest {
                        source: migra_store::diagnostics::StoreFailureSource::Catalog(
                            error.clone(),
                        ),
                        scope: migra_store::diagnostics::StoreDiagnosticScope::Catalog,
                        phase: c::Phase::Materialization,
                        operation_id: Some(operation_id.clone()),
                        subject: None,
                        call: context.call.clone(),
                    },
                ));
            }
            PreparationBinding::Original(PreparationObservation::Unknown { operation_id }) => {
                link(publications, &request_id, Some(operation_id), None);
            }
            _ => {}
        }
        return Err(publications.error(
            c::ErrorCode::Unavailable,
            "environment.original-preparation",
        ));
    }
    progress.effect = Some(w::EffectStatus::Partial);
    let prior = progress.effect;
    progress.effect = Some(w::EffectStatus::Unknown);
    let execution = match journal
        .execute_prepared(
            context,
            host.authorization(),
            &expected,
            &codec,
            stores,
            bounds(),
        )
        .await
    {
        Ok(value) => value,
        Err(failure) => {
            progress.effect = prior;
            return Err(preparation_error(publications, failure));
        }
    };
    match execution {
        ManagementExecution::Started(report) => {
            finish(*report, expected, &codec, publications, progress, prior)
        }
        ManagementExecution::Unprepared(_) => Err(publications.error(
            c::ErrorCode::Unavailable,
            "environment.original-preparation",
        )),
    }
}
fn confirmed(
    outcome: &RecordPublicationOutcome,
    artifact: &w::ArtifactRef,
    closure: &StoredClosure,
) -> bool {
    match outcome {
        RecordPublicationOutcome::Original(
            migra_app::storage::StoreOperationObservation::Committed {
                result: StoreOperationResult::ArtifactPublished { publication },
                revision,
            },
        ) => {
            publication.artifact == *artifact
                && publication.closure == *closure
                && publication.catalog_revision.0 == revision.as_str()
        }
        RecordPublicationOutcome::ArtifactSubmitted {
            original:
                MutationOutcome::Committed { value, revision }
                | MutationOutcome::Unchanged { value, revision },
            ..
        } => {
            value.artifact == *artifact
                && value.closure == *closure
                && value.catalog_revision.0 == revision.as_str()
        }
        _ => false,
    }
}
async fn lookup<E: Fn(CodecFailure) -> CodecError>(
    reader: &EnvironmentReader<'_, E>,
    context: &UseCaseContext,
    project: &c::ProjectId,
    name: &str,
    publications: &Publications,
) -> Result<EnvironmentLookup, PortError> {
    reader
        .lookup(context, project, EnvironmentSelector::Name(name.into()))
        .await
        .map_err(|failure| crate::environment_command::read_failure(publications, failure))
}
fn available(
    found: EnvironmentLookup,
    publications: &Publications,
) -> Result<Option<NameObservation>, PortError> {
    match found {
        EnvironmentLookup::Missing { .. } => Ok(None),
        EnvironmentLookup::Released { original, .. } => Ok(Some(original)),
        _ => Err(publications.error(c::ErrorCode::Conflict, "environment.name-in-use")),
    }
}
async fn preflight<E: Fn(CodecFailure) -> CodecError>(
    reader: &EnvironmentReader<'_, E>,
    context: &UseCaseContext,
    project: &c::ProjectId,
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    input: &CommandInput,
    publications: &Publications,
) -> Result<(), PortError> {
    if bindings::selection(input).is_some() {
        bindings::resolve(reader, context, project, input, publications).await?;
        return Ok(());
    }
    if let Some((target, revision)) = lifecycle_selection(input) {
        if matches!(input, CommandInput::TargetUpdate(request)
            if request.body.name.is_none() && request.body.connection_ref.is_none() && request.body.scope_refs.is_none())
        {
            return Err(publications.error(c::ErrorCode::InvalidInput, "target.update-empty"));
        }
        let observed = crate::target_registration::current_target(
            &migra_app::management::target_read::TargetReader {
                project: reader.project,
                artifacts: reader.artifacts,
                registry: reader.registry,
                authorization: reader.authorization,
            },
            context,
            project,
            target,
            revision,
            publications,
        )
        .await?;
        let retained_scopes = match (input, observed.record.state) {
            (
                CommandInput::TargetUpdate(request),
                w::cli::TargetState::Active {
                    scope_snapshots, ..
                },
            ) => request
                .body
                .scope_refs
                .clone()
                .unwrap_or_else(|| scope_snapshots.into_iter().map(|scope| scope.id).collect()),
            _ => vec![],
        };
        let safe = migra_app::management::target_lifecycle::reference_safe_generation(
            reader.project,
            reader.artifacts,
            reader.registry,
            project,
            target,
            &retained_scopes,
            &context.call,
        )
        .await
        .map_err(|failure| crate::environment_command::read_failure(publications, failure))?;
        return safe
            .map(|_| ())
            .ok_or_else(|| publications.error(c::ErrorCode::Conflict, "target.referenced"));
    }
    match input {
        CommandInput::ChangeNew(request) => {
            let name = &request.body.name;
            if name.trim().is_empty()
                || name.len() > 4096
                || name.chars().any(char::is_control)
                || request
                    .body
                    .source_file
                    .as_ref()
                    .is_some_and(|file| crate::drafts::path(&file.0).is_none())
            {
                return Err(publications.error(c::ErrorCode::InvalidInput, "draft.registration"));
            }
        }
        CommandInput::ChangeRemove(request) => {
            draft_removal(reader, context, project, roots, &request.body, publications).await?;
        }
        CommandInput::TargetRegister(request) => {
            crate::target_registration::check_name(
                reader.project,
                project,
                context,
                &request.body,
                publications,
            )
            .await?;
        }
        CommandInput::ContextSet(_) | CommandInput::ContextClear(_) => {
            let reader = migra_app::management::context_read::ContextReader {
                project: reader.project,
                artifacts: reader.artifacts,
                authorization: reader.authorization,
                registry: reader.registry,
            };
            let observed = reader
                .show(context, project, &roots.worktree_id())
                .await
                .map_err(|failure| {
                    crate::environment_command::read_failure(publications, failure)
                })?;
            let expected = match input {
                CommandInput::ContextSet(request) => request.body.if_revision.as_ref(),
                CommandInput::ContextClear(request) => Some(&request.body.if_revision),
                _ => unreachable!(),
            };
            match (&observed.revision, expected) {
                (w::Nullable::Null, None) => {}
                (w::Nullable::Value(actual), Some(expected)) if actual == expected => {}
                (w::Nullable::Null, Some(_)) if matches!(input, CommandInput::ContextClear(_)) => {
                    return Err(publications.error(c::ErrorCode::NotFound, "context.worktree"));
                }
                _ => return Err(publications.error(c::ErrorCode::Conflict, "context.revision")),
            }
        }
        CommandInput::EnvCreate(request) => {
            available(
                lookup(reader, context, project, &request.body.name, publications).await?,
                publications,
            )?;
        }
        CommandInput::EnvUpdate(request) => {
            let EnvironmentLookup::Found { original, .. } =
                lookup(reader, context, project, &request.body.env, publications).await?
            else {
                return Err(publications.error(c::ErrorCode::NotFound, "environment.name"));
            };
            if original.revision != request.body.if_revision {
                return Err(publications.error(c::ErrorCode::Conflict, "environment.revision"));
            }
            if request.body.env != request.body.name {
                available(
                    lookup(reader, context, project, &request.body.name, publications).await?,
                    publications,
                )?;
            }
        }
        CommandInput::EnvRemove(request) => {
            let EnvironmentLookup::Found { original, .. } =
                lookup(reader, context, project, &request.body.env, publications).await?
            else {
                return Err(publications.error(c::ErrorCode::NotFound, "environment.name"));
            };
            if original.revision != request.body.if_revision
                || !matches!(&original.record.state, EnvironmentState::Active { binding_ids, .. } if binding_ids.is_empty())
            {
                return Err(
                    publications.error(c::ErrorCode::Conflict, "environment.revision-or-bindings")
                );
            }
        }
        _ => return Err(publications.error(c::ErrorCode::Internal, "environment.command")),
    }
    Ok(())
}

fn lifecycle_selection(input: &CommandInput) -> Option<(&w::OpaqueId, &w::Revision)> {
    match input {
        CommandInput::TargetUpdate(request) => {
            Some((&request.body.target, &request.body.if_revision))
        }
        CommandInput::TargetRemove(request) => {
            Some((&request.body.target, &request.body.if_revision))
        }
        _ => None,
    }
}

async fn draft_removal<E: Fn(CodecFailure) -> CodecError>(
    reader: &EnvironmentReader<'_, E>,
    context: &UseCaseContext,
    project: &c::ProjectId,
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    request: &ChangeRemoveInput,
    publications: &Publications,
) -> Result<(Box<w::domain::DraftRecord>, w::Revision), PortError> {
    let (draft, record_revision) = crate::drafts::lookup(
        reader,
        context,
        project,
        &roots.worktree_id(),
        &request.draft,
        publications,
    )
    .await?;
    let view = crate::drafts::view(&draft, &record_revision, roots, &context.call, publications)?;
    if view.revision != request.if_revision {
        return Err(publications.error(c::ErrorCode::Conflict, "draft.view-revision"));
    }
    Ok((draft, record_revision))
}
async fn change<E: Fn(CodecFailure) -> CodecError>(
    reader: &EnvironmentReader<'_, E>,
    context: &UseCaseContext,
    project: &c::ProjectId,
    input: &CommandInput,
    (management, input_ref): (&ManagementContext, &c::ArtifactRef),
    identities: &dyn IdentitySourcePort,
    publications: &Publications,
) -> Result<environments::EnvironmentChange, PortError> {
    let limits = EnvironmentLimits {
        max_name_bytes: 1_048_576,
        max_bindings: 4096,
    };
    let changed = match input {
        CommandInput::EnvCreate(request) => {
            let observed = available(
                lookup(reader, context, project, &request.body.name, publications).await?,
                publications,
            )?;
            let AllocatedIdentity::Environment(id) =
                identities.allocate(&context.call, IdentityPurpose::Environment)?
            else {
                return Err(
                    publications.error(c::ErrorCode::Internal, "local.environment-identity")
                );
            };
            environments::create(id, request.body.name.clone(), observed, &limits)
        }
        CommandInput::EnvUpdate(request) => {
            let EnvironmentLookup::Found { original, .. } =
                lookup(reader, context, project, &request.body.env, publications).await?
            else {
                return Err(publications.error(c::ErrorCode::NotFound, "environment.name"));
            };
            let observed = if request.body.env == request.body.name {
                None
            } else {
                available(
                    lookup(reader, context, project, &request.body.name, publications).await?,
                    publications,
                )?
            };
            environments::rename(
                original,
                request.body.if_revision.clone(),
                request.body.name.clone(),
                observed,
                management,
                &limits,
            )
        }
        CommandInput::EnvRemove(request) => {
            let EnvironmentLookup::Found { original, .. } =
                lookup(reader, context, project, &request.body.env, publications).await?
            else {
                return Err(publications.error(c::ErrorCode::NotFound, "environment.name"));
            };
            let removal = RemovalPayload {
                previous: original.payload.clone(),
                request_id: w::OpaqueId(management.request_id.as_str().into()),
                operation_id: w::OpaqueId(management.operation_id.as_str().into()),
                evidence_refs: vec![w::semantic_json::artifact_ref(input_ref).map_err(|_| {
                    publications.error(c::ErrorCode::Internal, "environment.removal-evidence")
                })?],
            };
            environments::remove(
                original,
                request.body.if_revision.clone(),
                removal,
                management,
                &limits,
            )
        }
        _ => return Err(publications.error(c::ErrorCode::Internal, "environment.command")),
    };
    changed.map_err(|failure| match failure {
        EnvironmentChangeFailure::InvalidName | EnvironmentChangeFailure::InvalidRemoval => {
            publications.error(c::ErrorCode::InvalidInput, "environment.input")
        }
        EnvironmentChangeFailure::BudgetExceeded => {
            publications.error(c::ErrorCode::BudgetExceeded, "environment.input")
        }
        EnvironmentChangeFailure::InvalidObservation => {
            publications.error(c::ErrorCode::IntegrityFailed, "environment.observation")
        }
        _ => publications.error(c::ErrorCode::Conflict, "environment.change"),
    })
}
