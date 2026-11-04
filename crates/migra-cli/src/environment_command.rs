//! Explicit environment metadata queries through real read-only project owners.
use crate::{
    ParsedInvocation,
    initialization_command::{Publications, absolute, call, native},
    local_project::{LocalProjectReadFailure, LocalProjectReader},
    pipeline,
    session::RuntimeFailure,
    text,
};
use migra_app::{
    foundation::{CallContext, PortError},
    management::environment_read::{
        EnvironmentReadFailure, EnvironmentReader, EnvironmentViewLookup,
    },
};
use migra_contracts::{
    self as w,
    cli::*,
    codec::CodecFailure,
    commands::{CodecError, CodecErrorCode, CommandKey, CommandRegistry, ContractCodec},
    diagnostic_archive::DiagnosticArchive,
    diagnostics::DiagnosticCatalog,
    registry::BuiltinRegistry,
    text::TextPresentationContext,
    *,
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_platform::input::ExplicitInputs;
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
};

pub async fn execute<E: Fn(CodecFailure) -> CodecError, R: Read + Send>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    inputs: &ExplicitInputs<R>,
    mut invocation: ParsedInvocation,
    invocation_id: OpaqueId,
    catalog: Arc<DiagnosticCatalog>,
    presentation: &TextPresentationContext,
) -> Result<pipeline::StaticResult, RuntimeFailure> {
    let prepare = || -> Result<_, CodecFailure> {
        let (size, cursor, name) = match &invocation.request {
            CommandInput::EnvList(request) => (
                request.body.limit.as_ref().map_or(100, |limit| limit.0),
                request
                    .body
                    .cursor
                    .as_ref()
                    .map(w::raw_core::identity)
                    .transpose()?,
                None,
            ),
            CommandInput::EnvShow(request) => (0, None, Some(request.body.env.clone())),
            CommandInput::EnvCreate(_)
            | CommandInput::EnvUpdate(_)
            | CommandInput::EnvRemove(_) => (0, None, None),
            _ => return Err(CodecErrorCode::InvalidValue.into()),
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
        Ok((source, state, size, cursor, name, call(&invocation_id)?))
    };
    let (source, state, size, cursor, name, call) = match prepare() {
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
    let mut facts = catalog.input_facts(
        invocation_id.clone(),
        Program::Migra,
        invocation.request.header().command.to_vec(),
    );
    facts.origin = DiagnosticOrigin::Builtin {
        component: "migra-cli.environments".into(),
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
    let mutation = crate::environment_mutation::is_mutation(&invocation.request);
    let mut progress = crate::environment_mutation::Progress::default();
    let source_errors = publications.clone();
    let policy_errors = publications.clone();
    let diagnostic_factory = publications.clone();
    let result = async {
        let source_callback = move |fault: LocalAuthorizationFault, _: &CallContext| {
            source_errors.error(
                crate::local_errors::policy(&fault),
                "local.environment-owner",
            )
        };
        let policy_callback = move |fault: AuthorizationFault, _: &CallContext| {
            policy_errors.error(fault.code, "local.environment-policy")
        };
        let diagnostic_callback = move |authority: &c::ArtifactRef, call: &CallContext| {
            diagnostic_factory.store(authority, call)
        };
        let host = if mutation {
            LocalProjectReader::open_management(
                native(&source),
                native(&state),
                call.clone(),
                source_callback,
                policy_callback,
                diagnostic_callback,
            )
            .await
        } else {
            LocalProjectReader::open(
                native(&source),
                native(&state),
                call.clone(),
                source_callback,
                policy_callback,
                diagnostic_callback,
            )
            .await
        }
        .map_err(|failure| {
            publications.error(project_failure(&failure), "local.project-read-owner")
        })?;
        let context = host.authorize().await.map_err(|failure| {
            publications.error(project_failure(&failure), "local.project-read")
        })?;
        let diagnostics = publications.store(&context.actor.policy, &context.call)?;
        let registry_errors = publications.clone();
        let artifact_errors = publications.clone();
        let admission = Arc::new(migra_store::admission::ContextualArtifactAdmission {
            registry: BuiltinRegistry::load(move |cause: CodecFailure| {
                let error =
                    registry_errors.error(c::ErrorCode::IntegrityFailed, "fixed.project-schema");
                CodecError {
                    code: cause.code,
                    diagnostics: registry_errors.wire(&error),
                }
            })
            .map_err(|_| publications.error(c::ErrorCode::Internal, "fixed.project-registry"))?,
            cache: Default::default(),
            errors: move |_: CodecFailure, _: &c::ArtifactRef, _: &CallContext| {
                artifact_errors.error(c::ErrorCode::IntegrityFailed, "fixed.project-artifact")
            },
        });
        // The trusted host selects the current v1 request/evidence reader
        // domains. Repository content cannot select or retag these domains.
        let request_codec = migra_app::project_requests::ProjectRequestCodec::new(
            StandardScalars
                .name("migra/project_request_meaning/1/jcs-rfc8785-v1".into())
                .expect("fixed domain"),
            StandardScalars
                .name("migra/coverage/1/jcs-rfc8785-v1".into())
                .expect("fixed domain"),
        );
        let stores = host
            .stores(
                diagnostics,
                admission,
                request_codec,
                publications.archive.clone(),
            )
            .await
            .map_err(|failure| {
                publications.error(project_failure(&failure), "local.project-read-store")
            })?;
        if mutation {
            publications.error_phase = Phase::Materialization;
            return crate::environment_mutation::run(
                registry,
                &host,
                &context,
                &stores,
                &mut invocation,
                &mut publications,
                &mut progress,
            )
            .await;
        }
        let reader = EnvironmentReader {
            project: stores.projects.as_ref(),
            artifacts: stores.artifacts.as_ref(),
            authorization: host.authorization(),
            registry,
        };
        if let Some(name) = name {
            let found = reader
                .lookup_view(&context, host.project_id(), name)
                .await
                .map_err(|failure| read_failure(&publications, failure))?;
            return match found {
                EnvironmentViewLookup::Found(view) => Ok(CommandData::EnvShow(Box::new(view))),
                EnvironmentViewLookup::Missing => {
                    Err(publications.error(c::ErrorCode::NotFound, "environment.name"))
                }
            };
        }
        let page = reader
            .list_views(&context, host.project_id(), size, cursor)
            .await
            .map_err(|failure| read_failure(&publications, failure))?;
        let stamp = migra_host::clock::observe().map_err(|_| {
            publications.error(c::ErrorCode::Unavailable, "local.observation-clock")
        })?;
        let complete = page.next_cursor.is_none();
        Ok::<_, PortError>(CommandData::EnvList(Box::new(Page {
            items: page.items,
            next_cursor: page
                .next_cursor
                .map(Nullable::Value)
                .unwrap_or(Nullable::Null),
            observed_at: w::domain::Timestamp(stamp.utc.as_str().into()),
            scope: ReadScope {
                project_id: Nullable::Value(OpaqueId(host.project_id().as_str().into())),
                target_ids: vec![],
                complete_for_requested_scope: complete,
                omitted: vec![],
            },
            ordering: "catalog_key_ascending".into(),
            consistency: ReadConsistency::Snapshot {
                revision: page.generation,
            },
        })))
    }
    .await;
    let failure = result.as_ref().err().map(|error| error.code);
    let failure_fact = result.as_ref().err().map(|error| {
        (
            error.code,
            match error.phase {
                c::Phase::BeforeDispatch => Phase::BeforeDispatch,
                c::Phase::Observation => Phase::Observation,
                c::Phase::Materialization => Phase::Materialization,
                c::Phase::Reporting => Phase::Reporting,
            },
        )
    });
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
    let facts = progress.facts(mutation, data.is_some(), failure_fact, reporting_failed);
    let messages = diagnostics
        .iter()
        .map(|error| error.message.clone())
        .collect::<Vec<_>>();
    let mut consequences = match &data {
        Some(CommandData::EnvCreate(value)) | Some(CommandData::EnvUpdate(value)) => {
            vec![if value.replayed {
                "Original environment result restored.".into()
            } else {
                "Environment saved.".into()
            }]
        }
        Some(CommandData::EnvRemove(value)) => vec![if value.replayed {
            "Original removal result restored.".into()
        } else {
            "Environment removed.".into()
        }],
        Some(CommandData::EnvShow(view)) => vec![
            view.name.clone(),
            format!("{} bindings", view.bindings.len()),
        ],
        Some(CommandData::EnvList(page)) => {
            let mut lines = page
                .items
                .iter()
                .take(8)
                .map(|env| format!("{} · {} bindings", env.name, env.bindings.len()))
                .collect::<Vec<_>>();
            if page.items.len() > 8 {
                lines.push(format!(
                    "{} more environments in JSON output.",
                    page.items.len() - 8
                ));
            }
            if lines.is_empty() {
                lines.push("No active environments in this page.".into());
            }
            if matches!(page.next_cursor, Nullable::Value(_)) {
                lines.push("More environments are available on the next page.".into());
            }
            lines
        }
        _ => vec![],
    };
    if mutation && data.is_none() {
        match progress.effect {
            Some(EffectStatus::Unknown) => {
                consequences.push("The outcome is unresolved. Keep the original request ID.".into())
            }
            Some(EffectStatus::Partial) => consequences
                .push("Preparation was saved. The environment change did not complete.".into()),
            _ => {}
        }
    }
    let action = if mutation && data.is_none() && progress.effect.is_some() {
        invocation
            .request
            .header()
            .request_id
            .map(|id| text::Action {
                message: "Keep this request ID when repeating the same command.".into(),
                argv: vec![],
                original_reference: Some(id.0.clone()),
            })
    } else {
        None
    };
    let transcript = text::summary(
        &text::Summary {
            status: if data.is_some() {
                w::text::TextStatus::Ok
            } else if progress.effect == Some(EffectStatus::Unknown) {
                w::text::TextStatus::Unknown
            } else if progress.effect == Some(EffectStatus::Partial) {
                w::text::TextStatus::Incomplete
            } else {
                w::text::TextStatus::Failed
            },
            headline: if let Some(data) = &data {
                match data {
                    CommandData::EnvCreate(_) => "Environment created",
                    CommandData::EnvUpdate(_) => "Environment saved",
                    CommandData::EnvRemove(_) => "Environment removed",
                    CommandData::EnvShow(_) => "Environment",
                    _ => "Environments",
                }
            } else if failure == Some(c::ErrorCode::NotFound) {
                "Environment not found"
            } else if mutation {
                "Environment change incomplete"
            } else {
                "Environment query unavailable"
            },
            context: None,
            consequences: &consequences,
            diagnostics: &messages,
            action: action.as_ref(),
        },
        &invocation.options,
        presentation,
    );
    let outcome = migra_app::UseCaseResult::assess(&engine, facts, data, diagnostics, vec![])
        .expect("environment command responsibility facts");
    pipeline::prepare_application(
        registry,
        codec,
        &invocation,
        invocation_id,
        outcome,
        Some(transcript),
        None,
        presentation,
        &engine,
    )
    .map_err(RuntimeFailure::Reporting)
}
pub(crate) fn read_failure(
    publications: &Publications,
    failure: EnvironmentReadFailure,
) -> PortError {
    match failure {
        EnvironmentReadFailure::Port(error) => error,
        EnvironmentReadFailure::InvalidSelector => {
            publications.error(c::ErrorCode::InvalidInput, "environment.selector")
        }
        EnvironmentReadFailure::AuthorizationDenied { .. }
        | EnvironmentReadFailure::InvalidAuthorization { .. } => {
            publications.error(c::ErrorCode::Denied, "environment.read")
        }
        EnvironmentReadFailure::ObservationChanged => {
            publications.error(c::ErrorCode::Conflict, "environment.observation-changed")
        }
        EnvironmentReadFailure::BudgetExceeded => {
            publications.error(c::ErrorCode::BudgetExceeded, "environment.query")
        }
        EnvironmentReadFailure::Deadline => {
            publications.error(c::ErrorCode::Unavailable, "environment.deadline")
        }
        _ => publications.error(c::ErrorCode::IntegrityFailed, "environment.record"),
    }
}
pub(crate) fn project_failure(failure: &LocalProjectReadFailure) -> c::ErrorCode {
    match failure {
        LocalProjectReadFailure::Host(failure) => crate::local_errors::host(failure),
        LocalProjectReadFailure::Source(failure) => crate::local_errors::policy(failure),
        LocalProjectReadFailure::Port(error) => error.code,
        LocalProjectReadFailure::Denied { .. } => c::ErrorCode::Denied,
        LocalProjectReadFailure::Incomplete(_) => c::ErrorCode::Unavailable,
        LocalProjectReadFailure::Objects(error) => crate::local_errors::native(&error.code),
        _ => c::ErrorCode::IntegrityFailed,
    }
}
fn admission<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    catalog: &Arc<DiagnosticCatalog>,
    invocation: ParsedInvocation,
    id: OpaqueId,
    cause: CodecFailure,
) -> RuntimeFailure {
    let issue = || -> Result<CodecError, CodecError> {
        let spec = registry.lookup(
            &CommandKey {
                executable: Program::Migra,
                path: invocation.request.header().command.to_vec(),
            },
            1,
        )?;
        crate::diagnostics::InvocationDiagnostics::new(catalog.clone(), id, Some(spec))
            .map_err(|_| registry.rejection(cause.code))?
            .codec(cause, crate::diagnostics::AdmissionBoundary::Arguments)
            .map_err(|_| registry.rejection(CodecErrorCode::InvalidValue))
    };
    let error = issue().unwrap_or_else(|error| error);
    RuntimeFailure::Admission {
        invocation: Box::new(invocation),
        failure: Box::new(error.into()),
    }
}
