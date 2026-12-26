//! Explicit environment metadata queries through real read-only project owners.
use crate::{
    ParsedInvocation,
    environment_outcome::Progress,
    initialization_command::{Publications, absolute, call, native},
    local_project::LocalProjectReadFailure,
    pipeline,
    session::RuntimeFailure,
    text,
};
use migra_app::{
    foundation::PortError,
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
    *,
};
use migra_core as c;
use migra_platform::input::ExplicitInputs;
use std::{
    io::{Read, Write},
    path::Path,
    sync::{Arc, atomic::Ordering},
};

pub async fn execute_live<E: Fn(CodecFailure) -> CodecError, R: Read + Send>(
    registry: &BuiltinRegistry<E>,
    codec: &w::protocol::ProtocolCodec<'_, E>,
    inputs: &ExplicitInputs<R>,
    invocation: ParsedInvocation,
    catalog: Arc<DiagnosticCatalog>,
    presentation: pipeline::Presentation<'_>,
    sinks: (&mut impl Write, &mut impl Write),
) -> Result<crate::session::RuntimeOutput, RuntimeFailure> {
    let (stdout, stderr) = sinks;
    use crate::session::RuntimeOutput;
    let following = match &invocation.request {
        CommandInput::RunEvents(request)
            if request.body.follow && invocation.options.output == OutputMode::Jsonl =>
        {
            Some(request)
        }
        _ => None,
    };
    let Some(request) = following else {
        return execute(
            registry,
            codec,
            inputs,
            invocation,
            catalog,
            presentation,
            None,
        )
        .await
        .map(RuntimeOutput::from);
    };
    let policy = output_policy::OutputPolicyEngine::new(registry.output_policy().clone())
        .map_err(RuntimeFailure::Delivery)?;
    let mut stream = crate::event_stream::EventStream::following(
        codec,
        &policy,
        request,
        &invocation.options,
        presentation.context,
        1024 * 1024,
    )
    .map_err(RuntimeFailure::Delivery)?;
    let mut stopped = None;
    let mut observe = |events: &[RunEvent]| {
        for event in events {
            match stream.emit(event, stdout, stderr) {
                Ok(delivery) if delivery.failures.is_empty() => {}
                Ok(delivery) => {
                    stopped = Some(Ok(delivery));
                    return false;
                }
                Err(_) => {
                    stopped = Some(Err(RuntimeFailure::Delivery(
                        classifier::AssessmentError::InvalidFacts(
                            "Could not frame the observed run event.",
                        ),
                    )));
                    return false;
                }
            }
        }
        true
    };
    let result = execute(
        registry,
        codec,
        inputs,
        invocation,
        catalog,
        presentation,
        Some(&mut observe),
    )
    .await;
    if let Some(delivery) = stopped {
        return delivery.map(RuntimeOutput::StreamEnded);
    }
    let mut result = result?;
    // The final assessment and diagnostics still belong to the observed range.
    // Events already written by the live sink are never written again.
    result.output.stdout.clear();
    Ok(result.into())
}

async fn execute<E: Fn(CodecFailure) -> CodecError, R: Read + Send>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    inputs: &ExplicitInputs<R>,
    mut invocation: ParsedInvocation,
    catalog: Arc<DiagnosticCatalog>,
    presentation: pipeline::Presentation<'_>,
    event_observer: Option<crate::run_store::events::EventObserver<'_>>,
) -> Result<pipeline::StaticResult, RuntimeFailure> {
    let pipeline::Presentation {
        invocation_id,
        context: presentation,
    } = presentation;
    let prepare = || -> Result<_, CodecFailure> {
        let (size, cursor, name) = match &invocation.request {
            request if crate::documents::mutation::handles(request) => (0, None, None),
            CommandInput::EnvList(request) | CommandInput::TargetList(request) => (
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
            CommandInput::TargetShow(_) | CommandInput::TargetAuthorize(_) => (0, None, None),
            CommandInput::AdapterList(_)
            | CommandInput::AdapterShow(_)
            | CommandInput::AdapterCheck(_)
            | CommandInput::AdapterInstall(_) => (0, None, None),
            CommandInput::ContextShow(_) => (0, None, None),
            CommandInput::WorktreeList(_)
            | CommandInput::WorktreeLink(_)
            | CommandInput::WorktreeUnlink(_) => (0, None, None),
            CommandInput::ChangeShow(_) => (0, None, None),
            CommandInput::LockCheck(_) | CommandInput::Doctor(_) => (0, None, None),
            CommandInput::TestList(_) | CommandInput::TestShow(_) | CommandInput::TestRun(_) => {
                (0, None, None)
            }
            CommandInput::LockUpdate(_) => (0, None, None),
            CommandInput::PlanShow(_) | CommandInput::PlanExport(_) => (0, None, None),
            CommandInput::PlanList(_) | CommandInput::RunList(_) | CommandInput::Status(_) => {
                (0, None, None)
            }
            CommandInput::WorkerServe(_) | CommandInput::WorkerShow(_) => (0, None, None),
            CommandInput::PlanCreate(_) => (0, None, None),
            CommandInput::PolicyShow(_) | CommandInput::PolicyCheck(_) => (0, None, None),
            CommandInput::SourceCompose(_)
            | CommandInput::SourceCheck(_)
            | CommandInput::SourceShow(_) => (0, None, None),
            CommandInput::ReportCreate(_) => (0, None, None),
            CommandInput::ArtifactShow(_)
            | CommandInput::ArtifactList(_)
            | CommandInput::ArtifactImport(_)
            | CommandInput::ArtifactExport(_)
            | CommandInput::ArtifactPublish(_) => (0, None, None),
            CommandInput::SquashCreate(_)
            | CommandInput::SquashCheck(_)
            | CommandInput::SquashShow(_)
            | CommandInput::SquashPublish(_)
            | CommandInput::SquashRetire(_)
            | CommandInput::SquashExplain(_)
            | CommandInput::SquashRestoreSource(_) => (0, None, None),
            CommandInput::Inspect(_)
            | CommandInput::Diff(_)
            | CommandInput::Verify(_)
            | CommandInput::Capabilities(_) => (0, None, None),
            CommandInput::WaiverRequest(_)
            | CommandInput::WaiverShow(_)
            | CommandInput::WaiverIssue(_)
            | CommandInput::WaiverList(_)
            | CommandInput::WaiverRevoke(_) => (0, None, None),
            CommandInput::Apply(_)
            | CommandInput::RunShow(_)
            | CommandInput::RunReconcile(_)
            | CommandInput::RunResume(_)
            | CommandInput::RunWait(_)
            | CommandInput::RunCancel(_)
            | CommandInput::RunEvents(_) => (0, None, None),
            CommandInput::EnvCreate(_)
            | CommandInput::EnvUpdate(_)
            | CommandInput::EnvRemove(_)
            | CommandInput::EnvBind(_)
            | CommandInput::EnvUnbind(_)
            | CommandInput::ContextSet(_)
            | CommandInput::TargetRegister(_)
            | CommandInput::TargetUpdate(_)
            | CommandInput::TargetRemove(_)
            | CommandInput::ContextClear(_)
            | CommandInput::ChangeNew(_)
            | CommandInput::ChangeEdit(_)
            | CommandInput::ChangeRebase(_)
            | CommandInput::ChangeSplit(_)
            | CommandInput::ChangeRemove(_)
            | CommandInput::ChangeBuild(_) => (0, None, None),
            _ => return Err(CodecErrorCode::InvalidValue.into()),
        };
        let (source, config) = crate::project_config::ProjectConfig::resolve(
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
        let home = crate::initialization_command::home()
            .ok_or_else(|| CodecFailure::from(CodecErrorCode::InvalidValue))?;
        let state = home.join(".migra");
        if source.starts_with(&state) || state.starts_with(&source) {
            return Err(CodecErrorCode::InvalidValue.into());
        }
        Ok((
            source,
            config,
            state,
            size,
            cursor,
            name,
            call(&invocation_id)?,
        ))
    };
    let (source, config, state, size, cursor, name, call) = match prepare() {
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
    let paths: Vec<_> = match &mut invocation.request {
        CommandInput::ChangeNew(request) => request.body.source_file.iter_mut().collect(),
        CommandInput::ChangeSplit(request) => request
            .body
            .parts
            .iter_mut()
            .map(|part| &mut part.source_file)
            .collect(),
        CommandInput::ChangeBuild(request) => match request.body.params.as_mut() {
            Some(ValuesInput::File { values_file }) => vec![values_file],
            _ => vec![],
        },
        _ => vec![],
    };
    for file in paths {
        let relative = inputs
            .path(Path::new(&file.0))
            .ok()
            .and_then(absolute)
            .and_then(|path| path.strip_prefix(&source).ok()?.to_str().map(str::to_owned))
            .filter(|path| crate::drafts::path(path).is_some());
        let Some(relative) = relative else {
            return Err(admission(
                registry,
                &catalog,
                invocation,
                invocation_id,
                CodecErrorCode::InvalidValue.into(),
            ));
        };
        file.0 = relative;
    }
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
        component: "migra-cli.project-management".into(),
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
    let build = matches!(invocation.request, CommandInput::ChangeBuild(_));
    let lock_update = matches!(invocation.request, CommandInput::LockUpdate(_));
    let document_edit = crate::documents::mutation::handles(&invocation.request)
        || matches!(
            invocation.request,
            CommandInput::ChangeEdit(_)
                | CommandInput::ChangeRebase(_)
                | CommandInput::ChangeSplit(_)
        );
    let capturing_source = match &invocation.request {
        CommandInput::SourceCompose(request) => {
            matches!(request.body.source, SourceInput::File { .. })
        }
        CommandInput::SourceCheck(request) => {
            matches!(request.body.source, SourceInput::File { .. })
        }
        _ => false,
    };
    let planning = matches!(invocation.request, CommandInput::PlanCreate(_));
    let testing = matches!(invocation.request, CommandInput::TestRun(_));
    let serving_worker = matches!(invocation.request, CommandInput::WorkerServe(_));
    let applying = matches!(
        invocation.request,
        CommandInput::Apply(_) | CommandInput::RunResume(_)
    );
    let reconciling = matches!(
        invocation.request,
        CommandInput::RunReconcile(_) | CommandInput::RunCancel(_)
    );
    let waiver_mutation = crate::waiver_command::mutation(&invocation.request);
    let writing_output = matches!(
        invocation.request,
        CommandInput::ReportCreate(_)
            | CommandInput::ArtifactExport(_)
            | CommandInput::PlanExport(_)
    );
    let publishing_artifact = matches!(
        invocation.request,
        CommandInput::ArtifactImport(_)
            | CommandInput::ArtifactPublish(_)
            | CommandInput::SquashCreate(_)
            | CommandInput::SquashPublish(_)
            | CommandInput::SquashRetire(_)
            | CommandInput::SquashRestoreSource(_)
    ) || matches!(&invocation.request, CommandInput::AdapterInstall(request) if matches!(request.body, AdapterInstallInput::Bundle { .. }));
    let worktree_mutation = matches!(
        invocation.request,
        CommandInput::WorktreeLink(_) | CommandInput::WorktreeUnlink(_)
    );
    let authorizing = matches!(invocation.request, CommandInput::TargetAuthorize(_));
    let observes_target = matches!(
        invocation.request,
        CommandInput::Inspect(_)
            | CommandInput::Verify(_)
            | CommandInput::SquashExplain(_)
            | CommandInput::Capabilities(_)
    ) || matches!(&invocation.request, CommandInput::Status(request) if request.body.live)
        || matches!(&invocation.request, CommandInput::Diff(request) if crate::state_query::live(&request.body));
    let mutation = build
        || testing
        || serving_worker
        || planning
        || applying
        || reconciling
        || document_edit
        || lock_update
        || waiver_mutation
        || writing_output
        || publishing_artifact
        || worktree_mutation
        || authorizing
        || crate::environment_mutation::is_mutation(&invocation.request);
    let mut progress = crate::environment_mutation::Progress::default();
    let result = async {
        use crate::local_project_session::{Access, ProjectCommand, Session};
        let Session {
            owner: mut host,
            context,
            stores,
        } = crate::local_project_session::open(
            native(&source),
            native(&state),
            call.clone(),
            &publications,
            if writing_output {
                Access::WriteOutput
            } else if waiver_mutation {
                Access::RequestWaiver
            } else if lock_update {
                Access::UpdateLock
            } else if worktree_mutation {
                Access::ManageContext
            } else if build
                || testing
                || serving_worker
                || planning
                || applying
                || reconciling
                || publishing_artifact
                || observes_target
                || authorizing
                || capturing_source
            {
                Access::PublishArtifact
            } else if document_edit {
                Access::EditSource
            } else if mutation {
                if matches!(
                    invocation.request,
                    CommandInput::TargetRegister(_)
                        | CommandInput::TargetUpdate(_)
                        | CommandInput::TargetRemove(_)
                ) {
                    Access::ManageTarget
                } else if matches!(
                    invocation.request,
                    CommandInput::EnvBind(_) | CommandInput::EnvUnbind(_)
                ) {
                    Access::ManageBinding
                } else if matches!(
                    invocation.request,
                    CommandInput::ChangeNew(_) | CommandInput::ChangeRemove(_)
                ) {
                    Access::EditSource
                } else if matches!(
                    invocation.request,
                    CommandInput::ContextSet(_) | CommandInput::ContextClear(_)
                ) {
                    Access::ManageContext
                } else {
                    Access::ManageEnvironment
                }
            } else {
                Access::Read
            },
        )
        .await?;
        config.verify(host.project_id(), &publications)?;
        host.config = config;
        let command_project = ProjectCommand {
            registry,
            stores: &stores,
            context: &context,
            host: &host,
        };
        match &invocation.request {
            CommandInput::WorkerServe(request) => {
                return crate::worker_command::serve(
                    registry,
                    &host,
                    &stores,
                    &source,
                    &state,
                    &request.body.runner,
                    progress.reporting(&context.call, &publications),
                )
                .await
                .map(|data| CommandData::WorkerServe(Box::new(data)));
            }
            CommandInput::WorkerShow(request) => {
                return crate::worker_command::show(
                    host.roots(),
                    host.project_id(),
                    &request.body,
                    &context.call,
                    &publications,
                )
                .map(|data| CommandData::WorkerShow(Box::new(data)));
            }
            CommandInput::PlanList(request) => {
                return crate::history_query::plans(
                    registry,
                    &stores,
                    &context.call,
                    &request.body.page,
                    &publications,
                )
                .await
                .map(|page| CommandData::PlanList(Box::new(page)));
            }
            CommandInput::RunList(request) => {
                return crate::history_query::runs(
                    registry,
                    &stores,
                    &context.call,
                    &request.body,
                    &publications,
                )
                .await
                .map(|page| CommandData::RunList(Box::new(page)));
            }
            CommandInput::Status(request) if request.body.live => {
                return crate::live_status::read(&command_project, &request.body.filter, &publications)
                    .await
                    .map(|page| CommandData::Status(Box::new(page)));
            }
            CommandInput::Status(request) => {
                return crate::history_query::status(
                    registry,
                    &stores,
                    &context.call,
                    &request.body.filter,
                    &publications,
                )
                .await
                .map(|page| CommandData::Status(Box::new(page)));
            }
            _ => {}
        }
        match &mut invocation.request {
            CommandInput::AdapterList(request) => {
                return crate::adapter_command::inspect(
                    registry,
                    &stores,
                    host.roots(),
                    None,
                    &call,
                    &publications,
                )
                .await?
                .page(&stores, &request.body, &call, &publications)
                .map(|data| CommandData::AdapterList(Box::new(data)));
            }
            CommandInput::AdapterShow(request) => {
                return crate::adapter_command::inspect(
                    registry,
                    &stores,
                    host.roots(),
                    None,
                    &call,
                    &publications,
                )
                .await?
                .show(&request.body, &publications)
                .map(|data| CommandData::AdapterShow(Box::new(data)));
            }
            CommandInput::AdapterCheck(request) => {
                let lock = request
                    .body
                    .lock_file
                    .as_ref()
                    .map(|file| {
                        inputs.file(Path::new(&file.0), 1_048_576).map_err(|error| {
                            publications.error(
                                crate::local_errors::native(&error.code),
                                "adapter.lock-file",
                            )
                        })
                    })
                    .transpose()?;
                return crate::adapter_command::inspect(
                    registry,
                    &stores,
                    host.roots(),
                    lock.as_deref(),
                    &call,
                    &publications,
                )
                .await?
                .check(&request.body, &publications)
                .map(|data| CommandData::AdapterCheck(Box::new(data)));
            }
            CommandInput::AdapterInstall(request) => {
                let data = match &request.body {
                    AdapterInstallInput::Locked { lock_file } => {
                        let lock = lock_file
                            .as_ref()
                            .map(|path| {
                                inputs.file(Path::new(&path.0), 1_048_576).map_err(|error| {
                                    publications.error(
                                        crate::local_errors::native(&error.code),
                                        "adapter.lock-file",
                                    )
                                })
                            })
                            .transpose()?;
                        let inventory = crate::adapter_command::inspect(
                            registry,
                            &stores,
                            host.roots(),
                            lock.as_deref(),
                            &call,
                            &publications,
                        )
                        .await?;
                        if lock.is_none() {
                            inventory.check_native_lock(
                                registry,
                                &stores,
                                host.roots(),
                                &call,
                                &publications,
                            )?;
                        }
                        let result = inventory
                            .installed(registry, &stores, &call, &publications)
                            .await?;
                        progress.completed = true;
                        progress.effect = Some(EffectStatus::None);
                        result
                    }
                    AdapterInstallInput::Bundle { bundle } => {
                        let bytes = inputs
                            .file(Path::new(&bundle.0), crate::archive_file::MAX_BYTES as u64)
                            .map_err(|error| {
                                publications.error(
                                    crate::local_errors::native(&error.code),
                                    "adapter.bundle-file",
                                )
                            })?;
                        crate::adapter_command::install_bundle(
                            registry,
                            &stores,
                            &host,
                            &bytes,
                            &mut request.request_id,
                            progress.reporting(&call, &publications),
                        )
                        .await?
                    }
                };
                return Ok(CommandData::AdapterInstall(Box::new(data)));
            }
            CommandInput::SquashExplain(request) => {
                return crate::squash_command::explain(
                    registry,
                    &stores,
                    &host,
                    &context,
                    &request.body,
                    &publications,
                )
                .await
                .map(|data| CommandData::SquashExplain(Box::new(data)));
            }
            CommandInput::SquashRestoreSource(request) => {
                return crate::squash_command::restore(
                    &command_project,
                    &request.body.squash_id,
                    &mut request.request_id,
                    &mut publications,
                    &mut progress,
                )
                .await
                .map(|data| CommandData::SquashRestoreSource(Box::new(data)));
            }
            CommandInput::WorktreeList(_) => {
                return crate::worktree_command::list(
                    &host,
                    &source,
                    &state,
                    &context.call,
                    &publications,
                )
                .map(|data| CommandData::WorktreeList(Box::new(data)));
            }
            CommandInput::WorktreeLink(request) => {
                let candidate = inputs
                    .path(Path::new(&request.body.source_root.0))
                    .ok()
                    .and_then(absolute)
                    .ok_or_else(|| {
                        publications.error(c::ErrorCode::InvalidInput, "worktree.source-root")
                    })?;
                return crate::worktree_command::link(
                    &host,
                    crate::worktree_command::WorktreePaths {
                        source: &source,
                        state: &state,
                        candidate: &candidate,
                    },
                    &context.call,
                    &request.body,
                    &mut request.request_id,
                    &mut publications,
                    &mut progress,
                )
                .await
                .map(|data| CommandData::WorktreeLink(Box::new(data)));
            }
            CommandInput::WorktreeUnlink(request) => {
                return crate::worktree_command::unlink(
                    &host,
                    &context.call,
                    &request.body,
                    &mut request.request_id,
                    &mut publications,
                    &mut progress,
                )
                .await
                .map(|data| CommandData::WorktreeUnlink(Box::new(data)));
            }
            _ => {}
        }
        match &invocation.request {
            CommandInput::SourceCompose(request) => {
                return crate::source_command::compose(
                    registry,
                    &stores,
                    host.roots(),
                    &context.call,
                    &request.body.source,
                    &publications,
                )
                .await
                .map(|data| CommandData::SourceCompose(Box::new(data)));
            }
            CommandInput::SourceCheck(request) => {
                return crate::source_command::compose(
                    registry,
                    &stores,
                    host.roots(),
                    &context.call,
                    &request.body.source,
                    &publications,
                )
                .await
                .map(|data| CommandData::SourceCheck(Box::new(data)));
            }
            CommandInput::SourceShow(request) => {
                return crate::source_command::show(
                    registry,
                    &stores,
                    &context.call,
                    &request.body.source,
                    &publications,
                )
                .await
                .map(|data| CommandData::SourceShow(Box::new(data)));
            }
            _ => {}
        }
        if let CommandInput::Capabilities(request) = &invocation.request {
            return crate::state_query::capabilities(
                registry,
                &host,
                &stores,
                &context,
                &request.body,
                &publications,
            )
            .await
            .map(|data| CommandData::Capabilities(Box::new(data)));
        }
        if let CommandInput::Inspect(request) = &invocation.request {
            return crate::state_query::inspect(
                registry,
                &host,
                &stores,
                &context,
                &request.body,
                &publications,
            )
            .await
            .map(|data| CommandData::Inspect(Box::new(data)));
        }
        if let CommandInput::Verify(request) = &invocation.request {
            return crate::state_query::verify(
                registry,
                &host,
                &stores,
                &context,
                &request.body,
                &publications,
            )
            .await
            .map(|data| CommandData::Verify(Box::new(data)));
        }
        if let CommandInput::Diff(request) = &invocation.request {
            return crate::state_query::diff(
                registry,
                &host,
                &stores,
                &context,
                &request.body,
                &publications,
            )
            .await
            .map(|data| CommandData::Diff(Box::new(data)));
        }
        if let CommandInput::ReportCreate(request) = &mut invocation.request {
            let destination = inputs
                .path(Path::new(&request.body.out.0))
                .ok()
                .and_then(absolute)
                .ok_or_else(|| {
                    publications.error(c::ErrorCode::InvalidInput, "report.output-path")
                })?;
            return crate::report_command::create(
                &command_project,
                &request.body,
                &destination,
                &mut request.request_id,
                &mut publications,
                &mut progress,
            )
            .await
            .map(|data| CommandData::ReportCreate(Box::new(data)));
        }
        match &mut invocation.request {
            CommandInput::SquashCreate(request) => {
                return crate::squash_command::create(
                    registry,
                    &stores,
                    &request.body,
                    &mut request.request_id,
                    &call,
                    &publications,
                    &mut progress,
                )
                .await
                .map(|data| CommandData::SquashCreate(Box::new(data)));
            }
            CommandInput::SquashCheck(request) => {
                return crate::squash_command::check(
                    registry,
                    &stores,
                    &request.body.squash_id,
                    &call,
                    &publications,
                )
                .await
                .map(|data| CommandData::SquashCheck(Box::new(data)));
            }
            CommandInput::SquashShow(request) => {
                return crate::squash_command::show(
                    registry,
                    &stores,
                    &request.body.squash_id,
                    &call,
                    &publications,
                )
                .await
                .map(|data| CommandData::SquashShow(Box::new(data)));
            }
            CommandInput::SquashPublish(request) => {
                return crate::squash_command::transition(
                    registry,
                    &stores,
                    &request.body.squash_id,
                    &request.body.if_revision,
                    None,
                    &mut request.request_id,
                    progress.reporting(&call, &publications),
                )
                .await
                .map(|data| CommandData::SquashPublish(Box::new(data)));
            }
            CommandInput::SquashRetire(request) => {
                return crate::squash_command::transition(
                    registry,
                    &stores,
                    &request.body.squash_id,
                    &request.body.if_revision,
                    Some(&request.body.support_policy),
                    &mut request.request_id,
                    progress.reporting(&call, &publications),
                )
                .await
                .map(|data| CommandData::SquashRetire(Box::new(data)));
            }
            CommandInput::ArtifactShow(request) => {
                return crate::artifact_command::show(
                    registry,
                    &stores,
                    &request.body.artifact,
                    &call,
                    &publications,
                )
                .await
                .map(|data| CommandData::ArtifactShow(Box::new(data)));
            }
            CommandInput::ArtifactList(request) => {
                return crate::artifact_command::list(
                    registry,
                    &stores,
                    &request.body,
                    &call,
                    &publications,
                )
                .await
                .map(|data| CommandData::ArtifactList(Box::new(data)));
            }
            CommandInput::ArtifactExport(request) => {
                let destination = inputs
                    .path(Path::new(&request.body.out.0))
                    .ok()
                    .and_then(absolute)
                    .ok_or_else(|| {
                        publications.error(c::ErrorCode::InvalidInput, "artifact.output-path")
                    })?;
                return crate::artifact_command::export(
                    &command_project,
                    &request.body.artifact,
                    &destination,
                    &mut request.request_id,
                    &publications,
                    &mut progress,
                )
                .await
                .map(|data| CommandData::ArtifactExport(Box::new(data)));
            }
            CommandInput::ArtifactImport(request) => {
                let bytes = inputs
                    .file(
                        Path::new(&request.body.file.0),
                        crate::archive_file::MAX_BYTES as u64,
                    )
                    .map_err(|error| {
                        publications.error(
                            crate::local_errors::native(&error.code),
                            "artifact.input-file",
                        )
                    })?;
                return crate::artifact_command::import(
                    registry,
                    &stores,
                    &context,
                    &bytes,
                    &mut request.request_id,
                    &publications,
                    &mut progress,
                )
                .await
                .map(|data| CommandData::ArtifactImport(Box::new(data)));
            }
            CommandInput::ArtifactPublish(request) => {
                return crate::artifact_command::publish(
                    registry,
                    &stores,
                    &context,
                    &request.body,
                    &mut request.request_id,
                    &publications,
                    &mut progress,
                )
                .await
                .map(|data| CommandData::ArtifactPublish(Box::new(data)));
            }
            _ => {}
        }
        if waiver_mutation
            || matches!(
                &invocation.request,
                CommandInput::WaiverShow(_) | CommandInput::WaiverList(_)
            )
        {
            return crate::waiver_command::run(
                registry,
                &stores,
                host.roots().state(),
                &context,
                &mut invocation.request,
                &mut publications,
                &mut progress,
            )
            .await;
        }
        if let CommandInput::ChangeRebase(request) = &mut invocation.request {
            return crate::draft_rebase::rebase(
                &command_project,
                &request.body,
                &mut request.request_id,
                &mut publications,
                &mut progress,
            )
            .await
            .map(|data| CommandData::ChangeRebase(Box::new(data)));
        }
        if let CommandInput::ChangeSplit(request) = &mut invocation.request {
            return crate::draft_split::split(
                &command_project,
                &request.body,
                &mut request.request_id,
                &mut publications,
                &mut progress,
            )
            .await
            .map(|data| CommandData::ChangeSplit(Box::new(data)));
        }
        if let CommandInput::ChangeEdit(request) = &mut invocation.request {
            return crate::draft_edit::edit(
                &command_project,
                inputs,
                &request.body,
                &mut request.request_id,
                &mut publications,
                &mut progress,
            )
            .await
            .map(|value| CommandData::ChangeEdit(Box::new(value)));
        }
        if document_edit {
            return crate::documents::mutation::execute(
                &command_project,
                &source,
                inputs,
                &invocation_id,
                &mut invocation.request,
                &mut publications,
                &mut progress,
            )
            .await;
        }
        if let CommandInput::Apply(request) = &mut invocation.request {
            let mut body = request.body.clone();
            if let PlanRefInput::File { plan_file } = &body.plan {
                let bytes = inputs
                    .file(
                        Path::new(&plan_file.0),
                        crate::archive_file::MAX_BYTES as u64,
                    )
                    .map_err(|error| {
                        publications
                            .error(crate::local_errors::native(&error.code), "apply.plan-file")
                    })?;
                let plan_id = crate::plan_command::plan_from_file(
                    registry,
                    &stores,
                    &bytes,
                    &call,
                    &publications,
                )
                .await?;
                body.plan = PlanRefInput::Stored { plan_id };
            }
            if let PlanRefInput::Stored { plan_id } = &body.plan {
                let view = crate::plan_command::show(registry, &stores, &call, plan_id, &publications).await?;
                if matches!(&view.core, Nullable::Value(core) if matches!(core.intent, w::domain::PlanIntent::Prune { .. })) {
                    if body.detach || body.runner.is_some() {
                        return Err(publications.error(c::ErrorCode::Unsupported, "prune.detached"));
                    }
                    let Session { owner, context, stores } = crate::local_project_session::open(
                        native(&source), native(&state), call.clone(), &publications, Access::PruneStorage,
                    ).await?;
                    return crate::prune_apply::apply(
                        registry, &stores, &owner,
                        crate::prune_apply::PruneRequest {
                            plan: plan_id,
                            request: &mut request.request_id,
                        }, &context.call,
                        &mut publications, &mut progress,
                    ).await.map(|data| CommandData::Apply(Box::new(data)));
                }
            }
            return crate::apply_command::execute(
                &command_project,
                &body,
                &mut request.request_id,
                &mut publications,
                &mut progress,
            )
            .await
            .map(|value| CommandData::Apply(Box::new(value)));
        }
        if let CommandInput::PlanExport(request) = &mut invocation.request {
            let destination = inputs
                .path(Path::new(&request.body.out.0))
                .ok()
                .and_then(absolute)
                .ok_or_else(|| {
                    publications.error(c::ErrorCode::InvalidInput, "plan.output-path")
                })?;
            return crate::plan_command::export(
                &command_project,
                &request.body.plan_id,
                &destination,
                &mut request.request_id,
                &publications,
                &mut progress,
            )
            .await
            .map(|data| CommandData::PlanExport(Box::new(data)));
        }
        if let CommandInput::RunShow(request) = &invocation.request {
            if let Some(result) = crate::prune_apply::show(registry, &stores, &request.body.run_id, &call, &publications).await? {
                return Ok(CommandData::RunShow(Box::new(result)));
            }
            let original = crate::run_store::read(
                registry,
                &stores,
                &request.body.run_id,
                &context.call,
                &publications,
            )
            .await?
            .ok_or_else(|| publications.error(c::ErrorCode::NotFound, "run.id"))?;
            return crate::run_store::project(
                registry,
                &stores,
                &original,
                false,
                &context.call,
                &publications,
            )
            .await
            .map(|value| CommandData::RunShow(Box::new(value)));
        }
        if let CommandInput::RunReconcile(request) = &invocation.request {
            return crate::apply_command::reconcile::execute(
                registry,
                &stores,
                &context,
                &host,
                &request.body.run_id,
                &publications,
                &mut progress,
            )
            .await
            .map(|value| CommandData::RunReconcile(Box::new(value)));
        }
        if let CommandInput::RunResume(request) = &invocation.request {
            return crate::apply_command::control::resume(
                &command_project,
                &request.body.run_id,
                request.body.runner.as_ref(),
                &mut publications,
                &mut progress,
            )
            .await
            .map(|view| CommandData::RunResume(Box::new(view)));
        }
        if let CommandInput::RunWait(request) = &invocation.request {
            return crate::apply_command::control::wait(
                registry,
                &stores,
                &request.body.run_id,
                &context.call,
                invocation.options.wait_timeout.as_ref(),
                &publications,
            )
            .await
            .map(|view| CommandData::RunWait(Box::new(view)));
        }
        if let CommandInput::RunCancel(request) = &invocation.request {
            return crate::apply_command::control::cancel(
                &command_project,
                &request.body.run_id,
                request.body.wait,
                invocation.options.wait_timeout.as_ref(),
                &publications,
                &mut progress,
            )
            .await
            .map(|view| CommandData::RunCancel(Box::new(view)));
        }
        if let CommandInput::RunEvents(request) = &invocation.request {
            return crate::run_store::events::read_events(
                registry,
                &stores,
                &request.body,
                &context.call,
                &publications,
                event_observer,
            )
            .await
            .map(|events| CommandData::RunEvents(Box::new(events)));
        }
        if let CommandInput::TargetAuthorize(request) = &invocation.request {
            return crate::authorize_command::authorize(
                &command_project,
                inputs,
                &request.body,
                &publications,
                &mut progress,
            )
            .await
            .map(|value| CommandData::TargetAuthorize(Box::new(value)));
        }
        if let CommandInput::PolicyShow(request) = &invocation.request {
            return crate::policy_command::show(
                registry,
                &host,
                &stores,
                &context,
                &request.body.selection,
                &publications,
            )
            .await
            .map(|value| CommandData::PolicyShow(Box::new(value)));
        }
        if let CommandInput::PolicyCheck(request) = &invocation.request {
            return crate::policy_command::check(
                registry,
                &host,
                &stores,
                &context,
                &request.body.plan_id,
                &publications,
            )
            .await
            .map(|value| CommandData::PolicyCheck(Box::new(value)));
        }
        if let CommandInput::PlanCreate(request) = &mut invocation.request {
            if matches!(request.body.selection, PlanSelectionInput::Targets { .. }) {
                return crate::plan_set::create(
                    &command_project,
                    &request.body,
                    &mut request.request_id,
                    &mut publications,
                    &mut progress,
                )
                .await
                .map(|plan| CommandData::PlanCreate(Box::new(plan)));
            }
            return crate::plan_command::create(
                &command_project,
                &request.body,
                &mut request.request_id,
                &mut publications,
                &mut progress,
            )
            .await
            .map(|view| CommandData::PlanCreate(Box::new(view)));
        }
        if let CommandInput::PlanShow(request) = &invocation.request {
            return crate::plan_command::show(
                registry,
                &stores,
                &context.call,
                &request.body.plan_id,
                &publications,
            )
            .await
            .map(|view| CommandData::PlanShow(Box::new(view)));
        }
        if let CommandInput::TestRun(request) = &mut invocation.request {
            let bytes = inputs.file(Path::new(&request.body.suite.0), 1_048_576)
                .map_err(|error| publications.error(crate::local_errors::native(&error.code), "test.suite-file"))?;
            let suite = crate::scenario_command::read(registry, &bytes, &publications)?;
            return crate::scenario_command::native::run(
                &command_project, suite, &request.body.fixture,
                &mut request.request_id, &mut publications, &mut progress,
            ).await.map(|data| CommandData::TestRun(Box::new(data)));
        }
        let suite_query = match &invocation.request {
            CommandInput::TestList(request) => Some((&request.body.suite, None)),
            CommandInput::TestShow(request) => {
                Some((&request.body.suite, Some(&request.body.case_id)))
            }
            _ => None,
        };
        if let Some((path, case)) = suite_query {
            let bytes = inputs
                .file(Path::new(&path.0), 1_048_576)
                .map_err(|error| {
                    publications.error(crate::local_errors::native(&error.code), "test.suite-file")
                })?;
            let suite = crate::scenario_command::read(registry, &bytes, &publications)?;
            return if let Some(case) = case {
                suite
                    .show(case, &publications)
                    .map(|data| CommandData::TestShow(Box::new(data)))
            } else {
                Ok(CommandData::TestList(Box::new(suite.list())))
            };
        }
        if let CommandInput::Doctor(request) = &invocation.request {
            return crate::state_query::doctor(
                registry,
                &host,
                &stores,
                &context,
                &request.body,
                &publications,
            )
            .await
            .map(|view| CommandData::Doctor(Box::new(view)));
        }
        if let CommandInput::LockCheck(request) = &invocation.request {
            return crate::lock_command::check(
                registry,
                host.roots(),
                &stores,
                &context.call,
                &request.body.selector,
                &publications,
            )
            .await
            .map(|view| CommandData::LockCheck(Box::new(view)));
        }
        if let CommandInput::LockUpdate(request) = &mut invocation.request {
            publications.error_phase = Phase::Materialization;
            return crate::lock_update::run(
                &command_project,
                inputs,
                &request.body,
                &mut request.request_id,
                &mut publications,
                &mut progress,
            )
            .await
            .map(|view| CommandData::LockUpdate(Box::new(view)));
        }
        if let CommandInput::ChangeBuild(request) = &mut invocation.request {
            publications.error_phase = Phase::Materialization;
            return crate::build_command::run(
                &command_project,
                &request.body,
                &mut request.request_id,
                &mut publications,
                &mut progress,
            )
            .await;
        }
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
        if let CommandInput::ChangeShow(request) = &invocation.request {
            let (draft, revision) = crate::drafts::lookup(
                &migra_app::management::environment_read::EnvironmentReader {
                    project: stores.projects.as_ref(),
                    artifacts: stores.artifacts.as_ref(),
                    authorization: host.authorization(),
                    registry,
                },
                &context,
                host.project_id(),
                &host.roots().worktree_id(),
                &request.body.draft,
                &publications,
            )
            .await?;
            return crate::drafts::view(
                &draft,
                &revision,
                host.roots(),
                &context.call,
                &publications,
            )
            .map(|value| CommandData::ChangeShow(Box::new(value)));
        }
        if matches!(invocation.request, CommandInput::ContextShow(_)) {
            let reader = migra_app::management::context_read::ContextReader {
                project: stores.projects.as_ref(),
                artifacts: stores.artifacts.as_ref(),
                authorization: host.authorization(),
                registry,
            };
            return reader
                .show(&context, host.project_id(), &host.roots().worktree_id())
                .await
                .map(|value| CommandData::ContextShow(Box::new(value)))
                .map_err(|failure| read_failure(&publications, failure));
        }
        if matches!(
            invocation.request,
            CommandInput::TargetList(_) | CommandInput::TargetShow(_)
        ) {
            let reader = migra_app::management::target_read::TargetReader {
                project: stores.projects.as_ref(),
                artifacts: stores.artifacts.as_ref(),
                authorization: host.authorization(),
                registry,
            };
            if let CommandInput::TargetShow(request) = &invocation.request {
                let target = w::raw_core::identity(&request.body.target).map_err(|_| {
                    publications.error(c::ErrorCode::InvalidInput, "target.selector")
                })?;
                return reader
                    .lookup_view(&context, host.project_id(), target)
                    .await
                    .map_err(|failure| read_failure(&publications, failure))?
                    .map(|value| CommandData::TargetShow(Box::new(value)))
                    .ok_or_else(|| publications.error(c::ErrorCode::NotFound, "target.id"));
            }
            let page = reader
                .list(&context, host.project_id(), size, cursor)
                .await
                .map_err(|failure| read_failure(&publications, failure))?;
            let stamp = migra_host::clock::observe().map_err(|_| {
                publications.error(c::ErrorCode::Unavailable, "local.observation-clock")
            })?;
            return Ok(CommandData::TargetList(Box::new(Page {
                items: page.items,
                scope: ReadScope {
                    project_id: Nullable::Value(OpaqueId(host.project_id().as_str().into())),
                    target_ids: vec![],
                    complete_for_requested_scope: page.next_cursor.is_none(),
                    omitted: vec![],
                },
                next_cursor: page
                    .next_cursor
                    .map(Nullable::Value)
                    .unwrap_or(Nullable::Null),
                observed_at: w::domain::Timestamp(stamp.utc.as_str().into()),
                ordering: "catalog_key_ascending".into(),
                consistency: ReadConsistency::Snapshot {
                    revision: page.generation,
                },
            })));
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
        Ok(data) => {
            let diagnostics = match &data {
                CommandData::LockCheck(view) => view
                    .gate
                    .checks
                    .iter()
                    .flat_map(|check| check.diagnostics.iter().cloned())
                    .collect(),
                CommandData::Doctor(view) => view
                    .gate
                    .checks
                    .iter()
                    .flat_map(|check| check.diagnostics.iter().cloned())
                    .collect(),
                CommandData::PolicyShow(view) | CommandData::PolicyCheck(view) => view
                    .gate
                    .checks
                    .iter()
                    .flat_map(|check| check.diagnostics.iter().cloned())
                    .collect(),
                CommandData::SourceCheck(view) => {
                    gate_diagnostics(&view.gate, &view.normalized_manifest, &publications)
                }
                CommandData::Verify(view) => view
                    .observation_refs
                    .first()
                    .map_or_else(Vec::new, |observation| {
                        gate_diagnostics(&view.gate, observation, &publications)
                    }),
                CommandData::SquashExplain(view) => {
                    gate_diagnostics(&view.gate, &view.squash.manifest, &publications)
                }
                CommandData::TestRun(view) => view
                    .cases
                    .iter()
                    .flat_map(|case| {
                        gate_diagnostics(&case.assertion, &view.result_ref, &publications)
                    })
                    .collect(),
                CommandData::PlanCreate(view) => match view.as_ref() {
                    PlanCreateData::Set { children, .. } => {
                        crate::plan_set::diagnostics(children, &publications)
                    }
                    PlanCreateData::Single { .. } => vec![],
                },
                CommandData::Apply(_) | CommandData::RunResume(_)
                    if progress.effect == Some(EffectStatus::Unknown) =>
                {
                    publications.wire(
                        &publications.error(c::ErrorCode::Unavailable, "apply.original-outcome"),
                    )
                }
                CommandData::RunWait(view)
                | CommandData::Apply(view)
                | CommandData::RunResume(view) => match &view.run {
                    Nullable::Value(run) => publications.run_outcome(run.status),
                    Nullable::Null => vec![],
                },
                CommandData::RunCancel(view)
                    if matches!(&invocation.request, CommandInput::RunCancel(req) if req.body.wait)
                        && !view.confirmed_terminal =>
                {
                    publications.run_outcome(view.run.status)
                }
                _ => vec![],
            };
            (Some(data), diagnostics)
        }
        Err(error) => (None, publications.wire(&error)),
    };
    let reporting_failed = publications.failed.load(Ordering::Acquire);
    let diagnostics = if reporting_failed && diagnostics.is_empty() {
        publications.fallback_wire.clone()
    } else {
        diagnostics
    };
    let mut facts = progress.facts(mutation, data.is_some(), failure_fact, reporting_failed);
    if matches!(&invocation.request, CommandInput::Apply(request) if request.body.detach) {
        Progress::assess_acceptance(&mut facts, matches!(&data, Some(CommandData::Apply(_))));
    }
    if let Some(CommandData::Apply(value) | CommandData::RunResume(value)) = &data {
        if progress.effect == Some(EffectStatus::Unknown) {
            facts.completion = w::CompletionFact::Unknown;
        } else {
            facts.condition = ConditionStatus::Satisfied;
        }
        if let Nullable::Value(run) = &value.run
            && run.effect_status == EffectStatus::None
            && facts.effect != EffectStatus::Unknown
        {
            facts.required_effect = false;
        }
        if let Nullable::Value(run) = &value.run
            && run.status == RunStatus::Cancelled
        {
            assess_wait(&mut facts, run.status);
        }
    }
    if let Some(CommandData::RunReconcile(value)) = &data {
        facts.contract = CompletionContract::Query;
        facts.required_effect = false;
        facts.effect = EffectStatus::None;
        facts.effect_resolution = EffectResolution::NotApplicable;
        if let Nullable::Value(run) = &value.run {
            facts.queried_subject_effect = Some(run.effect_status);
        }
    }
    if let Some(CommandData::RunWait(value)) = &data
        && let Nullable::Value(run) = &value.run
    {
        assess_wait(&mut facts, run.status);
    }
    if matches!(
        &data,
        Some(CommandData::DocumentFormat(_) | CommandData::DocumentUpgrade(_))
    ) {
        facts.required_effect = false;
        facts.condition = ConditionStatus::Satisfied;
    }
    if let Some(CommandData::RunCancel(value)) = &data {
        if matches!(&invocation.request, CommandInput::RunCancel(req) if req.body.wait) {
            if value.confirmed_terminal {
                facts.contract = CompletionContract::Completion;
                facts.required_completion = true;
            } else {
                assess_wait(&mut facts, value.run.status);
            }
        } else if value.requested {
            facts.contract = CompletionContract::Acceptance;
            facts.completion = CompletionFact::AcceptedDurably;
        } else {
            facts.contract = CompletionContract::Query;
            facts.queried_subject_effect = Some(value.run.effect_status);
        }
        facts.required_effect = false;
    }
    if let CommandInput::PlanCreate(request) = &invocation.request {
        facts.required_condition = request.body.check;
        if let Some(CommandData::PlanCreate(view)) = &data
            && let PlanCreateData::Set { children, .. } = view.as_ref()
        {
            crate::plan_set::assess(children, &mut facts);
        }
        if let Some(CommandData::PlanCreate(view)) = &data
            && let PlanCreateData::Single { plan } = view.as_ref()
        {
            facts.condition = if request.body.check && plan.has_changes {
                facts.failures.push(w::TypedFailureFact {
                    basis: w::FailureBasis::UnsatisfiedCondition,
                    category: w::FailureCategory::Execution,
                    phase: Phase::Observation,
                    causal_rank: 0,
                    obligation: w::FailureObligation::Contract,
                });
                ConditionStatus::Unsatisfied
            } else {
                ConditionStatus::Satisfied
            };
        }
    }
    if matches!(invocation.request, CommandInput::LockCheck(_)) {
        facts.contract = w::CompletionContract::Gate;
        facts.required_condition = true;
        if let Some(CommandData::LockCheck(view)) = &data {
            facts.condition = crate::lock_command::condition(view);
            match facts.condition {
                ConditionStatus::Unsatisfied => {
                    facts.completion = w::CompletionFact::NotReached;
                    facts.failures.push(w::TypedFailureFact {
                        basis: w::FailureBasis::UnsatisfiedCondition,
                        category: w::FailureCategory::Execution,
                        phase: Phase::Observation,
                        causal_rank: 0,
                        obligation: w::FailureObligation::Contract,
                    });
                }
                ConditionStatus::Unknown => {
                    facts.completion = w::CompletionFact::Unknown;
                    facts.failures.push(w::TypedFailureFact {
                        basis: w::FailureBasis::UnknownCondition,
                        category: w::FailureCategory::Unknown,
                        phase: Phase::Observation,
                        causal_rank: 0,
                        obligation: w::FailureObligation::Contract,
                    });
                }
                _ => {}
            }
        }
    }
    if matches!(
        invocation.request,
        CommandInput::PolicyCheck(_)
            | CommandInput::Verify(_)
            | CommandInput::SourceCheck(_)
            | CommandInput::Doctor(_)
            | CommandInput::AdapterCheck(_)
            | CommandInput::TestRun(_)
            | CommandInput::SquashExplain(_)
    ) {
        facts.contract = CompletionContract::Gate;
        facts.required_condition = true;
        let condition = match &data {
            Some(CommandData::PolicyCheck(view)) => Some(crate::policy_command::condition(view)),
            Some(CommandData::Doctor(view)) => Some(crate::state_query::condition(
                view.gate.checks.iter().map(|check| check.status),
            )),
            Some(CommandData::Verify(view)) => Some(crate::state_query::condition(
                view.gate.checks.iter().map(|check| check.status),
            )),
            Some(CommandData::SquashExplain(view)) => Some(crate::state_query::condition(
                view.gate.checks.iter().map(|check| check.status),
            )),
            Some(CommandData::TestRun(view)) => Some(crate::state_query::condition(
                view.cases
                    .iter()
                    .flat_map(|case| case.assertion.checks.iter())
                    .map(|check| check.status),
            )),
            Some(CommandData::AdapterCheck(view)) => Some(crate::state_query::condition(
                view.checks.iter().map(|check| check.status),
            )),
            Some(CommandData::SourceCheck(view)) => Some(crate::state_query::condition(
                view.gate.checks.iter().map(|check| check.status),
            )),
            _ => None,
        };
        if let Some(condition) = condition {
            facts.condition = condition;
            match facts.condition {
                ConditionStatus::Unsatisfied | ConditionStatus::Unknown => {
                    let unknown = facts.condition == ConditionStatus::Unknown;
                    facts.completion = if unknown {
                        CompletionFact::Unknown
                    } else {
                        CompletionFact::NotReached
                    };
                    facts.failures.push(TypedFailureFact {
                        basis: if unknown {
                            FailureBasis::UnknownCondition
                        } else {
                            FailureBasis::UnsatisfiedCondition
                        },
                        category: if unknown {
                            FailureCategory::Unknown
                        } else {
                            FailureCategory::Execution
                        },
                        phase: Phase::Observation,
                        causal_rank: 0,
                        obligation: FailureObligation::Contract,
                    });
                }
                _ => {}
            }
        }
    }
    let messages = text::diagnostic_messages(&diagnostics);
    let profile = text::policy()
        .profile(invocation.request.declared_path())
        .expect("registered command has a text profile");
    use text::{Detail, Row};
    let list = |rows, has_next| vec![Detail::Rows { rows, has_next }];
    let mut consequences: Vec<Detail> = match &data {
        Some(CommandData::PlanShow(view)) => crate::plan_command::text_lines(view),
        Some(CommandData::LockCheck(view)) => crate::lock_command::text_lines(view)
            .into_iter()
            .map(Detail::from)
            .collect(),
        Some(CommandData::WorkerServe(view) | CommandData::WorkerShow(view)) => vec![
            Detail::exact("Runner", view.runner.0.clone()),
            Detail::Required(
                match view.state {
                    WorkerState::Declared => "Worker declared",
                    WorkerState::Ready => "Worker ready",
                    WorkerState::Serving => "Worker serving",
                    WorkerState::Stopped => "Worker stopped",
                    WorkerState::Unavailable => "Worker unavailable",
                    WorkerState::Unknown => "Worker state unknown",
                }
                .into(),
            ),
        ],
        Some(CommandData::PlanList(page)) => list(
            page.items
                .iter()
                .map(|plan| Row {
                    name: plan.id.0.clone(),
                    detail: format!(
                        "{} ({})",
                        plan.intent,
                        if plan.ready {
                            "ready when planned"
                        } else {
                            "blocked when planned"
                        }
                    ),
                })
                .collect(),
            matches!(page.next_cursor, Nullable::Value(_)),
        ),
        Some(CommandData::RunList(page)) => list(
            page.items
                .iter()
                .map(|run| Row {
                    name: run.id.0.clone(),
                    detail: crate::run_store::status_label(run.status).into(),
                })
                .collect(),
            matches!(page.next_cursor, Nullable::Value(_)),
        ),
        Some(CommandData::Status(page)) => {
            let rows = page
                .items
                .iter()
                .filter_map(|row| {
                    let BoundSelectionView::Database { selection } = &row.selection else {
                        return None;
                    };
                    let graph = match &selection.graph_id {
                        Nullable::Value(graph) => graph.0.as_str(),
                        Nullable::Null => "unknown",
                    };
                    let authority = match row.authority_state {
                        AuthorityState::Initialized => "Authority initialized",
                        AuthorityState::Uninitialized => "Authority uninitialized",
                        AuthorityState::Unavailable => "Authority unavailable",
                        AuthorityState::Unknown => "Authority unknown",
                    };
                    Some(Row {
                        name: format!(
                            "{} / {} / {graph}",
                            selection.target_ref.0, selection.scope_id.0
                        ),
                        detail: format!(
                            "{authority}. {} unresolved effects.",
                            row.unresolved_effects.len()
                        ),
                    })
                })
                .collect::<Vec<_>>();
            let unresolved = page
                .items
                .iter()
                .map(|row| row.unresolved_effects.len())
                .sum::<usize>();
            let mut details = Vec::new();
            if unresolved > 0 {
                details.push(Detail::Required(format!(
                    "{unresolved} unresolved effects in this result."
                )));
            }
            details.extend(list(rows, matches!(page.next_cursor, Nullable::Value(_))));
            details
        }
        Some(
            CommandData::Apply(view)
            | CommandData::RunShow(view)
            | CommandData::RunReconcile(view)
            | CommandData::RunResume(view)
            | CommandData::RunWait(view),
        ) => crate::run_store::text_lines(view),
        Some(CommandData::RunCancel(view)) => vec![
            Detail::exact("Run", view.run.id.0.clone()),
            Detail::Required(if view.confirmed_terminal {
                "Run is terminal.".into()
            } else {
                "Cancellation recorded. Original effect remains unresolved.".into()
            }),
        ],
        Some(CommandData::RunEvents(view)) => {
            let mut lines = view
                .events
                .iter()
                .map(|event| {
                    let state = match &event.payload {
                        RunEventPayload::StateEvent { status, .. } => {
                            crate::run_store::status_label(*status)
                        }
                        _ => "Run observation",
                    };
                    Detail::from(format!("{}  {state}", event.observed_at.0))
                })
                .collect::<Vec<_>>();
            if lines.is_empty() {
                lines.push("No further retained events.".into());
            }
            if !view.complete_for_requested_range {
                lines.push(Detail::Required(
                    "The requested event range is incomplete.".into(),
                ));
            }
            lines
        }
        Some(CommandData::PlanCreate(view)) => match view.as_ref() {
            PlanCreateData::Single { plan } => {
                let mut lines = crate::plan_command::summary_lines(plan);
                if progress.replayed {
                    lines.push("Original plan restored.".into());
                }
                lines
            }
            PlanCreateData::Set {
                set_ref, children, ..
            } => vec![
                Detail::Required(format!(
                    "{} of {} target plans available",
                    children
                        .iter()
                        .filter(|child| matches!(child.child, Nullable::Value(_)))
                        .count(),
                    children.len(),
                )),
                Detail::exact("Plan set", set_ref.digest.0.clone()),
            ],
        },
        Some(CommandData::AdapterList(page)) => list(
            page.items
                .iter()
                .map(|adapter| Row {
                    name: adapter.id.clone(),
                    detail: format!(
                        "{} ({})",
                        adapter.version.0,
                        if adapter.installed {
                            "available"
                        } else {
                            "unavailable"
                        }
                    ),
                })
                .collect(),
            matches!(page.next_cursor, Nullable::Value(_)),
        ),
        Some(CommandData::AdapterShow(view)) => {
            let mut lines = vec![
                adapter_line(view).into(),
                Detail::exact("Profile", view.runtime_profile.id.0.clone()),
            ];
            if let Some(adoption) = &view.adoption {
                lines.push(Detail::exact("Adoption", adoption.capabilities.join(", ")));
                let sources: Vec<_> = adoption
                    .history_sources
                    .iter()
                    .map(|source| format!("{}@{}", source.source_type, source.format_revision))
                    .collect();
                if !sources.is_empty() {
                    lines.push(Detail::exact("History", sources.join(", ")));
                }
            }
            lines
        }
        Some(CommandData::TestRun(view)) => {
            let rows: Vec<_> = view
                .cases
                .iter()
                .map(|case| {
                    let state = crate::state_query::condition(
                        case.assertion.checks.iter().map(|check| check.status),
                    );
                    Row {
                        name: case.id.clone(),
                        detail: match state {
                            ConditionStatus::Satisfied => "passed",
                            ConditionStatus::Unsatisfied => "failed",
                            _ => "not confirmed",
                        }
                        .into(),
                    }
                })
                .collect();
            let failed = rows.iter().filter(|row| row.detail == "failed").count();
            let unconfirmed = rows
                .iter()
                .filter(|row| row.detail == "not confirmed")
                .count();
            let mut details = vec![Detail::Required(format!(
                "{} passed, {failed} failed, {unconfirmed} not confirmed.",
                rows.len() - failed - unconfirmed
            ))];
            details.extend(list(rows, false));
            if view.fixture_retained {
                details.push(Detail::Required("Fixture retained for inspection.".into()));
            }
            details
        }
        Some(CommandData::TestList(view)) => list(
            view.cases
                .iter()
                .map(|case| Row {
                    name: case.id.clone(),
                    detail: case.description.clone(),
                })
                .collect(),
            false,
        ),
        Some(CommandData::DocumentUpgrade(view)) => match &view.output {
            Nullable::Value(file) => vec![Detail::exact("File", file.path.0.clone())],
            Nullable::Null => vec![],
        },
        Some(CommandData::TargetAuthorize(view)) => crate::authorize_command::summary(view),
        Some(CommandData::ReportCreate(view)) => {
            vec![Detail::exact("File", view.output.path.0.clone())]
        }
        Some(CommandData::ArtifactExport(file) | CommandData::PlanExport(file)) => {
            vec![Detail::exact("File", file.path.0.clone())]
        }
        Some(CommandData::ArtifactShow(view)) => vec![
            format!("Kind {}", view.r#ref.kind).into(),
            Detail::exact("Artifact", view.r#ref.digest.0.clone()),
        ],
        Some(CommandData::ArtifactList(page)) => list(
            page.items
                .iter()
                .map(|view| Row {
                    name: view.r#ref.digest.0.clone(),
                    detail: view.r#ref.kind.clone(),
                })
                .collect(),
            matches!(page.next_cursor, Nullable::Value(_)),
        ),
        Some(CommandData::SquashCreate(view) | CommandData::SquashShow(view)) => {
            let mut lines = vec![
                Detail::exact("Squash", view.id.0.clone()),
                format!(
                    "{} original migrations and {} entry routes",
                    view.originals.len(),
                    view.entries.len()
                )
                .into(),
            ];
            if let Nullable::Value(revision) = &view.catalog_revision {
                lines.push(Detail::exact("Catalog revision", revision.0.clone()));
            }
            lines
        }
        Some(CommandData::WorktreeList(view)) => list(
            view.worktrees
                .iter()
                .map(|worktree| Row {
                    name: worktree.path.0.clone(),
                    detail: worktree_state(worktree).into(),
                })
                .collect(),
            false,
        ),
        Some(CommandData::WorktreeLink(view) | CommandData::WorktreeUnlink(view)) => {
            match &view.resource {
                Nullable::Value(member) => vec![Detail::exact("Worktree", member.path.0.clone())],
                Nullable::Null => vec![],
            }
        }
        Some(
            CommandData::SourceCompose(view)
            | CommandData::SourceCheck(view)
            | CommandData::SourceShow(view),
        ) => {
            let mut lines = vec![
                format!("{} source fragments", view.fragments.len()).into(),
                Detail::exact("Source", view.normalized_manifest.digest.0.clone()),
            ];
            lines.extend(
                view.gate
                    .checks
                    .iter()
                    .filter(|check| check.status != ConditionStatus::Satisfied)
                    .map(|check| Detail::exact("Unconfirmed", check.subject_ref.clone())),
            );
            lines
        }
        Some(CommandData::ChangeBuild(value)) => {
            let mut lines = vec![Detail::exact("Graph", value.graph_id.0.clone())];
            if let Nullable::Value(candidate) = &value.candidate {
                lines.push(Detail::exact("Candidate", candidate.digest.0.clone()));
            }
            lines
        }
        Some(
            CommandData::ChangeNew(value)
            | CommandData::ChangeEdit(value)
            | CommandData::ChangeRebase(value),
        ) => match &value.resource {
            Nullable::Value(view) => {
                let mut lines = draft_lines(view, false);
                if value.replayed {
                    lines.push("Original draft result restored.".into());
                }
                lines
            }
            Nullable::Null => vec![],
        },
        Some(CommandData::ChangeShow(view)) => draft_lines(view, true),
        Some(CommandData::ChangeSplit(view)) => view
            .drafts
            .iter()
            .map(|draft| Detail::exact("Draft", draft.id.0.clone()))
            .collect(),
        Some(CommandData::ContextShow(view)) => {
            let mut lines = Vec::new();
            if let Some(env) = &view.selection.env {
                lines.push(Detail::exact("Environment", env.clone()));
            }
            for (label, value) in [
                ("Target", &view.selection.target),
                ("Scope", &view.selection.scope),
                ("Graph", &view.selection.graph),
                ("Binding", &view.selection.binding),
            ] {
                if let Some(value) = value {
                    lines.push(Detail::exact(label, value.0.clone()));
                }
            }
            if lines.is_empty() {
                lines.push("No saved selection for this worktree.".into());
            }
            lines
        }
        Some(CommandData::TargetList(page)) => list(
            page.items
                .iter()
                .map(|target| Row {
                    name: target.name.clone(),
                    detail: format!(
                        "{} with {} scopes",
                        target.adapter_id,
                        target.scope_refs.len()
                    ),
                })
                .collect(),
            matches!(page.next_cursor, Nullable::Value(_)),
        ),
        Some(CommandData::EnvList(page)) => list(
            page.items
                .iter()
                .map(|env| Row {
                    name: env.name.clone(),
                    detail: format!("{} bindings", env.bindings.len()),
                })
                .collect(),
            matches!(page.next_cursor, Nullable::Value(_)),
        ),
        Some(CommandData::WaiverList(page)) => list(
            page.items
                .iter()
                .map(|waiver| Row {
                    name: waiver.id.0.clone(),
                    detail: match waiver.status {
                        WaiverStatus::Requested => "requested",
                        WaiverStatus::Issued => "issued",
                        WaiverStatus::Revoked => "revoked",
                        WaiverStatus::Expired => "expired",
                    }
                    .into(),
                })
                .collect(),
            matches!(page.next_cursor, Nullable::Value(_)),
        ),
        _ => {
            let lines: Vec<String> = match &data {
                Some(CommandData::SquashRetire(view)) => match &view.resource {
                    Nullable::Value(squash)
                        if squash.lifecycle == migra_contracts::cli::SquashLifecycle::Published =>
                    {
                        squash
                            .retirement_eligible_at
                            .iter()
                            .map(|time| format!("Eligible to retire after {}", time.0))
                            .collect()
                    }
                    _ => vec![],
                },
                Some(CommandData::AdapterInstall(view)) => {
                    let mut lines = view.adapters.iter().map(adapter_line).collect::<Vec<_>>();
                    lines.push(format!(
                        "{} files materialized, {} reused",
                        view.materialized.len(),
                        view.reused.len()
                    ));
                    lines
                }
                Some(CommandData::AdapterCheck(view)) => view
                    .checks
                    .iter()
                    .map(|check| {
                        let status = match check.status {
                            ConditionStatus::Satisfied => "verified",
                            ConditionStatus::Unsatisfied => "needs attention",
                            ConditionStatus::Unknown | ConditionStatus::NotChecked => "unverified",
                        };
                        format!("{}  {status}", check.subject_ref)
                    })
                    .collect(),
                Some(CommandData::TestShow(view)) => std::iter::once(view.case.id.clone())
                    .chain(view.case.assertions.clone())
                    .collect(),
                Some(CommandData::Doctor(view)) => view
                    .gate
                    .checks
                    .iter()
                    .map(|check| {
                        let label = match check.status {
                            ConditionStatus::Satisfied => "ready",
                            ConditionStatus::Unsatisfied => "needs attention",
                            ConditionStatus::Unknown | ConditionStatus::NotChecked => "unknown",
                        };
                        format!("{}  {label}", check.code)
                    })
                    .collect(),
                Some(CommandData::PolicyCheck(view) | CommandData::PolicyShow(view)) => view
                    .gate
                    .checks
                    .iter()
                    .map(|check| {
                        let outcome = match check.status {
                            ConditionStatus::Satisfied => "satisfied",
                            ConditionStatus::Unsatisfied => "failed",
                            ConditionStatus::Unknown => "unknown",
                            ConditionStatus::NotChecked => "not checked",
                        };
                        format!("{}  {outcome}", check.code.replace('_', " "))
                    })
                    .collect(),
                Some(CommandData::DocumentFormat(view)) => vec![if progress.replayed {
                    "Original formatting result restored.".into()
                } else if view.changed {
                    "Formatting saved.".into()
                } else {
                    "Document is already formatted.".into()
                }],
                Some(CommandData::Inspect(view)) => vec![
                    format!("{} confirmed checks", view.gate.checked_layers.len()),
                    format!("{} unconfirmed checks", view.gate.unchecked_layers.len()),
                ],
                Some(CommandData::Capabilities(view)) => match &view.live {
                    Nullable::Value(live) => live
                        .checks
                        .iter()
                        .map(|check| {
                            let status = match check.status {
                                ConditionStatus::Satisfied => "Confirmed",
                                ConditionStatus::Unsatisfied => "Ineligible",
                                ConditionStatus::Unknown | ConditionStatus::NotChecked => {
                                    "Unconfirmed"
                                }
                            };
                            format!("{}  {status}", check.code.replace('_', " "))
                        })
                        .collect(),
                    Nullable::Null => vec![],
                },
                Some(CommandData::Diff(view)) => {
                    vec![format!("{} changed fields", view.changes.len())]
                }
                Some(CommandData::Verify(view)) => view
                    .gate
                    .checks
                    .iter()
                    .map(|check| {
                        let state = match check.status {
                            ConditionStatus::Satisfied => "satisfied",
                            ConditionStatus::Unsatisfied => "unsatisfied",
                            ConditionStatus::Unknown | ConditionStatus::NotChecked => "unknown",
                        };
                        format!("{}  {state}", check.code)
                    })
                    .collect(),
                Some(CommandData::LockUpdate(view)) => {
                    let mut lines = Vec::new();
                    if view.mutation.replayed {
                        lines.push("Original lock result restored.".into());
                    }
                    if let Nullable::Value(lock) = &view.mutation.resource
                        && let Nullable::Value(pin) = &lock.cli
                    {
                        lines.push(format!("Pinned CLI {}", pin.version.0));
                    }
                    lines
                }
                Some(CommandData::ChangeRemove(value)) if value.replayed => {
                    vec!["Original removal result restored.".into()]
                }
                Some(CommandData::TargetRegister(value)) => vec![if value.replayed {
                    "Original target registration restored.".into()
                } else {
                    "Connection and scopes saved.".into()
                }],
                Some(CommandData::TargetUpdate(value)) if value.replayed => {
                    vec!["Original target update restored.".into()]
                }
                Some(CommandData::TargetRemove(value)) if value.replayed => {
                    vec!["Original target removal restored.".into()]
                }
                Some(CommandData::ContextSet(value)) => vec![if value.replayed {
                    "Original worktree selection restored.".into()
                } else {
                    "Worktree selection saved.".into()
                }],
                Some(CommandData::ContextClear(value)) => vec![if value.replayed {
                    "Original context removal restored.".into()
                } else {
                    "Worktree selection cleared.".into()
                }],
                Some(CommandData::TargetShow(view)) => vec![
                    view.name.clone(),
                    format!("{} · {} scopes", view.adapter_id, view.scope_refs.len()),
                ],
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
                _ => vec![],
            };
            lines.into_iter().map(Detail::from).collect()
        }
    };
    let outcome = migra_app::UseCaseResult::assess(&engine, facts, data, diagnostics, vec![])
        .expect("environment command responsibility facts");
    let assessed = outcome.assessment();
    let data = outcome.data();
    let action = match (assessed.outcome, assessed.effect_status, data) {
        (CommandOutcome::Accepted, _, _)
        | (_, EffectStatus::Partial | EffectStatus::Unknown, _) => {
            match assessed.effect_status {
                EffectStatus::Unknown => consequences.push(Detail::Required(
                    "The original effect is unresolved. Check its result before issuing another operation.".into(),
                )),
                EffectStatus::Partial => consequences.push(Detail::Required(
                    "Some effects were recorded. Check the original result before issuing another operation.".into(),
                )),
                _ => {}
            }
            let run = match data {
                Some(
                    CommandData::Apply(view)
                    | CommandData::RunShow(view)
                    | CommandData::RunWait(view)
                    | CommandData::RunResume(view)
                    | CommandData::RunReconcile(view),
                ) => match &view.run {
                    Nullable::Value(run) => Some(&run.id),
                    Nullable::Null => None,
                },
                Some(CommandData::RunCancel(view)) => Some(&view.run.id),
                _ => None,
            };
            if let Some(id) = run {
                Some(crate::views::advice(
                    &invocation.options,
                    &["run", "show"],
                    &id.0,
                    "Read the original run before applying again.",
                ))
            } else if let Some(id) = invocation.request.header().request_id {
                Some(crate::views::advice(
                    &invocation.options,
                    &["request", "show"],
                    &id.0,
                    "Read the original request before submitting another operation.",
                ))
            } else {
                None
            }
        }
        (CommandOutcome::Succeeded, _, Some(CommandData::PlanCreate(plan))) => {
            match plan.as_ref() {
                PlanCreateData::Single { plan } => Some(crate::views::advice(
                    &invocation.options,
                    &["plan", "show"],
                    &plan.id.0,
                    "Review the saved plan and target before applying it.",
                )),
                PlanCreateData::Set { .. } => None,
            }
        }
        (CommandOutcome::Succeeded, _, Some(CommandData::ChangeNew(value))) if matches!(&value.resource, Nullable::Value(view) if matches!(view.source, SourceInput::File { .. })) => {
            Some(text::Action {
                message: "Edit the TOML file listed under Source.".into(),
                argv: vec![],
                original_reference: None,
            })
        }
        _ => None,
    };
    let transcript = text::summary(
        &text::Summary {
            profile,
            status: text::status(assessed.outcome, assessed.effect_status),
            headline: if assessed.effect_status == EffectStatus::Unknown {
                "Original effect unknown"
            } else if assessed.effect_status == EffectStatus::Partial {
                "Operation partially completed"
            } else if assessed.outcome == CommandOutcome::Accepted {
                "Operation accepted"
            } else if assessed.condition_status == ConditionStatus::Unknown {
                "Required condition could not be confirmed"
            } else if assessed.condition_status == ConditionStatus::Unsatisfied {
                "Required condition failed"
            } else if assessed.outcome == CommandOutcome::Incomplete {
                "Operation incomplete"
            } else if let Some(data) = data {
                match data {
                    CommandData::EnvCreate(_) => "Environment created",
                    CommandData::EnvUpdate(_) => "Environment saved",
                    CommandData::EnvRemove(_) => "Environment removed",
                    CommandData::EnvShow(_) => "Environment",
                    CommandData::TargetShow(_) => "Target",
                    CommandData::TargetList(_) => "Targets",
                    CommandData::TargetRegister(_) => "Target registered",
                    CommandData::TargetUpdate(_) => "Target updated",
                    CommandData::TargetRemove(_) => "Target removed",
                    CommandData::TargetAuthorize(_) => "Target authorized",
                    CommandData::AdapterList(_) => "Locked adapters",
                    CommandData::AdapterShow(_) => "Adapter",
                    CommandData::AdapterCheck(_) => "Adapter check",
                    CommandData::AdapterInstall(_) => "Adapter package available",
                    CommandData::EnvBind(_) => "Environment binding saved",
                    CommandData::EnvUnbind(_) => "Environment binding removed",
                    CommandData::ContextShow(_) => "Worktree context",
                    CommandData::ContextSet(_) => "Worktree selection saved",
                    CommandData::ContextClear(_) => "Worktree selection cleared",
                    CommandData::ChangeNew(_) => "Draft created",
                    CommandData::ChangeEdit(_) => "Draft saved",
                    CommandData::ChangeRebase(_) => "Draft base updated",
                    CommandData::ChangeSplit(_) => "Draft split",
                    CommandData::ChangeShow(_) => "Draft",
                    CommandData::ChangeRemove(_) => "Draft removed",
                    CommandData::ChangeBuild(value) if value.replayed => "Original build restored",
                    CommandData::ChangeBuild(_) => "Candidate built",
                    CommandData::LockCheck(_) => "Project lock",
                    CommandData::Doctor(_) => "Project diagnostics",
                    CommandData::TestRun(_) => "Test run",
                    CommandData::TestList(_) => "Test scenarios",
                    CommandData::TestShow(_) => "Test scenario",
                    CommandData::LockUpdate(_) => "Worktree lock saved",
                    CommandData::DocumentFormat(_) => "Document formatted",
                    CommandData::DocumentUpgrade(_) => "Document proposal saved",
                    CommandData::PlanCreate(value)
                        if matches!(value.as_ref(), PlanCreateData::Set { .. }) =>
                    {
                        "Plan set"
                    }
                    CommandData::PlanCreate(_) => "Plan created",
                    CommandData::PlanShow(_) => "Plan",
                    CommandData::PlanList(_) => "Fixed plans",
                    CommandData::PlanExport(_) => "Fixed plan archive saved",
                    CommandData::RunList(_) => "Migration runs",
                    CommandData::Status(value)
                        if matches!(value.consistency, ReadConsistency::Live { .. }) =>
                    {
                        "Current migration status"
                    }
                    CommandData::Status(_) => "Known migration histories",
                    CommandData::WorkerServe(_) | CommandData::WorkerShow(_) => "Worker",
                    CommandData::PolicyShow(_) => "Policy",
                    CommandData::PolicyCheck(_) => "Plan policy",
                    CommandData::WaiverRequest(_) => "Waiver requested",
                    CommandData::WaiverIssue(_) => "Waiver issued",
                    CommandData::WaiverRevoke(_) => "Waiver revoked",
                    CommandData::WaiverShow(_) => "Waiver",
                    CommandData::WaiverList(_) => "Waivers",
                    CommandData::ReportCreate(_) => "Report saved",
                    CommandData::ArtifactShow(_) => "Artifact",
                    CommandData::ArtifactList(_) => "Project artifacts",
                    CommandData::ArtifactExport(_) => "Artifact archive saved",
                    CommandData::ArtifactImport(_) => "Artifact archive imported",
                    CommandData::ArtifactPublish(_) => "Artifact reference saved",
                    CommandData::SquashCreate(_) => "Squash prepared",
                    CommandData::SquashShow(_) => "Squash",
                    CommandData::SquashCheck(_) => "Squash lineage verified",
                    CommandData::SquashPublish(_) => "Squash published",
                    CommandData::SquashRetire(view) if matches!(&view.resource, Nullable::Value(squash) if squash.lifecycle == migra_contracts::cli::SquashLifecycle::Published) => {
                        "Squash retirement scheduled"
                    }
                    CommandData::SquashRetire(_) => "Squash retired",
                    CommandData::SquashExplain(_) => "Squash entry route",
                    CommandData::SquashRestoreSource(_) => "Squash originals recovered",
                    CommandData::Inspect(_) => "Target observation",
                    CommandData::Capabilities(_) => "Target capabilities",
                    CommandData::Diff(_) => "State comparison",
                    CommandData::WorktreeList(_) => "Worktrees",
                    CommandData::WorktreeLink(_) => "Worktree linked",
                    CommandData::WorktreeUnlink(_) => "Worktree unlinked",
                    CommandData::SourceCompose(_) => "Source composition",
                    CommandData::SourceCheck(_) => "Source check",
                    CommandData::SourceShow(_) => "Source snapshot",
                    CommandData::Verify(_) => "Target verification",
                    CommandData::Apply(_) if assessed.outcome == CommandOutcome::Succeeded => {
                        "Migration completed"
                    }
                    CommandData::Apply(_) => "Migration failed",
                    CommandData::RunShow(_)
                    | CommandData::RunWait(_)
                    | CommandData::RunResume(_)
                    | CommandData::RunReconcile(_)
                    | CommandData::RunCancel(_) => "Run status",
                    CommandData::RunEvents(_) => "Run events",
                    CommandData::EnvList(_) => "Environments",
                    _ => "Project status",
                }
            } else if failure == Some(c::ErrorCode::NotFound) {
                "Requested record not found"
            } else if mutation {
                "Project change incomplete"
            } else {
                "Project query unavailable"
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
            result_receipt: None,
        },
        pipeline::Presentation {
            invocation_id,
            context: presentation,
        },
        &engine,
    )
    .map_err(RuntimeFailure::Reporting)
}

fn worktree_state(view: &WorktreeView) -> &'static str {
    if view.primary {
        "primary"
    } else if view.linked {
        "linked"
    } else {
        "unlinked"
    }
}

fn gate_diagnostics(
    gate: &GateResult,
    reference: &w::ArtifactRef,
    publications: &Publications,
) -> Vec<w::CommandDiagnostic> {
    gate.checks
        .iter()
        .filter(|check| check.status != ConditionStatus::Satisfied)
        .take(16)
        .flat_map(|check| {
            match crate::environment_outcome::condition_diagnostic(
                check,
                reference,
                w::MissingFactKind::RequiredPredicate,
                publications,
            ) {
                Ok(diagnostic) => vec![diagnostic],
                Err(error) => publications.wire(&error),
            }
        })
        .collect()
}

fn assess_wait(facts: &mut TypedFailureFacts, status: RunStatus) {
    facts.contract = CompletionContract::Wait;
    facts.required_completion = true;
    facts.completion = match status {
        RunStatus::Succeeded => CompletionFact::Met,
        RunStatus::Failed | RunStatus::Cancelled => {
            facts.failures.push(TypedFailureFact {
                basis: FailureBasis::ConfirmedExecutionFailure,
                category: FailureCategory::Execution,
                phase: Phase::Observation,
                causal_rank: 0,
                obligation: FailureObligation::Contract,
            });
            CompletionFact::NotReached
        }
        RunStatus::Unknown | RunStatus::CancelRequested => CompletionFact::Unknown,
        _ => CompletionFact::WaitExpired,
    };
}

fn adapter_line(view: &AdapterView) -> String {
    let status = if view.installed {
        "available"
    } else {
        "unavailable"
    };
    format!("{} {}  {status}", view.id, view.version.0)
}

fn draft_lines(view: &DraftView, detailed: bool) -> Vec<text::Detail> {
    use text::Detail;
    let mut lines = vec![view.name.clone().into()];
    if let SourceInput::File { source_file } = &view.source {
        lines.push(Detail::exact("Source", source_file.0.clone()));
    }
    lines.push(Detail::exact("Draft", view.id.0.clone()));
    if detailed {
        if let Some(base) = &view.base_candidate {
            lines.push(Detail::exact("Base", base.digest.0.clone()));
        }
        lines.push(Detail::exact("Revision", view.revision.0.clone()));
    }
    lines
}
pub(crate) fn read_failure(
    publications: &Publications,
    failure: EnvironmentReadFailure,
) -> PortError {
    match failure {
        EnvironmentReadFailure::Port(error) => error,
        EnvironmentReadFailure::InvalidSelector => {
            publications.error(c::ErrorCode::InvalidInput, "project.selector")
        }
        EnvironmentReadFailure::UnsupportedObservation => {
            publications.error(c::ErrorCode::Unsupported, "target.identity-observation")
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
    crate::local_project_session::code(failure)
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
