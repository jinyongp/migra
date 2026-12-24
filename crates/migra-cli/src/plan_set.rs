//! Ordered planning with a frozen target document and one durable attempt per child.
use crate::{
    build_artifacts as objects, build_command, environment_outcome::Progress,
    initialization_command::Publications, local_project::LocalProjectOwner, plan_command,
    plan_publication,
};
use migra_app::{
    foundation::{CallContext, PortError, UseCaseContext},
    project_requests::ProjectRequestCodec,
    storage::{ProjectRecordRead, ProjectRecordWrite},
};
use migra_contracts::{
    self as w, ArtifactRef, EffectStatus, Nullable, OpaqueId,
    cli::{
        AlwaysFalse, PlanCreateData, PlanCreateInput, PlanIntentInput, PlanSelectionInput,
        PlanSetEntry, PlanShowData, SelectionInput,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d,
    plan_collection::{PlannedTargetInput, SetSlot},
    registry::BuiltinRegistry,
    storage::{ProjectRecord, ProjectRecordKey, ResourceSubject},
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_store::management::LocalManagementStore;
use std::collections::BTreeSet;

fn key(area: &str, id: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!("migra.plan_set.{area}.{}", id.0),
    }
}

pub(crate) fn writer_address(
    stores: &LocalManagementStore,
    request_id: &str,
    publications: &Publications,
) -> Result<w::Digest, PortError> {
    w::codec::canonical_json(
        "migra/plan-request-writer/1/jcs-rfc8785-v1",
        &serde_json::json!({"project": stores.project_id().as_str(), "request": request_id}),
    )
    .map(|address| address.digest)
    .map_err(|_| invalid(publications))
}

pub(crate) async fn create<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    input: &PlanCreateInput,
    request_id: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<PlanCreateData, PortError>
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
    let call = &context.call;
    let id = request_id
        .get_or_insert_with(|| OpaqueId(format!("plan-set:{}", call.correlation_id.as_str())))
        .clone();
    let id_core = w::raw_core::identity(&id).map_err(|_| invalid(publications))?;
    crate::environment_mutation::link(publications, &id_core, None, None);
    let origin = w::codec::canonical_json("migra/plan-set-operation/1/jcs-rfc8785-v1", &serde_json::json!({"project":stores.project_id().as_str(),"worktree":host.roots().worktree_id().as_str(),"request":id})).map_err(|_| invalid(publications))?;
    let operation = StandardScalars
        .identity(format!("plan-set:{}", &origin.digest.0[7..]))
        .map_err(|_| invalid(publications))?;
    let writer = writer_address(stores, &id.0, publications)?;
    let _guard = host
        .roots()
        .state()
        .acquire_resource_writer(&writer.0[7..], &crate::local_initialization::native(call))
        .map_err(|error| {
            publications.error(crate::local_errors::native(&error.code), "plan.set-writer")
        })?;
    let meaning = w::codec::canonical_json(
        plan_publication::MEANING,
        &serde_json::json!({
            "command": "plan_create", "project_id": stores.project_id().as_str(),
            "worktree_id": host.roots().worktree_id().as_str(), "body": input,
        }),
    )
    .map_err(|_| invalid(publications))?
    .digest;
    if stores
        .projects
        .lookup_request(stores.project_id().clone(), id_core, call.clone())
        .await?
        .is_some()
    {
        return Err(publications.error(ErrorCode::Conflict, "plan.request-identity"));
    }
    if let Some((
        _,
        SetSlot::Result {
            request_id,
            meaning: recorded,
            index,
            view,
        },
    )) = read(registry, stores, &key("result", &id), call, publications).await?
    {
        if request_id != id || recorded != meaning {
            return Err(publications.error(ErrorCode::Conflict, "plan.request-meaning"));
        }
        progress.replayed = true;
        progress.completed = true;
        progress.effect = Some(EffectStatus::None);
        return restore_data(
            registry,
            stores,
            index,
            PlanSetRequest {
                request_id: &id,
                meaning: &meaning,
            },
            &view,
            call,
            publications,
        )
        .await;
    }
    let intent_key = key("intent", &id);
    let (parent, entries) = match read(registry, stores, &intent_key, call, publications).await? {
        Some((
            row,
            SetSlot::Frozen {
                request_id,
                meaning: original,
                entries,
                ..
            },
        )) if request_id == id && original == meaning => (row.payload, entries),
        Some(_) => return Err(publications.error(ErrorCode::Conflict, "plan.request-meaning")),
        None => {
            let errors = publications.clone();
            use migra_store::initialization::supersession::InitializationRequestObservation as Init;
            match host
                .initialization_request(
                    &w::raw_core::identity(&id).map_err(|_| invalid(publications))?,
                    move |authority, call| errors.store(authority, call),
                )
                .await
                .map_err(|error| crate::local_project_session::failure(publications, error))?
            {
                Init::NotRecorded => {}
                Init::Recorded { .. } => {
                    return Err(publications.error(ErrorCode::Conflict, "plan.request-identity"));
                }
                Init::Unresolved { .. } => {
                    return Err(publications.error(ErrorCode::Unavailable, "plan.request-history"));
                }
            }
            let mut entries = targets(input, &id, publications)?;
            for entry in &mut entries {
                let PlanSelectionInput::Scalar { selection } = &entry.input.selection else {
                    return Err(invalid(publications));
                };
                entry.history =
                    expected_history(registry, stores, context, host, selection, publications)
                        .await
                        .ok();
            }
            let duplicates = entries
                .iter()
                .map(|entry| {
                    entry.history.as_ref().is_some_and(|key| {
                        entries
                            .iter()
                            .filter(|other| other.history.as_ref() == Some(key))
                            .count()
                            > 1
                    })
                })
                .collect::<Vec<_>>();
            for (entry, duplicate) in entries.iter_mut().zip(duplicates) {
                entry.duplicate_history = duplicate;
            }
            let row = put(
                registry,
                stores,
                &operation,
                PlanSetWrite {
                    key: intent_key,
                    slot: &SetSlot::Frozen {
                        request_id: id.clone(),
                        meaning: meaning.clone(),
                        entries: entries.clone(),
                    },
                    expected: c::ExpectedRevision::Absent,
                    refs: vec![],
                },
                progress.reporting(call, publications),
            )
            .await?;
            (row.payload, entries)
        }
    };
    let mut children = Vec::with_capacity(entries.len());
    let mut outcomes = Vec::with_capacity(entries.len());
    let mut dependencies = vec![parent.clone()];
    for entry in entries {
        let PlanSelectionInput::Scalar { selection } = &entry.input.selection else {
            return Err(invalid(publications));
        };
        let key = key("child", &entry.request_id);
        let step = objects::address(&operation, "child", &entry.request_id.0);
        let existing = read(registry, stores, &key, call, publications).await?;
        if let Some((
            row,
            SetSlot::ChildSettled {
                request_id,
                outcome,
                view,
            },
        )) = &existing
        {
            if request_id != &entry.request_id {
                return Err(invalid(publications));
            }
            outcomes.push(serde_json::from_str(outcome).map_err(|_| invalid(publications))?);
            children.push(serde_json::from_str(view).map_err(|_| invalid(publications))?);
            dependencies.push(row.payload.clone());
            continue;
        }
        let (started, fresh) = match existing {
            Some((
                row,
                SetSlot::ChildStarted {
                    request_id,
                    parent: recorded,
                },
            )) if request_id == entry.request_id && recorded == parent => (row, false),
            Some(_) => return Err(invalid(publications)),
            None => (
                put(
                    registry,
                    stores,
                    &step,
                    PlanSetWrite {
                        key: key.clone(),
                        slot: &SetSlot::ChildStarted {
                            request_id: entry.request_id.clone(),
                            parent: parent.clone(),
                        },
                        expected: c::ExpectedRevision::Absent,
                        refs: vec![parent.clone()],
                    },
                    progress.reporting(call, publications),
                )
                .await?,
                true,
            ),
        };
        let mut child_progress = Progress::default();
        let mut child_diagnostics = publications.clone();
        let result = if entry.duplicate_history {
            Err(child_diagnostics.error(ErrorCode::Conflict, "plan.duplicate-history"))
        } else if fresh {
            let mut child_id = Some(entry.request_id.clone());
            plan_command::create_with_history(
                command_project,
                &entry.input,
                Some(entry.history.as_ref()),
                &mut child_id,
                &mut child_diagnostics,
                &mut child_progress,
            )
            .await
        } else {
            match stores
                .projects
                .lookup_request(
                    stores.project_id().clone(),
                    w::raw_core::identity(&entry.request_id).map_err(|_| invalid(publications))?,
                    call.clone(),
                )
                .await?
            {
                Some(record) => {
                    plan_publication::recover(registry, stores, &record, call, &child_diagnostics)
                        .await
                }
                None => {
                    child_progress.effect = Some(EffectStatus::Unknown);
                    Err(child_diagnostics.error(ErrorCode::Unavailable, "plan.original-child"))
                }
            }
        };
        let selection_wire = scalar(selection, publications)?;
        let (outcome, view, refs) = match result {
            Ok(PlanCreateData::Single { plan }) => {
                let retained = child_receipt(stores, &entry.request_id, call, publications).await?;
                let mut refs = vec![retained.receipt.clone(), retained.plan.clone()];
                refs.dedup();
                let exit_code = if input.check && plan.has_changes {
                    5
                } else {
                    0
                };
                (
                    d::PlanChildOutcome::Planned {
                        selection: selection_wire,
                        receipt: Box::new(retained),
                    },
                    PlanSetEntry {
                        input_id: entry.input_id,
                        selection: selection.clone(),
                        child: Nullable::Value(plan),
                        exit_code,
                        diagnostics: vec![],
                    },
                    refs,
                )
            }
            Ok(_) => return Err(invalid(publications)),
            Err(error) => {
                let unknown = !fresh && !entry.duplicate_history
                    || child_progress.effect == Some(EffectStatus::Unknown)
                    || error.retry == c::Retry::ReconcileFirst;
                let outcome = if unknown {
                    d::PlanChildOutcome::Unknown { selection: selection_wire, request_id: entry.request_id.clone(),
                    meaning_digest: w::codec::canonical_json(plan_publication::MEANING, &serde_json::json!({"command":"plan_create", "project_id":stores.project_id().as_str(), "worktree_id":host.roots().worktree_id().as_str(), "body":entry.input})).map_err(|_| invalid(publications))?.digest,
                    evidence: vec![], reconcile: started.payload.clone() }
                } else {
                    d::PlanChildOutcome::Rejected {
                        selection: selection_wire,
                        error: migra_app::project_requests::retain_port_error(&error, vec![]),
                    }
                };
                (
                    outcome,
                    PlanSetEntry {
                        input_id: entry.input_id,
                        selection: selection.clone(),
                        child: Nullable::Null,
                        exit_code: if unknown { 6 } else { error_exit(error.code) },
                        diagnostics: child_diagnostics.wire(&error),
                    },
                    vec![started.payload.clone()],
                )
            }
        };
        let record = SetSlot::ChildSettled {
            request_id: entry.request_id,
            outcome: serde_json::to_string(&outcome).map_err(|_| invalid(publications))?,
            view: serde_json::to_string(&view).map_err(|_| invalid(publications))?,
        };
        let row = put(
            registry,
            stores,
            &step,
            PlanSetWrite {
                key,
                slot: &record,
                expected: c::ExpectedRevision::Exact {
                    revision: w::raw_core::revision(&started.revision)
                        .map_err(|_| invalid(publications))?,
                },
                refs,
            },
            progress.reporting(call, publications),
        )
        .await?;
        dependencies.push(row.payload);
        outcomes.push(outcome);
        children.push(view);
    }
    let index = objects::freeze(
        registry,
        "migra.plan_set",
        serde_json::to_value(d::PlanSetIndex {
            kind: d::PlanSetKind::MigraPlanSet,
            format_version: 1,
            request_id: id.clone(),
            meaning_digest: meaning.clone(),
            children: outcomes,
        })
        .map_err(|_| invalid(publications))?,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        &operation,
        &index,
        call,
        publications,
        progress,
    )
    .await?;
    dependencies.push(index.artifact().clone());
    let view = serde_json::to_string(&children).map_err(|_| invalid(publications))?;
    let result = SetSlot::Result {
        request_id: id.clone(),
        meaning,
        index: index.artifact().clone(),
        view: view.clone(),
    };
    let lookup = key("index", &OpaqueId(index.artifact().digest.0.clone()));
    if read(registry, stores, &lookup, call, publications)
        .await?
        .is_none()
    {
        put(
            registry,
            stores,
            &operation,
            PlanSetWrite {
                key: lookup,
                slot: &result,
                expected: c::ExpectedRevision::Absent,
                refs: dependencies.clone(),
            },
            progress.reporting(call, publications),
        )
        .await?;
    }
    put(
        registry,
        stores,
        &operation,
        PlanSetWrite {
            key: key("result", &id),
            slot: &result,
            expected: c::ExpectedRevision::Absent,
            refs: dependencies,
        },
        progress.reporting(call, publications),
    )
    .await?;
    progress.completed = true;
    progress.effect = Some(EffectStatus::Complete);
    set_data(index.artifact().clone(), &view, publications)
}

pub(crate) async fn show<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    id: &OpaqueId,
    publications: &Publications,
) -> Result<Option<PlanShowData>, PortError> {
    let Some((
        _,
        SetSlot::Result {
            index,
            view,
            request_id,
            meaning,
        },
    )) = read(registry, stores, &key("index", id), call, publications).await?
    else {
        return Ok(None);
    };
    if index.digest.0 != id.0 {
        return Err(invalid(publications));
    }
    let PlanCreateData::Set { children, .. } = restore_data(
        registry,
        stores,
        index,
        PlanSetRequest {
            request_id: &request_id,
            meaning: &meaning,
        },
        &view,
        call,
        publications,
    )
    .await?
    else {
        return Err(invalid(publications));
    };
    Ok(Some(PlanShowData {
        summary: Nullable::Null,
        core: Nullable::Null,
        execution_manifest: Nullable::Null,
        set: Nullable::Value(children),
        adoption: None,
        external_history: None,
        external_file: None,
        sql_files: None,
    }))
}

pub(crate) async fn reserves<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    id: &OpaqueId,
    publications: &Publications,
) -> Result<bool, PortError> {
    Ok(
        read(registry, stores, &key("intent", id), call, publications)
            .await?
            .is_some(),
    )
}

struct PlanSetRequest<'a> {
    pub request_id: &'a OpaqueId,
    pub meaning: &'a w::Digest,
}

async fn restore_data<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    index: ArtifactRef,
    request: PlanSetRequest<'_>,
    view: &str,
    call: &CallContext,
    publications: &Publications,
) -> Result<PlanCreateData, PortError> {
    let PlanSetRequest {
        request_id,
        meaning,
    } = request;
    let ArtifactDocument::PlanSet(frozen) =
        objects::document(stores, registry, &index, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    let data = set_data(index, view, publications)?;
    let PlanCreateData::Set { children, .. } = &data else {
        return Err(invalid(publications));
    };
    if &frozen.request_id != request_id
        || &frozen.meaning_digest != meaning
        || frozen.children.len() != children.len()
    {
        return Err(invalid(publications));
    }
    for (original, entry) in frozen.children.iter().zip(children) {
        let (selection, matches) = match original {
            d::PlanChildOutcome::Planned { selection, receipt } => (
                selection,
                matches!(&entry.child, Nullable::Value(summary) if summary.r#ref == receipt.plan)
                    && matches!(entry.exit_code, 0 | 5),
            ),
            d::PlanChildOutcome::Rejected { selection, .. } => (
                selection,
                matches!(&entry.child, Nullable::Null) && matches!(entry.exit_code, 1..=4 | 8),
            ),
            d::PlanChildOutcome::Unknown { selection, .. } => (
                selection,
                matches!(&entry.child, Nullable::Null) && entry.exit_code == 6,
            ),
        };
        if !matches || *selection != scalar(&entry.selection, publications)? {
            return Err(invalid(publications));
        }
    }
    Ok(data)
}

fn set_data(
    index: ArtifactRef,
    view: &str,
    publications: &Publications,
) -> Result<PlanCreateData, PortError> {
    Ok(PlanCreateData::Set {
        set_ref: index,
        children: serde_json::from_str(view).map_err(|_| invalid(publications))?,
        directly_applicable: AlwaysFalse(false),
    })
}

fn targets(
    input: &PlanCreateInput,
    request_id: &OpaqueId,
    publications: &Publications,
) -> Result<Vec<PlannedTargetInput>, PortError> {
    let malformed = || publications.error(ErrorCode::InvalidInput, "plan.targets");
    let PlanSelectionInput::Targets { targets } = &input.selection else {
        return Err(malformed());
    };
    if targets.is_empty() || targets.len() > 32 {
        return Err(malformed());
    }
    let common_goal = match &input.intent {
        PlanIntentInput::Forward { to } | PlanIntentInput::Down { to } => to.is_some(),
        _ => return Err(malformed()),
    };
    if common_goal && targets.iter().any(|target| target.to.is_some()) {
        return Err(malformed());
    }
    let mut seen = BTreeSet::new();
    let mut bindings = BTreeSet::new();
    let mut entries = Vec::with_capacity(targets.len());
    for target in targets {
        if !seen.insert(&target.id)
            || !bindings.insert((&target.target.0, &target.scope.0, &target.graph.0))
            || input.values.is_some() && target.values.is_some()
        {
            return Err(malformed());
        }
        let token = w::codec::canonical_json(
            "migra/plan-set-child/1/jcs-rfc8785-v1",
            &serde_json::json!({"parent":request_id,"input_id":target.id}),
        )
        .map_err(|_| malformed())?;
        let intent = match &input.intent {
            PlanIntentInput::Forward { to } if to.is_none() || target.to.is_none() => {
                PlanIntentInput::Forward {
                    to: target.to.clone().or_else(|| to.clone()),
                }
            }
            PlanIntentInput::Down { to } if to.is_none() || target.to.is_none() => {
                PlanIntentInput::Down {
                    to: target.to.clone().or_else(|| to.clone()),
                }
            }
            _ => return Err(malformed()),
        };
        entries.push(PlannedTargetInput {
            input_id: target.id.clone(),
            request_id: OpaqueId(format!("plan-child:{}", &token.digest.0[7..])),
            history: None,
            duplicate_history: false,
            input: PlanCreateInput {
                intent,
                check: false,
                selection: PlanSelectionInput::Scalar {
                    selection: SelectionInput {
                        env: target.env.clone(),
                        target: Some(target.target.clone()),
                        scope: Some(target.scope.clone()),
                        graph: Some(target.graph.clone()),
                        binding: target.binding.clone(),
                    },
                },
                values: target.values.clone().or_else(|| input.values.clone()),
            },
        });
    }
    Ok(entries)
}

async fn expected_history<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    host: &LocalProjectOwner<S, P>,
    selection: &SelectionInput,
    publications: &Publications,
) -> Result<w::HistoryKey, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    use migra_contracts::execution::{AuthorityPresence, ObservedTargetIdentity};
    use migra_host::connection_policy::RegisteredConnectionPolicy;
    let selected = crate::plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        selection,
        publications,
    )
    .await?
    .selected;
    let policy = RegisteredConnectionPolicy::load(
        host.roots().state().clone(),
        stores.project_id(),
        &w::raw_core::identity(&selected.target).map_err(|_| invalid(publications))?,
        &w::raw_core::identity(&selected.scope).map_err(|_| invalid(publications))?,
        &context.call,
    )
    .map_err(|error| publications.error(error, "plan.set-target-policy"))?;
    let Some(ObservedTargetIdentity::Database {
        physical_target_id,
        target_incarnation: Some(target_incarnation),
        authority_presence: AuthorityPresence::Present,
    }) = &policy.document().target.expected_identity
    else {
        return Err(publications.error(ErrorCode::Unavailable, "plan.set-history"));
    };
    Ok(w::HistoryKey {
        physical_target_id: physical_target_id.clone(),
        target_incarnation: target_incarnation.clone(),
        project_id: OpaqueId(stores.project_id().as_str().into()),
        scope_id: selected.scope,
        graph_id: selected.graph,
    })
}

fn scalar(
    selection: &SelectionInput,
    publications: &Publications,
) -> Result<d::ScalarTargetSelection, PortError> {
    Ok(d::ScalarTargetSelection {
        registered_target_id: selection
            .target
            .clone()
            .ok_or_else(|| invalid(publications))?,
        scope_id: selection
            .scope
            .clone()
            .ok_or_else(|| invalid(publications))?,
        graph_id: selection
            .graph
            .clone()
            .ok_or_else(|| invalid(publications))?,
        environment: selection.env.clone().map(d::Name),
        binding_id: selection.binding.clone(),
    })
}

async fn child_receipt(
    stores: &LocalManagementStore,
    id: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<d::PlanReceipt, PortError> {
    let error = || invalid(publications);
    let original = stores
        .projects
        .lookup_request(
            stores.project_id().clone(),
            w::raw_core::identity(id).map_err(|_| error())?,
            call.clone(),
        )
        .await?
        .ok_or_else(error)?;
    let name = StandardScalars
        .name(plan_publication::MEANING.into())
        .map_err(|_| error())?;
    let coverage = StandardScalars
        .name("migra/coverage/1/jcs-rfc8785-v1".into())
        .map_err(|_| error())?;
    let wire = ProjectRequestCodec::new(name, coverage)
        .encode(&original.record, &|_| Ok(vec![]))
        .map_err(|_| error())?;
    let d::ProjectRequestState::Completed { result, .. } = wire.state else {
        return Err(error());
    };
    let d::ProjectRequestResult::Plan { receipt } = *result else {
        return Err(error());
    };
    Ok(*receipt)
}

async fn read<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    key: &ProjectRecordKey,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<(ProjectRecord, SetSlot)>, PortError> {
    let Some(row) = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: key.clone(),
            ctx: call.clone(),
        })
        .await?
    else {
        return Ok(None);
    };
    let ArtifactDocument::Data(value) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    let slot =
        serde_json::from_value(serde_json::to_value(value).map_err(|_| invalid(publications))?)
            .map_err(|_| invalid(publications))?;
    Ok(Some((row, slot)))
}

struct PlanSetWrite<'a> {
    pub key: ProjectRecordKey,
    pub slot: &'a SetSlot,
    pub expected: c::ExpectedRevision,
    pub refs: Vec<ArtifactRef>,
}

async fn put<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    operation: &c::OperationId,
    write: PlanSetWrite<'_>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<ProjectRecord, PortError> {
    let PlanSetWrite {
        key,
        slot,
        expected,
        refs,
    } = write;
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let frozen = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(slot).map_err(|_| invalid(publications))?,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        operation,
        &frozen,
        call,
        publications,
        progress,
    )
    .await?;
    let mut pins = vec![
        build_command::retain(
            stores,
            operation,
            frozen.artifact(),
            call,
            publications,
            progress,
        )
        .await?,
    ];
    for reference in &refs {
        pins.push(
            build_command::retain(stores, operation, reference, call, publications, progress)
                .await?,
        );
    }
    let name = match &key {
        ProjectRecordKey::ArtifactNamedRef { name } => name.as_str(),
        _ => return Err(invalid(publications)),
    };
    let identity = format!("{}:{}", name, frozen.artifact().digest.0);
    build_command::effect(
        stores
            .projects
            .compare_put(ProjectRecordWrite {
                operation_id: objects::address(operation, "set-slot", &identity),
                project_id: stores.project_id().clone(),
                key,
                schema: w::raw_core::schema(frozen.schema()).map_err(|_| invalid(publications))?,
                payload: w::raw_core::artifact(frozen.artifact())
                    .map_err(|_| invalid(publications))?,
                expected,
                references: refs
                    .into_iter()
                    .map(|artifact| ResourceSubject::Artifact { artifact })
                    .collect(),
                runtime_pin_ids: pins,
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )
}

fn error_exit(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::InvalidInput | ErrorCode::Unsupported => 2,
        ErrorCode::Denied => 3,
        ErrorCode::Conflict => 4,
        ErrorCode::Unavailable | ErrorCode::NotFound => 8,
        _ => 1,
    }
}

pub(crate) fn aggregate(children: &[PlanSetEntry]) -> u8 {
    if children.iter().any(|child| child.exit_code == 6) {
        6
    } else {
        children
            .iter()
            .find(|child| child.exit_code != 0)
            .map_or(0, |child| child.exit_code)
    }
}

pub(crate) fn assess(children: &[PlanSetEntry], facts: &mut w::TypedFailureFacts) {
    use w::{
        CompletionFact, ConditionStatus, FailureBasis as B, FailureCategory as C,
        FailureObligation, Phase,
    };
    let exit = aggregate(children);
    if exit == 0 {
        if facts.required_condition {
            facts.condition = ConditionStatus::Satisfied;
        }
        return;
    }
    let (basis, category) = match exit {
        2 => (B::InvalidInput, C::Input),
        3 => (B::AuthorityDenied, C::Authority),
        4 => (B::StateConflict, C::Conflict),
        5 => (B::UnsatisfiedCondition, C::Execution),
        6 => (B::UnknownCondition, C::Unknown),
        8 => (B::UnavailableDependency, C::Dependency),
        _ => (B::InternalFailure, C::Internal),
    };
    facts.completion = if exit == 6 {
        CompletionFact::Unknown
    } else {
        CompletionFact::NotReached
    };
    facts.required_condition |= matches!(exit, 5 | 6);
    if facts.required_condition {
        facts.condition = if exit == 6 {
            ConditionStatus::Unknown
        } else {
            ConditionStatus::Unsatisfied
        };
    }
    facts.failures.push(w::TypedFailureFact {
        basis,
        category,
        phase: Phase::Observation,
        causal_rank: 0,
        obligation: FailureObligation::Contract,
    });
}

pub(crate) fn diagnostics(
    children: &[PlanSetEntry],
    publications: &Publications,
) -> Vec<w::CommandDiagnostic> {
    let exit = aggregate(children);
    let Some(child) = children
        .iter()
        .find(|child| exit != 0 && child.exit_code == exit)
    else {
        return vec![];
    };
    if !child.diagnostics.is_empty() {
        return child.diagnostics.clone();
    }
    let code = match exit {
        2 => ErrorCode::InvalidInput,
        3 => ErrorCode::Denied,
        4 | 5 => ErrorCode::Conflict,
        6 | 8 => ErrorCode::Unavailable,
        _ => ErrorCode::Internal,
    };
    publications.wire(&publications.error(code, "plan.set-child"))
}

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "plan.retained-set")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_child_precedes_input_order_only_when_present() {
        let child = |exit_code| PlanSetEntry {
            input_id: format!("target-{exit_code}"),
            selection: SelectionInput::default(),
            child: Nullable::Null,
            exit_code,
            diagnostics: vec![],
        };
        assert_eq!(aggregate(&[child(0), child(8), child(4)]), 8);
        assert_eq!(aggregate(&[child(0), child(8), child(6)]), 6);
        assert_eq!(aggregate(&[child(0), child(0)]), 0);
    }
}
