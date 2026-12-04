//! Explicit foreground runner registration, authenticated observation and durable assignment.
use crate::{
    build_artifacts as objects, build_command, environment_outcome::Progress,
    initialization_command::Publications, local_project::LocalProjectOwner, lock_command,
    run_store,
};
use migra_app::{
    foundation::{CallContext, PortError},
    storage::{ProjectRecordRead, ProjectRecordScan, ProjectRecordWrite},
};
use migra_contracts::{
    self as w, ArtifactRef, Nullable, OpaqueId, Revision,
    cli::{WorkerData, WorkerState},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain::Timestamp,
    registry::BuiltinRegistry,
    storage::{
        ProjectRecordFilter, ProjectRecordKey, ProjectRecordNamespace, ResourceSubject,
        RuntimeRequirement,
    },
    worker::{Acceptance, Assignment, Presence, Probe, Registration},
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationFault, cached_release::verify_cached_release,
    local_authorization::LocalAuthorizationFault, local_roots::RegisteredLocalRoots,
};
use migra_platform::{
    PlatformContext, PlatformError, ReadOpen, RelativePath, RootMode,
    local::{
        catalog::ManagedDirectory,
        ipc::{ControlChannel, ControlListener},
    },
    paths::native_path,
};
use migra_store::management::LocalManagementStore;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const POLICY: &str = "migra/local-runner-policy/1/jcs-rfc8785-v1";
const CONTROL: &str = "migra/local-runner-control/1/jcs-rfc8785-v1";
const ASSIGNMENT: &str = "migra.worker_assignment";
const MAX_CONTROL_BYTES: u64 = 16_384;
pub(crate) const PROFILE_ID: &str = "migra.local-runner-v1";

pub(crate) fn profile_document() -> serde_json::Value {
    let control = if cfg!(target_os = "macos") {
        "macos.owner_socket"
    } else if cfg!(windows) {
        "windows.owner_named_pipe"
    } else {
        "linux.owner_socket"
    };
    serde_json::json!({"kind":"migra.local_runner","version":1,"control":control})
}

pub(crate) struct Worker {
    registration: Registration,
    probe: Probe,
    address: String,
    owner: OpaqueId,
}

fn problem(publications: &Publications, code: ErrorCode) -> PortError {
    publications.error(code, "worker.registration")
}

impl Worker {
    pub(crate) fn load(
        roots: &RegisteredLocalRoots,
        project: &c::ProjectId,
        runner: &OpaqueId,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<Self, PortError> {
        let fail = |code| problem(publications, code);
        w::raw_core::identity::<c::identity::Runner>(runner)
            .map_err(|_| fail(ErrorCode::InvalidInput))?;
        let address = w::codec::canonical_json(
            CONTROL,
            &serde_json::json!({"host": roots.host_id().as_str(), "runner": runner}),
        )
        .map_err(|_| fail(ErrorCode::InvalidInput))?
        .digest
        .0[7..]
            .to_owned();
        let mut native = crate::local_initialization::native(call);
        native.max_read_bytes = native.max_read_bytes.min(MAX_CONTROL_BYTES);
        native.max_write_bytes = 0;
        let root = roots
            .state()
            .open_private_child("runners", RootMode::ExistingReadOnly, &native)
            .and_then(|directory| {
                directory.open_private_child(&address, RootMode::ExistingReadOnly, &native)
            })
            .map_err(|error| fail(native_code(&error)))?;
        let owner = root
            .observe_owner(&native)
            .map_err(|error| fail(native_code(&error)))?;
        let bytes = policy(&root, native).map_err(|error| fail(native_code(&error)))?;
        let input = w::codec::parse_json(&bytes, &objects::limits())
            .map_err(|_| fail(ErrorCode::IntegrityFailed))?;
        let policy = w::codec::canonical_json(POLICY, &input)
            .map_err(|_| fail(ErrorCode::IntegrityFailed))?;
        let registration: Registration =
            serde_json::from_value(input).map_err(|_| fail(ErrorCode::IntegrityFailed))?;
        if registration.runner != *runner
            || registration.project.0 != project.as_str()
            || registration.worktree.0 != roots.worktree_id().as_str()
        {
            return Err(fail(ErrorCode::Denied));
        }
        let expiry: c::Timestamp = StandardScalars
            .timestamp(registration.valid_until.0.clone())
            .map_err(|_| fail(ErrorCode::IntegrityFailed))?;
        let now = migra_host::clock::observe()
            .map_err(|_| fail(ErrorCode::Unavailable))?
            .utc;
        if expiry <= now
            || call
                .deadline
                .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            return Err(fail(ErrorCode::Denied));
        }
        let probe = Probe {
            runner: runner.clone(),
            policy: policy.digest,
        };
        #[cfg(unix)]
        let principal = format!("local-euid:{}", owner.effective_uid);
        #[cfg(windows)]
        let principal = format!(
            "local-windows-sid:{}",
            &w::codec::sha256(&owner.owner_sid).0[7..]
        );
        Ok(Self {
            registration,
            probe,
            address,
            owner: OpaqueId(principal),
        })
    }

    pub(crate) async fn validate_runtime<E: Fn(CodecFailure) -> CodecError>(
        &self,
        registry: &BuiltinRegistry<E>,
        stores: &LocalManagementStore,
        roots: &RegisteredLocalRoots,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<(), PortError> {
        let lock = lock_command::read_lock(registry, roots, stores, call, publications).await?;
        let pin = lock
            .document
            .cli
            .as_ref()
            .ok_or_else(|| problem(publications, ErrorCode::Conflict))?;
        let image = lock_command::running_image(call, publications)?;
        let actual = crate::version::build_identity(*image.sha256())
            .map_err(|_| problem(publications, ErrorCode::Unsupported))?;
        let release = verify_cached_release(roots.state(), &pin.version, actual.target, call)
            .map_err(|error| lock_command::cache_failure(publications, &error))?;
        let runtime = release
            .runtime_identity(1)
            .map_err(|_| problem(publications, ErrorCode::IntegrityFailed))?;
        runtime
            .admit_running_image(&lock.document, &image)
            .map_err(|_| problem(publications, ErrorCode::Conflict))?;
        if runtime.requirement() != &self.registration.runtime
            || lock_command::file_status(roots, &lock.record.payload, call, publications)?
                != w::ConditionStatus::Satisfied
        {
            return Err(problem(publications, ErrorCode::Conflict));
        }
        let ArtifactDocument::Data(profile) = objects::document(
            stores,
            registry,
            &self.registration.declared_profile,
            call,
            publications,
        )
        .await?
        else {
            return Err(problem(publications, ErrorCode::IntegrityFailed));
        };
        let expected = profile_document();
        if serde_json::to_value(profile)
            .map_err(|_| problem(publications, ErrorCode::IntegrityFailed))?
            != expected
            || !release
                .manifest()
                .profiles
                .control_profiles
                .iter()
                .any(|profile| {
                    profile.id.0 == PROFILE_ID
                        && profile.revision == self.registration.declared_profile.format_revision
                        && profile.digest == self.registration.declared_profile.digest
                })
        {
            return Err(problem(publications, ErrorCode::Denied));
        }
        if stores
            .observe_resource(
                &ResourceSubject::RuntimeBytes {
                    requirement: self.registration.runtime.clone(),
                },
                call,
            )?
            .is_none_or(|row| !matches!(row.state, w::storage::ResourceState::Available {}))
        {
            return Err(problem(publications, ErrorCode::Unavailable));
        }
        Ok(())
    }

    pub(crate) fn requirement(&self) -> &RuntimeRequirement {
        &self.registration.runtime
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.probe == other.probe && self.owner == other.owner
    }

    pub(crate) fn presence(
        &self,
        roots: &RegisteredLocalRoots,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<Presence, PortError> {
        let report = |operation: &'static str| {
            move |native: PlatformError| {
                trace_control_fault(operation, &native);
                publications.error(native_code(&native), operation)
            }
        };
        let native = crate::local_initialization::native(call);
        let context = transport(native.max_entries, native.deadline_monotonic_ns);
        let mut channel = ControlChannel::connect(roots.state(), &self.address, &context)
            .map_err(report("worker.control.connect"))?;
        let message = serde_json::to_vec(&self.probe)
            .map_err(|_| problem(publications, ErrorCode::IntegrityFailed))?;
        channel
            .write_frame(&message, &context)
            .map_err(report("worker.control.write"))?;
        let bytes = channel
            .read_frame(&context)
            .map_err(report("worker.control.read"))?;
        let presence: Presence = parse(&bytes)
            .and_then(|value| serde_json::from_value(value).ok())
            .ok_or_else(|| problem(publications, ErrorCode::IntegrityFailed))?;
        if presence.probe != self.probe
            || channel.peer().process_identity.is_none()
            || w::raw_core::revision(&presence.generation).is_err()
        {
            return Err(problem(publications, ErrorCode::Denied));
        }
        Ok(presence)
    }

    pub(crate) async fn await_presence(
        &self,
        roots: &RegisteredLocalRoots,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<(), PortError> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let deadline = call.deadline.map_or(deadline, |limit| deadline.min(limit));
        let mut probe = call.clone();
        probe.deadline = Some(deadline);
        loop {
            let error = match self.presence(roots, &probe, publications) {
                Ok(_) => return Ok(()),
                Err(error) => error,
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero()
                || !matches!(error.code, ErrorCode::Unavailable | ErrorCode::NotFound)
            {
                return Err(error);
            }
            tokio::time::sleep(remaining.min(Duration::from_millis(50))).await;
        }
    }

    fn data(&self, state: WorkerState, presence: Option<Presence>) -> WorkerData {
        WorkerData {
            worker_id: self.registration.runner.clone(),
            runner: self.registration.runner.clone(),
            declared_profile: self.registration.declared_profile.clone(),
            runtime_ref: self.registration.runtime.release_manifest.clone(),
            state,
            owner: Nullable::Value(self.owner.clone()),
            generation: presence.as_ref().map_or(Nullable::Null, |value| {
                Nullable::Value(value.generation.clone())
            }),
            observed_at: presence
                .map_or(Nullable::Null, |value| Nullable::Value(value.observed_at)),
            evidence_refs: vec![self.registration.declared_profile.clone()],
        }
    }

    pub(crate) fn assignment(&self, run: &w::execution::RetainedRun) -> Assignment {
        Assignment {
            run: run.run_id.clone(),
            request: run.request_id.clone(),
            plan: run.plan.clone(),
            runtime: run.runtime.clone(),
            meaning: run.meaning_digest.clone(),
            runner: self.registration.runner.clone(),
            policy: self.probe.policy.clone(),
        }
    }
}

pub(crate) fn show(
    roots: &RegisteredLocalRoots,
    project: &c::ProjectId,
    input: &w::cli::WorkerShowInput,
    call: &CallContext,
    publications: &Publications,
) -> Result<WorkerData, PortError> {
    let worker = Worker::load(roots, project, &input.worker_id, call, publications)?;
    if !input.live {
        return Ok(worker.data(WorkerState::Declared, None));
    }
    match worker.presence(roots, call, publications) {
        Ok(observed) => Ok(worker.data(WorkerState::Serving, Some(observed))),
        Err(error) if matches!(error.code, ErrorCode::Unavailable | ErrorCode::NotFound) => {
            Ok(worker.data(WorkerState::Unavailable, None))
        }
        Err(error) => Err(error),
    }
}

fn job(run: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!("{ASSIGNMENT}.{}", run.0),
    }
}

fn accepted(run: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!("migra.worker_acceptance.{}", run.0),
    }
}

pub(crate) async fn read_acceptance<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    assignment: &Assignment,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<(ArtifactRef, Acceptance)>, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "worker.accepted-job");
    let Some(row) = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: accepted(&assignment.run),
            ctx: call.clone(),
        })
        .await?
    else {
        return Ok(None);
    };
    let ArtifactDocument::Data(data) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(invalid());
    };
    let result: Acceptance =
        serde_json::from_value(serde_json::to_value(data).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    if result.assignment != *assignment {
        return Err(invalid());
    }
    let [ResourceSubject::Artifact { artifact }] = row.references.as_slice() else {
        return Err(invalid());
    };
    let ArtifactDocument::RetainedRun(original) =
        objects::document(stores, registry, artifact, call, publications).await?
    else {
        return Err(invalid());
    };
    if original.run_id != assignment.run
        || original.request_id != assignment.request
        || original.meaning_digest != assignment.meaning
        || original.plan != assignment.plan
        || original.runtime != assignment.runtime
        || original.project_id.0 != stores.project_id().as_str()
        || !matches!(original.state, w::execution::RetainedRunState::Reserved {})
        || original.previous.is_some()
        || w::raw_core::revision(&result.run_revision).is_err()
        || w::raw_core::revision(&result.generation).is_err()
    {
        return Err(invalid());
    }
    Ok(Some((row.payload, result)))
}

pub(crate) async fn acknowledge<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &run_store::StoredRun,
    assignment: &Assignment,
    generation: &Revision,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<(), PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    if read_acceptance(registry, stores, assignment, call, publications)
        .await?
        .is_some()
    {
        return Ok(());
    }
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "worker.accepted-job");
    let observed = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "worker.clock"))?;
    let accepted_at = Timestamp(observed.utc.as_str().into());
    let acceptance = Acceptance {
        assignment: assignment.clone(),
        generation: generation.clone(),
        run_revision: run.row.revision.clone(),
        accepted_at,
    };
    let operation = StandardScalars
        .identity(format!("accept:{}", assignment.run.0))
        .map_err(|_| invalid())?;
    let frozen = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(acceptance).map_err(|_| invalid())?,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        &operation,
        &frozen,
        call,
        publications,
        progress,
    )
    .await?;
    let mut pins = Vec::new();
    for reference in [frozen.artifact(), &run.row.payload] {
        pins.push(
            build_command::retain(stores, &operation, reference, call, publications, progress)
                .await?,
        );
    }
    let commit = objects::address(
        &operation,
        "worker-acknowledged",
        &frozen.artifact().digest.0,
    );
    let accepted_key = accepted(&assignment.run);
    build_command::effect(
        stores
            .projects
            .compare_batch(migra_app::storage::ProjectRecordBatch {
                operation_id: commit.clone(),
                project_id: stores.project_id().clone(),
                expected_generation: None,
                read_conditions: vec![crate::plan_publication::exact(
                    run.row.key.clone(),
                    run.row.revision.clone(),
                )],
                writes: vec![ProjectRecordWrite {
                    operation_id: commit,
                    project_id: stores.project_id().clone(),
                    key: accepted_key,
                    schema: w::raw_core::schema(frozen.schema()).map_err(|_| invalid())?,
                    payload: w::raw_core::artifact(frozen.artifact()).map_err(|_| invalid())?,
                    references: vec![ResourceSubject::Artifact {
                        artifact: run.row.payload.clone(),
                    }],
                    expected: c::ExpectedRevision::Absent,
                    runtime_pin_ids: pins,
                    ctx: call.clone(),
                }],
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )?;
    Ok(())
}

pub(crate) async fn accepted_result<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    stored: &run_store::StoredRun,
    assignment: &Assignment,
    replayed: bool,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<w::cli::RunData, PortError> {
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    use w::cli::{OutputAvailability, RunData, RunStatus, RunSummary};
    let stop = std::time::Instant::now() + Duration::from_secs(3);
    let stop = call.deadline.map_or(stop, |deadline| deadline.min(stop));
    let run = &stored.run;
    loop {
        if let Some((receipt, original)) =
            read_acceptance(registry, stores, assignment, call, publications).await?
        {
            progress.completed = true;
            progress.replayed = replayed;
            progress.effect = Some(w::EffectStatus::None);
            return Ok(RunData {
                plan_id: run.plan_id.clone(),
                run: Nullable::Value(RunSummary {
                    id: run.run_id.clone(),
                    plan_id: run.plan_id.clone(),
                    status: RunStatus::Accepted,
                    revision: original.run_revision,
                    effect_status: w::EffectStatus::NotStarted,
                    unresolved_effects: vec![],
                    original_runtime: run.runtime.clone(),
                    accepted_at: original.accepted_at.clone(),
                    updated_at: original.accepted_at,
                }),
                replayed,
                observations: vec![],
                receipt_ref: Nullable::Value(receipt),
                output_availability: OutputAvailability::Available,
                resume_allowed: false,
                replacement_run: Nullable::Null,
            });
        }
        let remaining = stop.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            progress.effect = Some(w::EffectStatus::Unknown);
            let mut error =
                publications.error(ErrorCode::Unavailable, "worker.original-acceptance");
            error.retry = c::Retry::ReconcileFirst;
            return Err(error);
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(50))).await;
    }
}

pub(crate) async fn original_assignment<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Assignment>, PortError> {
    let Some(row) = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: job(run),
            ctx: call.clone(),
        })
        .await?
    else {
        return Ok(None);
    };
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "worker.original-assignment");
    let ArtifactDocument::Data(document) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(invalid());
    };
    let document = serde_json::to_value(document).map_err(|_| invalid())?;
    let assignment: Assignment = serde_json::from_value(document).map_err(|_| invalid())?;
    if assignment.run != *run {
        return Err(invalid());
    }
    Ok(Some(assignment))
}

pub(crate) async fn reserve_assignment<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    assignment: &Assignment,
    profile: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<(), PortError> {
    if let Some(original) =
        original_assignment(registry, stores, &assignment.run, call, publications).await?
    {
        return if original == *assignment {
            Ok(())
        } else {
            Err(publications.error(ErrorCode::Conflict, "worker.original-assignment"))
        };
    }
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "worker.original-assignment");
    let operation = StandardScalars
        .identity(format!("assign:{}", assignment.run.0))
        .map_err(|_| invalid())?;
    let frozen = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(assignment).map_err(|_| invalid())?,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        &operation,
        &frozen,
        call,
        publications,
        progress,
    )
    .await?;
    let refs = [&assignment.plan, &assignment.runtime, profile];
    let mut pins = Vec::new();
    for reference in refs.into_iter().chain([frozen.artifact()]) {
        pins.push(
            build_command::retain(stores, &operation, reference, call, publications, progress)
                .await?,
        );
    }
    build_command::effect(
        stores
            .projects
            .compare_put(ProjectRecordWrite {
                operation_id: objects::address(&operation, "reserve", &assignment.run.0),
                project_id: stores.project_id().clone(),
                key: job(&assignment.run),
                schema: w::raw_core::schema(frozen.schema()).map_err(|_| invalid())?,
                payload: w::raw_core::artifact(frozen.artifact()).map_err(|_| invalid())?,
                references: refs
                    .into_iter()
                    .cloned()
                    .map(|artifact| ResourceSubject::Artifact { artifact })
                    .collect(),
                expected: c::ExpectedRevision::Absent,
                runtime_pin_ids: pins,
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )?;
    Ok(())
}

pub(crate) fn profile(worker: &Worker) -> &ArtifactRef {
    &worker.registration.declared_profile
}

pub(crate) async fn serve<E, S, P>(
    registry: &BuiltinRegistry<E>,
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    source: &Path,
    state: &Path,
    runner: &OpaqueId,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<WorkerData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let worker = Worker::load(host.roots(), host.project_id(), runner, call, publications)?;
    worker
        .validate_runtime(registry, stores, host.roots(), call, publications)
        .await?;
    let generation = Revision(format!("worker:{}", call.correlation_id.as_str()));
    let native = crate::local_initialization::native(call);
    let context = transport(native.max_entries, native.deadline_monotonic_ns);
    let listener = ControlListener::bind(host.roots().state(), &worker.address, &context)
        .map_err(|error| publications.error(native_code(&error), "worker.control-listen"))?;
    let service = ControlService::start(listener, worker.probe.clone(), generation.clone())
        .map_err(|_| problem(publications, ErrorCode::Unavailable))?;
    let mut cursor = None;
    let mut deferred = std::collections::BTreeSet::new();
    loop {
        if cursor.is_none() {
            tokio::time::sleep(Duration::from_millis(150)).await;
        } else {
            tokio::task::yield_now().await;
        }
        let call =
            crate::initialization_command::call(&OpaqueId(call.correlation_id.as_str().into()))
                .map_err(|_| problem(publications, ErrorCode::IntegrityFailed))?;
        match Worker::load(host.roots(), host.project_id(), runner, &call, publications) {
            Ok(current) if current.probe == worker.probe => {}
            Ok(_) => break,
            Err(error) if matches!(error.code, ErrorCode::Denied | ErrorCode::NotFound) => break,
            Err(error) => return Err(error),
        }
        let listing = stores
            .projects
            .scan(ProjectRecordScan {
                project_id: stores.project_id().clone(),
                filter: ProjectRecordFilter {
                    namespace: ProjectRecordNamespace::ArtifactNamedRef,
                    ids: vec![],
                    kind: Some("migra.retained_run".into()),
                },
                page_size: 64,
                cursor: cursor
                    .as_ref()
                    .map(w::raw_core::identity)
                    .transpose()
                    .map_err(|_| problem(publications, ErrorCode::IntegrityFailed))?,
                ctx: call.clone(),
            })
            .await;
        let listing = match listing {
            Ok(listing) => listing,
            Err(error) if error.code == ErrorCode::Conflict && cursor.is_some() => {
                cursor = None;
                continue;
            }
            Err(error) => return Err(error),
        };
        cursor = listing.next_cursor;
        for row in listing.items {
            let stored = run_store::read_row(registry, stores, row, &call, publications).await?;
            if !matches!(
                stored.run.state,
                w::execution::RetainedRunState::Reserved {}
            ) || deferred.contains(&stored.run.run_id.0)
            {
                continue;
            }
            let Some(assignment) =
                original_assignment(registry, stores, &stored.run.run_id, &call, publications)
                    .await?
            else {
                continue;
            };
            if assignment != worker.assignment(&stored.run) {
                continue;
            }
            let mut current_output = publications.clone();
            let mut current_progress = Progress::default();
            let current = crate::local_project_session::open(
                crate::initialization_command::native(source),
                crate::initialization_command::native(state),
                call.clone(),
                &current_output,
                crate::local_project_session::Access::PublishArtifact,
            )
            .await?;
            if let Err(error) = acknowledge(
                registry,
                &current.stores,
                &stored,
                &assignment,
                &generation,
                current_progress.reporting(&call, &current_output),
            )
            .await
            {
                if error.code == ErrorCode::Conflict {
                    cursor = None;
                    break;
                }
                return Err(error);
            }
            let request = w::cli::ApplyInput {
                plan: w::cli::PlanRefInput::Stored {
                    plan_id: stored.run.plan_id.clone(),
                },
                detach: true,
                runner: Some(runner.clone()),
            };
            let result = crate::apply_command::execute_owned(
                &crate::local_project_session::ProjectCommand {
                    registry,
                    stores: &current.stores,
                    context: &current.context,
                    host: &current.owner,
                },
                &request,
                &mut Some(stored.run.request_id.clone()),
                Some(&worker),
                &mut current_output,
                &mut current_progress,
            )
            .await;
            if let Err(error) = result {
                if matches!(
                    error.code,
                    ErrorCode::Denied
                        | ErrorCode::InvalidInput
                        | ErrorCode::Unsupported
                        | ErrorCode::Conflict
                ) && error.retry == c::Retry::Never
                    && current_progress.effect != Some(w::EffectStatus::Unknown)
                {
                    let mut rejected = stored.run.clone();
                    let observed = migra_host::clock::observe()
                        .map_err(|_| problem(publications, ErrorCode::Unavailable))?;
                    rejected.updated_at = Timestamp(observed.utc.as_str().into());
                    rejected.state = w::execution::RetainedRunState::Rejected {
                        error: Box::new(migra_app::project_requests::retain_port_error(
                            &error,
                            current_output.wire(&error),
                        )),
                    };
                    match run_store::store(
                        registry,
                        &current.stores,
                        &rejected,
                        Some(&stored),
                        vec![],
                        current_progress.reporting(&call, &current_output),
                    )
                    .await
                    {
                        Ok(_) => {}
                        Err(error) if error.code == ErrorCode::Conflict => {}
                        Err(error) => return Err(error),
                    }
                } else {
                    // An uncertain original stays with its current run.
                    deferred.insert(stored.run.run_id.0);
                }
            }
            cursor = None;
            break;
        }
    }
    drop(service);
    let observed =
        migra_host::clock::observe().map_err(|_| problem(publications, ErrorCode::Unavailable))?;
    progress.completed = true;
    progress.effect = Some(w::EffectStatus::Complete);
    let presence = Presence {
        probe: worker.probe.clone(),
        generation,
        observed_at: Timestamp(observed.utc.as_str().into()),
    };
    Ok(worker.data(WorkerState::Stopped, Some(presence)))
}

struct ControlService {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ControlService {
    fn start(
        listener: ControlListener,
        probe: Probe,
        generation: Revision,
    ) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("migra-worker-control".into())
            .spawn(move || {
                while !signal.load(Ordering::Acquire) {
                    let context = transport(0, None);
                    let mut channel = match listener.accept(&context) {
                        Ok(Some(channel)) => channel,
                        result => {
                            if let Err(error) = result {
                                trace_control_fault("listener.accept", &error);
                            }
                            std::thread::sleep(Duration::from_millis(20));
                            continue;
                        }
                    };
                    let frame = match channel.read_frame(&context) {
                        Ok(frame) => frame,
                        Err(error) => {
                            trace_control_fault("listener.read", &error);
                            continue;
                        }
                    };
                    let Some(request) =
                        parse(&frame).and_then(|value| serde_json::from_value::<Probe>(value).ok())
                    else {
                        continue;
                    };
                    if request != probe {
                        continue;
                    }
                    let Ok(time) = migra_host::clock::observe() else {
                        continue;
                    };
                    let presence = Presence {
                        probe: probe.clone(),
                        generation: generation.clone(),
                        observed_at: Timestamp(time.utc.as_str().into()),
                    };
                    if let Ok(bytes) = serde_json::to_vec(&presence)
                        && let Err(error) = channel.write_frame(&bytes, &context)
                    {
                        trace_control_fault("listener.write", &error);
                    }
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for ControlService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn native_code(error: &PlatformError) -> ErrorCode {
    crate::local_errors::native(&error.code)
}

fn trace_control_fault(operation: &str, native: &PlatformError) {
    if cfg!(debug_assertions) && std::env::var_os("MIGRA_TEST_WORKER_CONTROL").is_some() {
        eprintln!(
            "fixture worker control: {operation} {:?} {:?} {:?}",
            native.code, native.phase, native.os_code
        );
    }
}

fn transport(max_entries: u64, deadline: Option<u64>) -> PlatformContext {
    let frame_deadline = migra_platform::startup::monotonic_ns().saturating_add(700_000_000);
    PlatformContext {
        operation_id: migra_platform::NativeOperationId(b"migra.worker.control".to_vec()),
        deadline_monotonic_ns: Some(
            deadline.map_or(frame_deadline, |limit| limit.min(frame_deadline)),
        ),
        max_read_bytes: MAX_CONTROL_BYTES,
        max_write_bytes: MAX_CONTROL_BYTES,
        max_entries,
        max_processes: 0,
    }
}

fn policy(root: &ManagedDirectory, ctx: PlatformContext) -> Result<Vec<u8>, PlatformError> {
    let mut file = root.private_input(ReadOpen {
        relative: RelativePath {
            segments: vec![native_path("enrollment.json".as_ref())],
        },
        expected_identity: None,
        max_bytes: ctx.max_read_bytes,
        ctx,
    })?;
    let mut bytes = vec![0; file.byte_length() as usize];
    let mut position = 0;
    while position != bytes.len() {
        position += file.read_into(&mut bytes[position..])?;
    }
    file.finish()?;
    Ok(bytes)
}

fn parse(bytes: &[u8]) -> Option<serde_json::Value> {
    w::codec::parse_json(
        bytes,
        &w::commands::CodecLimits {
            max_bytes: w::UInt64Decimal("16384".into()),
            max_depth: 8,
            max_items: w::UInt64Decimal("128".into()),
        },
    )
    .ok()
}
