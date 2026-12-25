use crate::{build_artifacts, initialization_command::Publications, local_initialization};
use migra_app::{
    foundation::{CallContext, PortError},
    storage::ProjectRecordRead,
};
use migra_contracts::{
    self as w, ConditionStatus as Status,
    cli::{CheckResult, GateResult, LockCheckData, LockSelector, UncheckedLayer},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, LockDocument},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{ProjectRecord, ProjectRecordKey, ResourceSubject},
};
use migra_core::ErrorCode;
use migra_host::{
    cached_release::{CachedReleaseError, verify_cached_release},
    local_roots::RegisteredLocalRoots,
};
use migra_platform::{
    PlatformErrorCode, RelativePath, local::executable::RunningImage, paths::native_path,
};
use migra_store::management::LocalManagementStore;

pub(crate) async fn check<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    roots: &RegisteredLocalRoots,
    stores: &LocalManagementStore,
    call: &CallContext,
    selector: &LockSelector,
    publications: &Publications,
) -> Result<LockCheckData, PortError> {
    let RegisteredLock {
        record,
        document: lock,
        bytes,
    } = read_lock(registry, roots, stores, call, publications).await?;
    let protocol = ProtocolCodec::new(registry);
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "lock.retained-document");

    let file_status = file_status(roots, &record.payload, call, publications)?;
    let image = running_image(call, publications)?;
    let mut actual = crate::version::build_identity(*image.sha256())
        .map_err(|_| publications.error(ErrorCode::Unavailable, "lock.running-image"))?;
    let mut closure = vec![record.payload.clone()];
    let mut check = "cli.pin";
    let pin_status = if lock.cli.is_none() {
        Status::Unsatisfied
    } else {
        match runtime_for_image(roots, &lock, &image, call, publications, false) {
            Ok(runtime) => {
                actual.version = runtime.version().version.clone();
                actual.release_manifest_ref =
                    w::Nullable::Value(runtime.version().release_manifest_ref.clone());
                closure.push(runtime.requirement().release_manifest.clone());
                if runtime.verify_lock(&lock).is_ok() {
                    Status::Satisfied
                } else {
                    check = "cli.compatibility";
                    if lock.profiles.iter().all(|profile| {
                        supports_profile(&runtime.version().reader_profiles, profile)
                    }) {
                        Status::Satisfied
                    } else {
                        Status::Unsatisfied
                    }
                }
            }
            Err(error) if matches!(error.code, ErrorCode::Conflict | ErrorCode::Unsupported) => {
                Status::Unsatisfied
            }
            Err(error) if matches!(error.code, ErrorCode::NotFound | ErrorCode::Unavailable) => {
                Status::Unknown
            }
            Err(error) => return Err(error),
        }
    };
    let mut gate = GateResult {
        checks: [("project.lock_file", file_status), (check, pin_status)]
            .into_iter()
            .map(|(code, status)| CheckResult {
                code: code.into(),
                status,
                subject_ref: record.payload.digest.0.clone(),
                evidence_refs: vec![record.payload.clone()],
                diagnostics: vec![],
            })
            .collect(),
        checked_layers: vec!["project.lock_file".into(), check.into()],
        unchecked_layers: vec![UncheckedLayer {
            layer: "runtime.installation_inventory".into(),
            reason: "Only the executing image and its selected release were checked.".into(),
        }],
    };
    for check in &mut gate.checks {
        if matches!(check.status, Status::Unsatisfied | Status::Unknown) {
            check
                .diagnostics
                .push(crate::environment_outcome::condition_diagnostic(
                    check,
                    &record.payload,
                    w::MissingFactKind::OriginalRequestMapping,
                    publications,
                )?);
        }
    }
    if pin_status == Status::Unknown {
        gate.unchecked_layers.push(UncheckedLayer {
            layer: "runtime.trust".into(),
            reason: "Release verification is required for the exact running image.".into(),
        });
    }
    if matches!(selector, LockSelector::All) {
        let references = protocol
            .artifact_references(&record.payload, &bytes, build_artifacts::limits())
            .map_err(|_| invalid())?;
        let mut observed = Vec::new();
        for reference in references {
            if let ResourceSubject::Artifact { artifact } = reference {
                let fixed = build_artifacts::read(stores, &artifact, call, publications).await?;
                protocol
                    .verify_artifact(&artifact, &fixed, build_artifacts::limits())
                    .map_err(|_| invalid())?;
                observed.push(artifact);
            }
        }
        gate.checked_layers.push("lock.direct_dependencies".into());
        gate.checks.push(CheckResult {
            code: "lock.direct_dependencies".into(),
            status: Status::Satisfied,
            subject_ref: record.payload.digest.0.clone(),
            evidence_refs: observed.clone(),
            diagnostics: vec![],
        });
        closure.extend(observed);
    } else if let LockSelector::Adapter { id } = selector {
        let inventory = crate::adapter_command::inspect(
            registry,
            stores,
            roots,
            Some(&bytes),
            call,
            publications,
        )
        .await?;
        let adapter = inventory.check(
            &w::cli::AdapterCheckInput {
                adapter_id: Some(id.clone()),
                lock_file: None,
            },
            publications,
        )?;
        for check in &adapter.checks {
            for evidence in &check.evidence_refs {
                if !closure.contains(evidence) {
                    closure.push(evidence.clone());
                }
            }
        }
        gate.checks.extend(adapter.checks);
        gate.checked_layers.extend(adapter.checked_layers);
        gate.unchecked_layers.extend(adapter.unchecked_layers);
    }
    Ok(LockCheckData {
        lock_revision: record.revision,
        gate,
        required_cli: lock.cli.map_or(w::Nullable::Null, w::Nullable::Value),
        actual_cli: w::Nullable::Value(actual),
        local_installations: vec![],
        locked_closure: closure,
    })
}

pub(crate) fn file_status(
    roots: &RegisteredLocalRoots,
    lock: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Status, PortError> {
    let mut context = local_initialization::native(call);
    context.max_read_bytes = 1_048_576;
    context.max_write_bytes = 0;
    let source = roots.source().read(
        RelativePath {
            segments: vec![native_path("migra.lock.json".as_ref())],
        },
        context.max_read_bytes,
        context,
    );
    let status = match source {
        Ok(file) => {
            let observed = file
                .digest_domain(b"migra/lock/1/jcs-rfc8785-v1")
                .map_err(|cause| {
                    publications.error(
                        crate::local_errors::native(&cause.code),
                        "lock.worktree-file",
                    )
                })?;
            if digest(&observed) == lock.digest {
                Status::Satisfied
            } else {
                Status::Unsatisfied
            }
        }
        Err(cause) if cause.code == PlatformErrorCode::Missing => Status::Unsatisfied,
        Err(cause) => {
            return Err(publications.error(
                crate::local_errors::native(&cause.code),
                "lock.worktree-file",
            ));
        }
    };
    Ok(status)
}

pub(crate) fn running_image(
    call: &CallContext,
    publications: &Publications,
) -> Result<RunningImage, PortError> {
    let mut context = local_initialization::native(call);
    context.max_read_bytes = 512 * 1024 * 1024;
    context.max_write_bytes = 0;
    RunningImage::observe(&context).map_err(|cause| {
        publications.error(
            crate::local_errors::native(&cause.code),
            "lock.running-image",
        )
    })
}

pub(crate) struct RegisteredLock {
    pub record: ProjectRecord,
    pub document: Box<LockDocument>,
    pub bytes: Vec<u8>,
}

pub(crate) fn worktree_key(roots: &RegisteredLocalRoots) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!("migra.worktree.lock.{}", roots.worktree_id().as_str()),
    }
}

/// The record of the lock that is registered for the folder.
pub(crate) async fn registration(
    roots: &RegisteredLocalRoots,
    stores: &LocalManagementStore,
    call: &CallContext,
    publications: &Publications,
) -> Result<ProjectRecord, PortError> {
    let read = |key| {
        stores.projects.read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key,
            ctx: call.clone(),
        })
    };
    match read(worktree_key(roots)).await? {
        Some(record) => Ok(record),
        None => read(ProjectRecordKey::ArtifactNamedRef {
            name: w::initialization_journal::LOCK_REFERENCE.into(),
        })
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "lock.registration")),
    }
}

pub(crate) async fn read_lock<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    roots: &RegisteredLocalRoots,
    stores: &LocalManagementStore,
    call: &CallContext,
    publications: &Publications,
) -> Result<RegisteredLock, PortError> {
    let record = registration(roots, stores, call, publications).await?;
    let bytes = build_artifacts::read(stores, &record.payload, call, publications).await?;
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "lock.retained-document");
    let decoded = ProtocolCodec::new(registry)
        .verify_artifact(&record.payload, &bytes, build_artifacts::limits())
        .map_err(|_| invalid())?;
    let ArtifactDocument::Lock(document) = decoded.value else {
        return Err(invalid());
    };
    if decoded.contract != record.schema || document.project_id.0 != stores.project_id().as_str() {
        return Err(invalid());
    }
    Ok(RegisteredLock {
        record,
        document,
        bytes,
    })
}

pub(crate) fn cache_error(error: &CachedReleaseError) -> ErrorCode {
    use CachedReleaseError as Cache;
    use migra_release::{
        OfflineBundleError as Bundle, OfflineReleaseError as Release, ReleaseAssetError as Asset,
        ReleaseSelectionError as Selection,
    };
    match error {
        Cache::Missing | Cache::Bundle(Bundle::MissingFile) => ErrorCode::NotFound,
        Cache::Denied | Cache::Bundle(Bundle::PermissionDenied) => ErrorCode::Denied,
        Cache::Changed | Cache::Bundle(Bundle::ChangedFile) => ErrorCode::Conflict,
        Cache::Budget
        | Cache::Bundle(Bundle::Budget | Bundle::Admission(Release::Assets(Asset::Budget))) => {
            ErrorCode::BudgetExceeded
        }
        Cache::Bundle(
            Bundle::UnsupportedTarget
            | Bundle::IncompatibleInstaller
            | Bundle::Admission(
                Release::IncompatibleInstaller
                | Release::Selection(
                    Selection::UnsupportedInstallerApi | Selection::UnsupportedTarget,
                ),
            ),
        ) => ErrorCode::Unsupported,
        Cache::Unavailable
        | Cache::Bundle(
            Bundle::UnavailableFile | Bundle::Admission(Release::Assets(Asset::Unavailable(_))),
        ) => ErrorCode::Unavailable,
        _ => ErrorCode::IntegrityFailed,
    }
}

pub(crate) fn cache_failure(publications: &Publications, error: &CachedReleaseError) -> PortError {
    let mut reader = publications.clone();
    reader.error_phase = w::Phase::Observation;
    reader.error(cache_error(error), "lock.cached-release")
}

/// A new plan uses the verified running release and the preserved dependency
/// lock. An exact pin can also identify the current image in pinned toolchains.
pub(crate) fn active_runtime(
    roots: &RegisteredLocalRoots,
    lock: &LockDocument,
    call: &CallContext,
    publications: &Publications,
) -> Result<migra_release::RuntimeReleaseIdentity, PortError> {
    let image = running_image(call, publications)?;
    runtime_for_image(roots, lock, &image, call, publications, true)
}

pub(crate) fn verify_planning_release(
    roots: &RegisteredLocalRoots,
    version: &w::release::ExactVersion,
    target: w::release::NativeTarget,
    call: &CallContext,
    publications: &Publications,
) -> Result<migra_release::VerifiedReleaseToken<migra_platform::read_only::ReadOnlyTypes>, PortError>
{
    let cached = verify_cached_release(roots.state(), version, target, call);
    #[cfg(unix)]
    if version.0 == env!("CARGO_PKG_VERSION")
        && let Some(package) = crate::homebrew::package_directory()
    {
        return crate::homebrew::retain_if_needed(
            &package,
            roots,
            cached,
            version,
            target,
            call,
            publications,
        );
    }
    cached.map_err(|error| cache_failure(publications, &error))
}

fn runtime_for_image(
    roots: &RegisteredLocalRoots,
    lock: &LockDocument,
    image: &RunningImage,
    call: &CallContext,
    publications: &Publications,
    allow_package_registration: bool,
) -> Result<migra_release::RuntimeReleaseIdentity, PortError> {
    let actual = crate::version::build_identity(*image.sha256())
        .map_err(|_| publications.error(ErrorCode::Unsupported, "lock.runtime-platform"))?;
    let pin = lock
        .cli
        .as_ref()
        .ok_or_else(|| publications.error(ErrorCode::Conflict, "lock.runtime-pin-required"))?;
    let current = w::release::ExactVersion(env!("CARGO_PKG_VERSION").into());
    let exact = pin.version == current
        || pin.platforms.iter().any(|entry| {
            entry.target == actual.target && entry.executable_digest == actual.executable_digest
        });
    let version = if exact { &pin.version } else { &current };
    let release = if allow_package_registration {
        verify_planning_release(roots, version, actual.target, call, publications)?
    } else {
        let cached = verify_cached_release(roots.state(), version, actual.target, call);
        #[cfg(unix)]
        let cached = if matches!(cached, Err(CachedReleaseError::Missing))
            && version == &current
            && let Some(package) = crate::homebrew::package_directory()
        {
            crate::homebrew::observe(&package, roots, version, actual.target, image, call)
        } else {
            cached
        };
        if !exact && matches!(cached, Err(CachedReleaseError::Missing)) {
            return Err(publications.error(ErrorCode::Conflict, "lock.runtime-image"));
        }
        cached.map_err(|error| cache_failure(publications, &error))?
    };
    let runtime = release
        .runtime_identity(1)
        .map_err(|_| publications.error(ErrorCode::Unsupported, "lock.release-cli-api"))?;
    runtime
        .verify_running_image(image)
        .map_err(|_| publications.error(ErrorCode::Conflict, "lock.runtime-image"))?;
    if exact {
        runtime
            .verify_lock(lock)
            .map_err(|_| publications.error(ErrorCode::Conflict, "lock.release-identity"))?;
    }
    Ok(runtime)
}

pub(crate) fn supports_profile(
    profiles: &[w::release::ProfileRef],
    profile: &w::domain::FixedRuntimeProfileRef,
) -> bool {
    profiles.iter().any(|supported| {
        supported.id == profile.profile_id
            && supported.revision == profile.runtime_manifest.format_revision
            && supported.digest == profile.runtime_manifest.digest
    })
}

pub(crate) async fn recovery_runtime(
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    lock: &LockDocument,
    closure: &w::execution::ExecutionRuntimeClosure,
    call: &CallContext,
    publications: &Publications,
) -> Result<migra_release::RuntimeReleaseIdentity, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.original-runtime");
    let actual = crate::version::build_identity([0; 32]).map_err(|_| invalid())?;
    let version = if let Some(pin) = lock.cli.as_ref().filter(|pin| {
        pin.release_manifest_ref.digest == closure.requirement.release_manifest.digest
    }) {
        pin.version.clone()
    } else {
        let bytes = build_artifacts::read(
            stores,
            &closure.requirement.release_manifest,
            call,
            publications,
        )
        .await?;
        let manifest: w::release::ReleaseManifest =
            serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        manifest.version
    };
    let runtime = verify_cached_release(roots.state(), &version, actual.target, call)
        .map_err(|error| cache_failure(publications, &error))?
        .runtime_identity(1)
        .map_err(|_| invalid())?;
    if runtime.requirement() != &closure.requirement
        || runtime.schema_bundle() != &closure.schema_bundle
    {
        return Err(invalid());
    }
    Ok(runtime)
}

pub(crate) async fn original_lock<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Box<LockDocument>, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.original-lock");
    let ArtifactDocument::Lock(lock) =
        build_artifacts::document(stores, registry, reference, call, publications).await?
    else {
        return Err(invalid());
    };
    if lock.project_id.0 != stores.project_id().as_str() {
        return Err(invalid());
    }
    Ok(lock)
}

pub(crate) fn verify_execution_runtime(
    runtime: &migra_release::RuntimeReleaseIdentity,
    closure: &w::execution::ExecutionRuntimeClosure,
    publications: &Publications,
) -> Result<(), PortError> {
    if runtime.requirement() != &closure.requirement
        || runtime.schema_bundle() != &closure.schema_bundle
    {
        return Err(publications.error(ErrorCode::Conflict, "run.original-runtime"));
    }
    Ok(())
}

pub(crate) fn digest(bytes: &[u8; 32]) -> w::Digest {
    use std::fmt::Write;
    let mut output = String::from("sha256:");
    for byte in bytes {
        write!(output, "{byte:02x}").expect("String write");
    }
    w::Digest(output)
}

pub(crate) fn condition(view: &LockCheckData) -> Status {
    if view
        .gate
        .checks
        .iter()
        .any(|check| check.status == Status::Unsatisfied)
    {
        Status::Unsatisfied
    } else if view
        .gate
        .checks
        .iter()
        .any(|check| matches!(check.status, Status::Unknown | Status::NotChecked))
    {
        Status::Unknown
    } else {
        Status::Satisfied
    }
}

pub(crate) fn text_lines(view: &LockCheckData) -> Vec<String> {
    let mut lines = Vec::new();
    if view
        .gate
        .checks
        .first()
        .is_some_and(|check| check.status == Status::Unsatisfied)
    {
        lines.push("The worktree lock differs from the registered lock.".into());
    }
    match &view.required_cli {
        w::Nullable::Null => lines.push("CLI version pin is missing.".into()),
        w::Nullable::Value(pin) => lines.push(format!("Recorded CLI {}", pin.version.0)),
    }
    if let w::Nullable::Value(actual) = &view.actual_cli {
        lines.push(format!("Running CLI {}", actual.version.0));
    }
    if view
        .gate
        .checks
        .iter()
        .any(|check| check.code == "cli.compatibility" && check.status == Status::Satisfied)
    {
        lines.push("This CLI is compatible with the project lock.".into());
    }
    lines
}
