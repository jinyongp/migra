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
use migra_platform::{NativePath, PlatformErrorCode, RelativePath, unix::executable::RunningImage};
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
    let pin_status = match &lock.cli {
        None => Status::Unsatisfied,
        Some(pin)
            if pin.platforms.iter().any(|p| {
                p.target == actual.target && p.executable_digest == actual.executable_digest
            }) =>
        {
            match verify_cached_release(roots.state(), &pin.version, actual.target, call) {
                Ok(token) => {
                    let verified = token.runtime_identity(1).map_err(|_| {
                        publications.error(ErrorCode::Unsupported, "lock.release-cli-api")
                    })?;
                    if verified.admit_running_image(&lock, &image).is_ok() {
                        actual.version = verified.version().version.clone();
                        actual.release_manifest_ref =
                            w::Nullable::Value(verified.version().release_manifest_ref.clone());
                        actual.source_commit = token.manifest().source.commit.clone();
                        closure.push(verified.requirement().release_manifest.clone());
                        Status::Satisfied
                    } else {
                        Status::Unsatisfied
                    }
                }
                Err(CachedReleaseError::Missing | CachedReleaseError::Unavailable) => {
                    Status::Unknown
                }
                Err(error) => {
                    return Err(publications.error(cache_error(&error), "lock.cached-release"));
                }
            }
        }
        Some(_) => Status::Unsatisfied,
    };
    let mut gate = GateResult {
        checks: [("project.lock_file", file_status), ("cli.pin", pin_status)]
            .into_iter()
            .map(|(code, status)| CheckResult {
                code: code.into(),
                status,
                subject_ref: record.payload.digest.0.clone(),
                evidence_refs: vec![record.payload.clone()],
                diagnostics: vec![],
            })
            .collect(),
        checked_layers: vec!["project.lock_file".into(), "cli.pin".into()],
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
            segments: vec![NativePath::Unix {
                bytes: b"migra.lock.json".to_vec(),
            }],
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

pub(crate) async fn read_lock<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    roots: &RegisteredLocalRoots,
    stores: &LocalManagementStore,
    call: &CallContext,
    publications: &Publications,
) -> Result<RegisteredLock, PortError> {
    let read = |key| {
        stores.projects.read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key,
            ctx: call.clone(),
        })
    };
    let record = match read(worktree_key(roots)).await? {
        Some(record) => record,
        None => read(ProjectRecordKey::ArtifactNamedRef {
            name: w::initialization_journal::LOCK_REFERENCE.into(),
        })
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "lock.registration"))?,
    };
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
        w::Nullable::Value(pin) => lines.push(format!("Required CLI {}", pin.version.0)),
    }
    if let w::Nullable::Value(actual) = &view.actual_cli {
        lines.push(format!("Running CLI {}", actual.version.0));
    }
    lines
}
