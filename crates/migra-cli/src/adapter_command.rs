//! Describe the exact adapters selected by the lock without launching them.
use crate::{build_artifacts as objects, initialization_command::Publications, lock_command};
use migra_app::{
    foundation::{CallContext, PortError},
    planning::{ProjectRequestRecord, ProjectRequestState, ProjectRequestWorkflow},
    storage::{ProjectRecordRead, ProjectRequestEntry, ProjectRequestReserve},
};
use migra_contracts::{
    self as w, ArtifactRef, BlobRef, ConditionStatus, Nullable, OpaqueId, Revision,
    cli::{
        AdapterCheckInput, AdapterInstallData, AdapterShowInput, AdapterView, CheckResult,
        GateResult, OmittedScope, Packaging, Page, PageInput, UncheckedLayer,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, LockDocument},
    registry::BuiltinRegistry,
    release::ProfileRef,
    storage::{ProjectRecordKey, ResourceState, ResourceSubject},
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{
    cached_release::verify_cached_release, local_roots::RegisteredLocalRoots,
    trusted_program::RegisteredProgram,
};
use migra_store::management::LocalManagementStore;
use std::collections::BTreeMap;

pub(crate) struct Inventory {
    revision: Revision,
    lock: ArtifactRef,
    adapters: Vec<(AdapterView, Option<ArtifactRef>)>,
    omitted: Vec<OmittedScope>,
}

impl Inventory {
    pub(crate) fn admits_stdio(&self, profile: &w::domain::FixedRuntimeProfileRef) -> bool {
        self.admits(profile, Packaging::Stdio)
    }

    pub(crate) fn admits_reader(&self, profile: &w::domain::FixedRuntimeProfileRef) -> bool {
        self.admits(profile, Packaging::Builtin)
    }

    fn admits(&self, profile: &w::domain::FixedRuntimeProfileRef, packaging: Packaging) -> bool {
        self.adapters.iter().any(|(adapter, _)| {
            adapter.installed
                && adapter.packaging == packaging
                && adapter.id == profile.adapter_id.0
                && adapter.descriptor_ref == profile.descriptor
                && adapter.runtime_profile.id == profile.profile_id
                && adapter.runtime_profile.revision == profile.runtime_manifest.format_revision
                && adapter.runtime_profile.digest == profile.runtime_manifest.digest
        })
    }
}

pub(crate) fn initialize_message(
    profile: w::domain::FixedRuntimeProfileRef,
    role: w::execution::Role,
    minor: u64,
    call: &CallContext,
) -> Result<Vec<u8>, serde_json::Error> {
    use w::execution::*;
    let mut bytes = serde_json::to_vec(&InitializeRpcRequest {
        jsonrpc: JsonRpcVersion::V2,
        id: OpaqueId("initialize".into()),
        method: InitializeMethod::Method,
        params: InitializeParams {
            protocol_major: ProtocolMajor(STDIO_PROTOCOL_MAJOR),
            protocol_minor: ProtocolMinor(minor),
            role,
            descriptor: profile.descriptor.clone(),
            profile,
            request_context: OpaqueId(call.correlation_id.as_str().into()),
        },
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) fn empty_working_directory<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    publications: &Publications,
) -> Result<w::protocol::FrozenProtocolArtifact, PortError> {
    objects::freeze(
        registry,
        "migra.data",
        serde_json::json!({ "kind": "migra.empty_adapter_working_directory" }),
        publications,
    )
}

const INSTALL: &str = "adapter_install";

fn install_key(operation: &c::OperationId, suffix: &str) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!(
            "migra.adapter-install.{suffix}.{}",
            &w::codec::sha256(operation.as_str().as_bytes()).0[7..]
        ),
    }
}

pub(crate) fn is_install(entry: &ProjectRequestEntry) -> bool {
    matches!(&entry.record.workflow, ProjectRequestWorkflow::Management { command_id } if command_id.as_str() == INSTALL)
}

pub(crate) async fn install_view<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    entry: &ProjectRequestEntry,
    call: &CallContext,
    publications: &Publications,
) -> Result<w::cli::RequestData, PortError> {
    let bad = || publications.error(ErrorCode::IntegrityFailed, "adapter.original-install");
    let ProjectRequestState::Prepared {
        operation_id,
        closure,
        compile_attempt: None,
    } = &entry.record.state
    else {
        return Err(bad());
    };
    let intent = w::semantic_json::artifact_ref(closure).map_err(|_| bad())?;
    let ArtifactDocument::Data(data) =
        objects::document(stores, registry, &intent, call, publications).await?
    else {
        return Err(bad());
    };
    let value = serde_json::to_value(data).map_err(|_| bad())?;
    let descriptor = value["descriptor"].as_str().ok_or_else(bad)?;
    let result = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: install_key(operation_id, "result"),
            ctx: call.clone(),
        })
        .await?;
    if let Some(result) = &result {
        let ArtifactDocument::Data(data) =
            objects::document(stores, registry, &result.payload, call, publications).await?
        else {
            return Err(bad());
        };
        let data = serde_json::to_value(data).map_err(|_| bad())?;
        if data["bundle"] != value["bundle"] || data["lock"] != value["lock"] {
            return Err(bad());
        }
    }
    let disposition = if result.is_some() {
        w::cli::RequestDisposition::Committed
    } else {
        w::cli::RequestDisposition::Unknown
    };
    let now = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "adapter.request-clock"))?;
    Ok(w::cli::RequestData {
        request_id: OpaqueId(entry.record.request_id.as_str().into()),
        semantic_digest: w::semantic_json::digest(
            &entry.record.meaning_digest,
            crate::plan_publication::MEANING,
        )
        .map_err(|_| bad())?,
        resource_refs: vec![descriptor.into()],
        run_id: Nullable::Null,
        receipt_ref: result.map_or(Nullable::Null, |row| Nullable::Value(row.payload)),
        disposition,
        observed_at: w::foundation::Timestamp(now.utc.as_str().into()),
        replayed: false,
    })
}

pub(crate) async fn install_bundle<E, S, P>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    host: &crate::local_project::LocalProjectOwner<S, P>,
    bytes: &[u8],
    request: &mut Option<OpaqueId>,
    reporting: crate::environment_outcome::OperationContext<'_>,
) -> Result<AdapterInstallData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(migra_host::local_authorization::LocalAuthorizationFault, &CallContext) -> PortError
        + Send
        + Sync
        + Clone
        + 'static,
    P: Fn(migra_host::authorization::AuthorizationFault, &CallContext) -> PortError
        + Send
        + Sync
        + Clone,
{
    let crate::environment_outcome::OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let bad = || publications.error(ErrorCode::IntegrityFailed, "adapter.package-closure");
    let roots = host.roots();
    let bundle = crate::archive_file::read(registry, bytes, publications)?;
    let lock = lock_command::read_lock(registry, roots, stores, call, publications).await?;
    let root = &bundle.manifest.root;
    let profiles = lock
        .document
        .profiles
        .iter()
        .filter(|profile| &profile.descriptor == root)
        .collect::<Vec<_>>();
    if root.kind != "migra.adapter" || profiles.is_empty() {
        return Err(publications.error(ErrorCode::Unsupported, "adapter.locked-bundle"));
    }
    let operation =
        crate::artifact_command::operation(stores, "adapter-install", request, call, publications)?;
    let id: c::RequestId =
        w::raw_core::identity(request.as_ref().expect("allocated request id"))
            .map_err(|_| publications.error(ErrorCode::InvalidInput, "adapter.request-id"))?;
    let mode = crate::plan_publication::MEANING;
    let digest = w::codec::sha256(bytes);
    let semantic = w::codec::canonical_json(
        mode,
        &serde_json::json!({"command":INSTALL,"project":stores.project_id().as_str(),
        "lock":lock.record.payload,"bundle":digest}),
    )
    .map_err(|_| bad())?;
    let meaning = w::raw_core::digest(&semantic.digest, mode).map_err(|_| bad())?;
    let registered = stores
        .projects
        .lookup_request(stores.project_id().clone(), id.clone(), call.clone())
        .await?;
    if registered
        .as_ref()
        .is_some_and(|entry| !is_install(entry) || entry.record.meaning_digest != meaning)
    {
        return Err(publications.error(ErrorCode::Conflict, "adapter.original-install"));
    }
    if registered.is_none() {
        let errors = publications.clone();
        use migra_store::initialization::supersession::InitializationRequestObservation as Init;
        match host
            .initialization_request(&id, move |authority, call| errors.store(authority, call))
            .await
            .map_err(|error| crate::local_project_session::failure(publications, error))?
        {
            Init::NotRecorded => {}
            Init::Recorded { .. } => {
                return Err(publications.error(ErrorCode::Conflict, "adapter.request-identity"));
            }
            Init::Unresolved { .. } => {
                return Err(publications.error(ErrorCode::Unavailable, "adapter.request-history"));
            }
        }
    }
    let lock_key = w::codec::sha256(format!("adapter-bundle:{}", root.digest.0).as_bytes());
    let _writer = roots
        .state()
        .acquire_resource_writer(&lock_key.0[7..], &crate::local_initialization::native(call))
        .map_err(|error| {
            publications.error(
                crate::local_errors::native(&error.code),
                "adapter.package-writer",
            )
        })?;
    let key = |suffix| install_key(&operation, suffix);
    let row = |suffix| {
        stores.projects.read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: key(suffix),
            ctx: call.clone(),
        })
    };
    if let Some(saved) = row("result").await? {
        let ArtifactDocument::Data(data) =
            objects::document(stores, registry, &saved.payload, call, publications).await?
        else {
            return Err(bad());
        };
        let value = serde_json::to_value(data).map_err(|_| bad())?;
        if value["bundle"] != digest.0 || value["lock"] != lock.record.payload.digest.0 {
            return Err(publications.error(ErrorCode::Conflict, "adapter.original-install"));
        }
        let mut result: AdapterInstallData =
            serde_json::from_str(value["result"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
        result.receipt_ref = Nullable::Value(saved.payload);
        progress.replayed = true;
        progress.completed = true;
        progress.effect = Some(w::EffectStatus::None);
        return Ok(result);
    }
    if lock_command::file_status(roots, &lock.record.payload, call, publications)?
        != ConditionStatus::Satisfied
    {
        return Err(publications.error(ErrorCode::Conflict, "adapter.worktree-lock"));
    }
    let pin = lock
        .document
        .cli
        .as_ref()
        .ok_or_else(|| publications.error(ErrorCode::Conflict, "adapter.release-pin"))?;
    let image = lock_command::running_image(call, publications)?;
    let identity = crate::version::build_identity(*image.sha256()).map_err(|_| bad())?;
    let release = verify_cached_release(roots.state(), &pin.version, identity.target, call)
        .map_err(|error| lock_command::cache_failure(publications, &error))?;
    let runtime = release.runtime_identity(1).map_err(|_| bad())?;
    runtime
        .admit_running_image(&lock.document, &image)
        .map_err(|_| publications.error(ErrorCode::Denied, "adapter.release-identity"))?;
    let descriptor = bundle
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact() == root)
        .ok_or_else(bad)?;
    let ArtifactDocument::Adapter(descriptor) = w::protocol::ProtocolCodec::new(registry)
        .verify_artifact(root, descriptor.bytes(), objects::limits())
        .map_err(|_| bad())?
        .value
    else {
        return Err(bad());
    };
    let mut external_package = None;
    if descriptor.adapter_id.0 != migra_adapter_postgres::PLANNED_POSTGRES_PROFILE.adapter_id {
        let package = bundle
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact() == &descriptor.package)
            .ok_or_else(|| publications.error(ErrorCode::NotFound, "adapter.stdio-package"))?;
        let ArtifactDocument::StdioAdapterPackage(package) =
            w::protocol::ProtocolCodec::new(registry)
                .verify_artifact(package.artifact(), package.bytes(), objects::limits())
                .map_err(|_| bad())?
                .value
        else {
            return Err(bad());
        };
        if !bundle.blobs.iter().any(|(blob, _)| blob == &package.binary) {
            return Err(publications.error(ErrorCode::NotFound, "adapter.stdio-image"));
        }
        external_package = Some(package);
    }
    for profile in profiles {
        if descriptor.adapter_id != profile.adapter_id
            || !descriptor.profiles.iter().any(|declared| {
                declared.profile_id == profile.profile_id
                    && declared.runtime_manifest == profile.runtime_manifest
            })
        {
            return Err(publications.error(ErrorCode::Denied, "adapter.bundle-profile"));
        }
        if let Some(package) = &external_package {
            admit_stdio(roots, &descriptor, profile, package, call, publications)?;
        } else if !release
            .manifest()
            .profiles
            .reader_profiles
            .iter()
            .any(|registered| {
                registered.id == profile.profile_id
                    && registered.revision == profile.runtime_manifest.format_revision
                    && registered.digest == profile.runtime_manifest.digest
            })
        {
            return Err(publications.error(ErrorCode::Denied, "adapter.bundle-profile"));
        }
    }
    let mut assets = BTreeMap::new();
    for asset in &bundle.manifest.assets {
        assets.insert(asset.blob.digest.0.clone(), asset.blob.clone());
    }
    let (installed, intent_ref) = if let Some(prior) = row("intent").await? {
        let ArtifactDocument::Data(data) =
            objects::document(stores, registry, &prior.payload, call, publications).await?
        else {
            return Err(bad());
        };
        let value = serde_json::to_value(data).map_err(|_| bad())?;
        if value["bundle"] != digest.0 || value["lock"] != lock.record.payload.digest.0 {
            return Err(publications.error(ErrorCode::Conflict, "adapter.original-install"));
        }
        (
            serde_json::from_value::<Vec<String>>(value["present"].clone()).map_err(|_| bad())?,
            prior.payload,
        )
    } else {
        let mut present = Vec::new();
        for (id, blob) in &assets {
            if stores
                .observe_resource(&ResourceSubject::Blob { blob: blob.clone() }, call)?
                .is_some_and(|resource| matches!(resource.state, ResourceState::Available {}))
            {
                present.push(id.clone());
            }
        }
        let intent = objects::freeze(
            registry,
            "migra.data",
            serde_json::json!({"bundle":digest,"lock":lock.record.payload.digest,"descriptor":root.digest,"present":present}),
            publications,
        )?;
        let prior = crate::artifact_command::put(
            registry,
            stores,
            &operation,
            key("intent"),
            &intent,
            migra_core::ExpectedRevision::Absent,
            progress.reporting(call, publications),
        )
        .await?;
        (present, prior.payload)
    };
    let closure = w::raw_core::artifact(&intent_ref).map_err(|_| bad())?;
    let reserved = crate::build_command::effect(
        stores
            .projects
            .reserve_request(ProjectRequestReserve {
                project_id: stores.project_id().clone(),
                ctx: call.clone(),
                record: ProjectRequestRecord {
                    request_id: id,
                    meaning_digest: meaning,
                    workflow: ProjectRequestWorkflow::Management {
                        command_id: StandardScalars.name(INSTALL.into()).expect("fixed command"),
                    },
                    state: ProjectRequestState::Prepared {
                        operation_id: operation.clone(),
                        closure: closure.clone(),
                        compile_attempt: None,
                    },
                },
            })
            .await,
        publications,
        progress,
    )?;
    if !matches!(reserved.record.state, ProjectRequestState::Prepared { operation_id, closure: found, compile_attempt: None }
        if operation_id == operation && found == closure)
    {
        return Err(bad());
    }
    bundle
        .restore(registry, stores, &operation, call, publications, progress)
        .await?;
    let mut inventory = inspect(registry, stores, roots, None, call, publications).await?;
    if inventory.lock != lock.record.payload {
        return Err(publications.error(ErrorCode::Conflict, "adapter.worktree-lock"));
    }
    inventory
        .adapters
        .retain(|(adapter, _)| &adapter.descriptor_ref == root);
    inventory.omitted.clear();
    let mut data = inventory
        .installed(registry, stores, call, publications)
        .await?;
    (data.reused, data.materialized) = assets
        .into_values()
        .partition(|blob| installed.contains(&blob.digest.0));
    let result = objects::freeze(
        registry,
        "migra.data",
        serde_json::json!({
            "bundle": digest, "lock": lock.record.payload.digest, "result": serde_json::to_string(&data).map_err(|_| bad())?,
        }),
        publications,
    )?;
    let saved = crate::artifact_command::put(
        registry,
        stores,
        &operation,
        key("result"),
        &result,
        migra_core::ExpectedRevision::Absent,
        progress.reporting(call, publications),
    )
    .await?;
    data.receipt_ref = Nullable::Value(saved.payload);
    progress.completed = true;
    progress.effect = Some(w::EffectStatus::Complete);
    Ok(data)
}

pub(crate) async fn inspect<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    explicit_lock: Option<&[u8]>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Inventory, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "adapter.locked-descriptor");
    let retained = lock_command::read_lock(registry, roots, stores, call, publications).await?;
    let (lock, reference, revision) = if let Some(bytes) = explicit_lock {
        let value = w::codec::parse_json(bytes, &objects::limits())
            .map_err(|_| publications.error(ErrorCode::InvalidInput, "adapter.lock-file"))?;
        let fixed = objects::freeze(registry, "migra.lock", value.clone(), publications)?;
        if bytes != fixed.bytes() {
            return Err(publications.error(ErrorCode::InvalidInput, "adapter.lock-file-canonical"));
        }
        let lock: LockDocument = serde_json::from_value(value).map_err(|_| invalid())?;
        if lock.project_id.0 != stores.project_id().as_str() {
            return Err(publications.error(ErrorCode::Conflict, "adapter.lock-project"));
        }
        (
            lock,
            fixed.artifact().clone(),
            Revision(fixed.artifact().digest.0.clone()),
        )
    } else {
        (
            *retained.document,
            retained.record.payload,
            retained.record.revision,
        )
    };
    let mut inventory = Inventory {
        revision,
        lock: reference,
        adapters: vec![],
        omitted: vec![],
    };
    if lock.profiles.is_empty() {
        return Ok(inventory);
    }
    let pin = lock
        .cli
        .as_ref()
        .ok_or_else(|| publications.error(ErrorCode::Conflict, "adapter.release-pin"))?;
    let image = lock_command::running_image(call, publications)?;
    let actual = crate::version::build_identity(*image.sha256()).map_err(|_| invalid())?;
    // Reading is useful when a declared release is missing. Explicit check
    // conveys that uncertainty rather than trusting the declaration itself.
    let release = match verify_cached_release(roots.state(), &pin.version, actual.target, call) {
        Ok(release) => Some(release),
        Err(error) => {
            let fault = lock_command::cache_failure(publications, &error);
            if matches!(fault.code, ErrorCode::NotFound | ErrorCode::Unavailable) {
                None
            } else {
                return Err(fault);
            }
        }
    };
    let runtime_admitted = release
        .as_ref()
        .and_then(|verified| verified.runtime_identity(1).ok())
        .is_some_and(|identity| identity.admit_running_image(&lock, &image).is_ok());
    let mut seen = BTreeMap::new();
    for profile in &lock.profiles {
        let key = (profile.adapter_id.0.clone(), profile.profile_id.0.clone());
        if seen.insert(key, profile.descriptor.clone()).is_some() {
            return Err(publications.error(ErrorCode::Conflict, "adapter.duplicate-profile"));
        }
        let builtin = profile.adapter_id.0
            == migra_adapter_postgres::PLANNED_POSTGRES_PROFILE.adapter_id
            || crate::atomic_target::builtin(profile);
        if !builtin {
            if let Some(verified) = inspect_stdio(
                registry,
                stores,
                roots,
                profile,
                runtime_admitted,
                call,
                publications,
            )
            .await?
            {
                inventory.adapters.push(verified);
            } else {
                inventory.omitted.push(OmittedScope {
                    scope_ref: profile.adapter_id.0.clone(),
                    reason: "The exact locked adapter package is missing.".into(),
                });
            }
            continue;
        }
        let mut trust = if release.is_some() {
            ConditionStatus::Unsatisfied
        } else {
            ConditionStatus::Unknown
        };
        let package = match objects::document(
            stores,
            registry,
            &profile.descriptor,
            call,
            publications,
        )
        .await
        {
            Ok(ArtifactDocument::Adapter(actual)) => {
                if actual.adapter_id != profile.adapter_id
                    || !actual.profiles.iter().any(|entry| {
                        entry.profile_id == profile.profile_id
                            && entry.runtime_manifest == profile.runtime_manifest
                    })
                {
                    return Err(invalid());
                }
                let known = release.as_ref().is_some_and(|verified| {
                    verified
                        .manifest()
                        .profiles
                        .reader_profiles
                        .iter()
                        .any(|reader| {
                            reader.id == profile.profile_id
                                && reader.revision == profile.runtime_manifest.format_revision
                                && reader.digest == profile.runtime_manifest.digest
                        })
                });
                if known && runtime_admitted {
                    trust = ConditionStatus::Satisfied;
                }
                Some(actual.package.clone())
            }
            Ok(_) => return Err(invalid()),
            Err(error) if error.code == ErrorCode::NotFound => None,
            Err(error) => return Err(error),
        };
        let mut installed = trust == ConditionStatus::Satisfied;
        if installed && let Some(package) = &package {
            for member in [package, &profile.runtime_manifest] {
                match objects::read(stores, member, call, publications).await {
                    Ok(_) => {}
                    Err(error) if error.code == ErrorCode::NotFound => {
                        installed = false;
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        inventory.adapters.push((
            AdapterView {
                id: profile.adapter_id.0.clone(),
                version: pin.version.clone(),
                descriptor_ref: profile.descriptor.clone(),
                packaging: Packaging::Builtin,
                runtime_profile: ProfileRef {
                    id: profile.profile_id.clone(),
                    revision: profile.runtime_manifest.format_revision,
                    digest: profile.runtime_manifest.digest.clone(),
                },
                installed,
                installation_ref: Nullable::Null,
                locked: true,
                trust,
            },
            package,
        ));
    }
    inventory.adapters.sort_by(|(left, _), (right, _)| {
        (&left.id, &left.runtime_profile.id.0).cmp(&(&right.id, &right.runtime_profile.id.0))
    });
    Ok(inventory)
}

fn admit_stdio(
    roots: &RegisteredLocalRoots,
    descriptor: &w::execution::AdapterDescriptor,
    profile: &w::domain::FixedRuntimeProfileRef,
    package: &w::execution::StdioAdapterPackage,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError> {
    use w::execution::Role;
    if descriptor.adapter_id != profile.adapter_id
        || descriptor.roles.is_empty()
        || !descriptor
            .roles
            .iter()
            .all(|role| matches!(role, Role::Inspect | Role::Writer))
        || !descriptor.profiles.iter().any(|entry| {
            entry.profile_id == profile.profile_id
                && entry.runtime_manifest == profile.runtime_manifest
        })
        || package.program.runtime != profile.runtime_manifest
    {
        return Err(publications.error(ErrorCode::Unsupported, "adapter.stdio-profile"));
    }
    RegisteredProgram::admit_adapter_package(roots.state(), package, call)
        .map(|_| ())
        .map_err(|code| publications.error(code, "adapter.stdio-program"))
}

async fn inspect_stdio<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    profile: &w::domain::FixedRuntimeProfileRef,
    runtime_admitted: bool,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<(AdapterView, Option<ArtifactRef>)>, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "adapter.stdio-package");
    let descriptor =
        match objects::document(stores, registry, &profile.descriptor, call, publications).await {
            Ok(ArtifactDocument::Adapter(descriptor)) => descriptor,
            Ok(_) => return Err(invalid()),
            Err(error) if error.code == ErrorCode::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
    let package =
        match objects::document(stores, registry, &descriptor.package, call, publications).await {
            Ok(ArtifactDocument::StdioAdapterPackage(package)) => package,
            Ok(_) => return Err(invalid()),
            Err(error) if error.code == ErrorCode::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
    let trust = if runtime_admitted {
        match admit_stdio(roots, &descriptor, profile, &package, call, publications) {
            Ok(()) => ConditionStatus::Satisfied,
            Err(error)
                if matches!(
                    error.code,
                    ErrorCode::Denied
                        | ErrorCode::Unsupported
                        | ErrorCode::NotFound
                        | ErrorCode::Conflict
                ) =>
            {
                ConditionStatus::Unsatisfied
            }
            Err(error) => return Err(error),
        }
    } else {
        ConditionStatus::Unknown
    };
    let available = stores
        .observe_resource(
            &ResourceSubject::Blob {
                blob: package.binary.clone(),
            },
            call,
        )?
        .is_some_and(|record| matches!(record.state, ResourceState::Available {}));
    Ok(Some((
        AdapterView {
            id: profile.adapter_id.0.clone(),
            version: package.version,
            descriptor_ref: profile.descriptor.clone(),
            packaging: Packaging::Stdio,
            runtime_profile: ProfileRef {
                id: profile.profile_id.clone(),
                revision: profile.runtime_manifest.format_revision,
                digest: profile.runtime_manifest.digest.clone(),
            },
            installed: trust == ConditionStatus::Satisfied && available,
            installation_ref: Nullable::Null,
            locked: true,
            trust,
        },
        Some(descriptor.package),
    )))
}

impl Inventory {
    pub(crate) fn check_native_lock(
        &self,
        roots: &RegisteredLocalRoots,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<(), PortError> {
        if lock_command::file_status(roots, &self.lock, call, publications)?
            != ConditionStatus::Satisfied
        {
            return Err(publications.error(ErrorCode::Conflict, "adapter.worktree-lock"));
        }
        Ok(())
    }

    pub(crate) async fn installed<E: Fn(CodecFailure) -> CodecError>(
        self,
        registry: &BuiltinRegistry<E>,
        stores: &LocalManagementStore,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<AdapterInstallData, PortError> {
        if !self.omitted.is_empty() {
            return Err(publications.error(ErrorCode::Unsupported, "adapter.local-provider"));
        }
        let mut adapters = Vec::new();
        let mut reused = BTreeMap::new();
        for (adapter, package) in self.adapters {
            if !adapter.installed {
                let code = if adapter.trust == ConditionStatus::Unknown {
                    ErrorCode::Unavailable
                } else {
                    ErrorCode::Conflict
                };
                return Err(publications.error(code, "adapter.locked-bytes"));
            }
            let package = package
                .ok_or_else(|| publications.error(ErrorCode::IntegrityFailed, "adapter.package"))?;
            let ArtifactDocument::Adapter(descriptor) = objects::document(
                stores,
                registry,
                &adapter.descriptor_ref,
                call,
                publications,
            )
            .await?
            else {
                return Err(publications.error(ErrorCode::IntegrityFailed, "adapter.descriptor"));
            };
            let runtime = descriptor
                .profiles
                .iter()
                .find(|profile| profile.profile_id == adapter.runtime_profile.id)
                .map(|profile| profile.runtime_manifest.clone())
                .ok_or_else(|| publications.error(ErrorCode::IntegrityFailed, "adapter.profile"))?;
            for member in [&adapter.descriptor_ref, &package, &runtime] {
                if !reused.contains_key(&member.digest.0) {
                    let bytes = objects::read(stores, member, call, publications).await?;
                    reused.insert(
                        member.digest.0.clone(),
                        crate::archive_file::blob_ref(&bytes),
                    );
                }
            }
            if adapter.packaging == Packaging::Stdio {
                let ArtifactDocument::StdioAdapterPackage(document) =
                    objects::document(stores, registry, &package, call, publications).await?
                else {
                    return Err(
                        publications.error(ErrorCode::IntegrityFailed, "adapter.stdio-package")
                    );
                };
                reused.insert(document.binary.digest.0.clone(), document.binary);
            }
            adapters.push(adapter);
        }
        let reused = reused
            .into_values()
            .map(|blob| (blob.digest.0.clone(), blob))
            .collect::<BTreeMap<_, BlobRef>>()
            .into_values()
            .collect();
        Ok(AdapterInstallData {
            adapters,
            materialized: vec![],
            reused,
            missing: vec![],
            receipt_ref: Nullable::Null,
        })
    }

    pub(crate) fn page(
        self,
        stores: &LocalManagementStore,
        paging: &PageInput,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<Page<AdapterView>, PortError> {
        let limit = crate::history_query::limit(paging, call, publications)? as usize;
        let prefix = format!(
            "adapter:{}:",
            w::codec::sha256(self.revision.0.as_bytes()).0
        );
        let start = match &paging.cursor {
            Some(cursor) => cursor
                .0
                .strip_prefix(&prefix)
                .and_then(|position| position.parse::<usize>().ok())
                .filter(|start| (1..self.adapters.len()).contains(start))
                .ok_or_else(|| publications.error(ErrorCode::CursorExpired, "adapter.cursor"))?,
            None => 0,
        };
        let next = (start + limit < self.adapters.len())
            .then(|| OpaqueId(format!("{prefix}{}", start + limit)));
        let items = self
            .adapters
            .into_iter()
            .skip(start)
            .take(limit)
            .map(|(item, _)| item)
            .collect();
        let mut result = crate::history_query::page(
            stores,
            items,
            self.revision,
            next,
            "adapter.profile",
            publications,
        )?;
        if !self.omitted.is_empty() {
            result.scope.complete_for_requested_scope = false;
            result.scope.omitted = self.omitted;
        }
        Ok(result)
    }

    pub(crate) fn show(
        self,
        input: &AdapterShowInput,
        publications: &Publications,
    ) -> Result<AdapterView, PortError> {
        if self
            .omitted
            .iter()
            .any(|scope| scope.scope_ref == input.adapter_id)
        {
            return Err(publications.error(ErrorCode::Unsupported, "adapter.local-provider"));
        }
        let mut found = self.adapters.into_iter().filter(|(item, _)| {
            item.id == input.adapter_id
                && input
                    .version
                    .as_ref()
                    .is_none_or(|version| version == &item.version)
        });
        let (first, _) = found
            .next()
            .ok_or_else(|| publications.error(ErrorCode::NotFound, "adapter.id"))?;
        if found.next().is_some() {
            return Err(publications.error(ErrorCode::Conflict, "adapter.ambiguous-profile"));
        }
        Ok(first)
    }

    pub(crate) fn check(
        self,
        input: &AdapterCheckInput,
        publications: &Publications,
    ) -> Result<GateResult, PortError> {
        let mut gate = GateResult {
            checks: vec![],
            checked_layers: vec![],
            unchecked_layers: vec![],
        };
        for (view, package) in self.adapters {
            if input.adapter_id.as_ref().is_some_and(|id| id != &view.id) {
                continue;
            }
            let name = format!("{}.{}", view.id, view.runtime_profile.id.0);
            let status = if view.installed {
                ConditionStatus::Satisfied
            } else if view.trust == ConditionStatus::Unknown {
                ConditionStatus::Unknown
            } else {
                ConditionStatus::Unsatisfied
            };
            let mut evidence = vec![self.lock.clone(), view.descriptor_ref];
            if view.installed
                && let Some(package) = package
                && !evidence.contains(&package)
            {
                evidence.push(package);
            }
            gate.checks.push(CheckResult {
                code: "adapter.locked_release".into(),
                status,
                subject_ref: name.clone(),
                evidence_refs: evidence,
                diagnostics: vec![],
            });
            if status == ConditionStatus::Unknown {
                gate.unchecked_layers.push(UncheckedLayer {
                    layer: name,
                    reason: "The exact release could not be verified locally.".into(),
                });
            } else {
                gate.checked_layers.push(name);
            }
        }
        for omitted in self.omitted {
            if input
                .adapter_id
                .as_ref()
                .is_some_and(|id| id != &omitted.scope_ref)
            {
                continue;
            }
            gate.checks.push(CheckResult {
                code: "adapter.local_provider".into(),
                status: ConditionStatus::NotChecked,
                subject_ref: omitted.scope_ref.clone(),
                evidence_refs: vec![self.lock.clone()],
                diagnostics: vec![],
            });
            gate.unchecked_layers.push(UncheckedLayer {
                layer: omitted.scope_ref,
                reason: omitted.reason,
            });
        }
        if gate.checks.is_empty() && input.adapter_id.is_some() {
            return Err(publications.error(ErrorCode::NotFound, "adapter.id"));
        }
        Ok(gate)
    }
}
