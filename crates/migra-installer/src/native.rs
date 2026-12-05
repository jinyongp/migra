use super::{CommandResult, Failure};
use migra_contracts::{
    Digest, EffectStatus, Nullable, OpaqueId, Retry, installer::*, release::*,
    storage::CatalogErrorCode,
};
#[cfg(unix)]
use migra_platform::unix::{catalog::ManagedDirectory, executable::RunningImage};
#[cfg(windows)]
use migra_platform::windows::{catalog::ManagedDirectory, executable::RunningImage};
use migra_platform::{
    NativeOperationId, PlatformContext, PlatformErrorCode, RelativePath, RootMode, RootOpen,
    paths::native_path, read_only::Directory,
};
use migra_release::{
    CachedReleaseError, InstallerIdentity, LocalReleaseSource, NativeMaterializationError,
    OfflineBundleError, OfflineReleaseError, ReleaseAssetError, ReleaseContext, bundle_version,
    host_target,
    native_installation::{ActivationRequest, InstallCatalog, InstallCatalogError},
    retain_verified_bundle, verify_bootstrap_release, verify_release_for_install,
};
use std::{
    fmt::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) fn execute(request: InstallerRequest, id: &OpaqueId) -> CommandResult {
    let runtime = Runtime::new(id).map_err(rejected)?;
    let request_id = request.request_id.as_ref().unwrap_or(id);
    match request.body {
        InstallerBody::Install(input) => runtime.install(input, request_id),
        InstallerBody::List(input) => runtime.list(input),
        InstallerBody::Activate(input) => runtime.activate(input, request_id),
    }
}

struct Runtime {
    home: PathBuf,
    state_path: PathBuf,
    call: ReleaseContext,
    id: OpaqueId,
}

impl Runtime {
    fn new(id: &OpaqueId) -> Result<Self, Failure> {
        let home = std::env::home_dir()
            .filter(|path| path.is_absolute())
            .ok_or_else(|| Failure::unavailable("home-directory"))?;
        let state_path = home.join(".migra");
        let call = ReleaseContext::installation(id)
            .map_err(|_| Failure::unavailable("release-context"))?;
        Ok(Self {
            home,
            state_path,
            call,
            id: id.clone(),
        })
    }

    fn state(&self, mode: RootMode) -> Result<Arc<ManagedDirectory>, Failure> {
        let directory = open(&self.state_path, mode, &self.id)
            .map_err(|_| Failure::unavailable("owner-runtime-root"))?;
        ManagedDirectory::admit(directory, &native(&self.id))
            .map(Arc::new)
            .map_err(|_| Failure::unavailable("owner-runtime-root"))
    }

    fn install(&self, input: InstallInput, request_id: &OpaqueId) -> CommandResult {
        let target =
            host_target().ok_or_else(|| rejected(Failure::unavailable("native-target")))?;
        let context = native(&self.id);
        let image = RunningImage::observe(&context)
            .map_err(|_| rejected(Failure::unavailable("running-installer-image")))?;
        let mut executable_digest = String::from("sha256:");
        for byte in image.sha256() {
            write!(&mut executable_digest, "{byte:02x}").expect("String write");
        }
        let installer = InstallerIdentity {
            version: ExactVersion(env!("CARGO_PKG_VERSION").into()),
            executable_digest: Digest(executable_digest),
        };
        let external = matches!(&input.source, InstallSourceInput::Bundle { .. });
        let directory;
        let (version, source, bootstrap) = match input.source {
            InstallSourceInput::Version { version } => {
                (Some(version), LocalReleaseSource::Cache, None)
            }
            InstallSourceInput::Bundle {
                bundle,
                bundle_sha256,
            } => {
                let path = std::path::absolute(&bundle)
                    .map_err(|_| rejected(Failure::invalid("--bundle")))?;
                let parent = path
                    .parent()
                    .ok_or_else(|| rejected(Failure::invalid("--bundle")))?;
                let filename = path
                    .file_name()
                    .ok_or_else(|| rejected(Failure::invalid("--bundle")))?;
                directory = open(parent, RootMode::ExistingReadOnly, &self.id)
                    .map_err(|_| rejected(Failure::unavailable("offline-release-bundle")))?;
                let descriptor = || RelativePath {
                    segments: vec![native_path(filename)],
                };
                let version = if bundle_sha256.is_some() {
                    None
                } else {
                    Some(
                        bundle_version(&directory, descriptor(), &self.call).map_err(|error| {
                            rejected(release_failure(CachedReleaseError::Bundle(error)))
                        })?,
                    )
                };
                (
                    version,
                    LocalReleaseSource::Bundle {
                        root: &directory,
                        descriptor: descriptor(),
                    },
                    bundle_sha256,
                )
            }
        };
        let (state, verified) = match (source, bootstrap) {
            (LocalReleaseSource::Bundle { root, descriptor }, Some(digest)) => {
                let admitted = verify_bootstrap_release(
                    root, descriptor, &digest, target, installer, &self.call,
                )
                .map_err(|error| rejected(release_failure(error)))?;
                let mode = if input.update {
                    RootMode::ExistingReadWrite
                } else {
                    RootMode::CreatePrivateIfAbsent
                };
                let state = self.state(mode).map_err(rejected)?;
                if input.update {
                    InstallCatalog::open(Arc::clone(&state), false, false, &context)
                        .map_err(|error| publication_error(error, request_id))?;
                }
                let verified = admitted
                    .retain(&state, &context, &self.call)
                    .map_err(|error| {
                        publication_error(InstallCatalogError::Materialization(error), request_id)
                    })?;
                (state, verified)
            }
            (source, _) => {
                let version =
                    version.ok_or_else(|| rejected(Failure::invalid("--bundle-sha256")))?;
                if external && !self.state_path.exists() {
                    return Err(rejected(Failure::invalid("--bundle-sha256")));
                }
                let state = self.state(RootMode::ExistingReadWrite).map_err(rejected)?;
                let verified = verify_release_for_install(
                    &state, &version, target, source, installer, &self.call,
                )
                .map_err(|error| {
                    rejected(match error {
                        CachedReleaseError::Missing if external => {
                            Failure::invalid("--bundle-sha256")
                        }
                        _ => release_failure(error),
                    })
                })?;
                (state, verified)
            }
        };
        let mut update_catalog = None;
        let mut update_bin = None;
        let mut expected = input.expected_selection_revision;
        let root_path = if input.update {
            if input.install_root.is_some() || input.bin_dir.is_some() {
                return Err(rejected(Failure::invalid("--update")));
            }
            let mut catalog = InstallCatalog::open(Arc::clone(&state), true, false, &context)
                .map_err(|error| publication_error(error, request_id))?;
            if expected.is_none()
                && let Some((activation, record)) = catalog
                    .resume_pending_activation(&self.call, &context)
                    .map_err(|error| publication_error(error, request_id))?
            {
                let mut data = install_data(record, true);
                data.activation_status = ActivationStatus::Activated;
                data.selection_revision = Nullable::Value(activation.selected.revision);
                data.previous_selection = nullable(activation.previous);
                return Ok((InstallerData::Install(data), EffectStatus::Complete));
            }
            let (active, installed) = catalog
                .selected_installation(&context)
                .map_err(|error| publication_error(error, request_id))?
                .ok_or_else(|| rejected(Failure::unavailable("default-installation")))?;
            let candidate = verified.summary();
            let proposed = semver::Version::parse(&candidate.version.0)
                .map_err(|_| rejected(Failure::invalid("--update")))?;
            let current = semver::Version::parse(&installed.version.0)
                .map_err(|_| rejected(Failure::unavailable("default-installation")))?;
            if proposed == current
                && candidate.manifest_ref.digest == active.release_manifest_ref.digest
                && candidate.executable.digest == active.executable_digest
            {
                let mut data = install_data(installed, true);
                data.activation_status = ActivationStatus::AlreadySelected;
                data.selection_revision = Nullable::Value(active.revision);
                return Ok((InstallerData::Install(data), EffectStatus::None));
            }
            if !proposed.pre.is_empty()
                || proposed.cmp_precedence(&current).is_le()
                || expected
                    .as_ref()
                    .is_some_and(|revision| revision != &active.revision)
            {
                return Err(rejected(catalog_failure(InstallCatalogError::Conflict)));
            }
            expected = Some(active.revision);
            update_bin = Some(
                Path::new(&active.entry_path.0)
                    .parent()
                    .map(Path::to_owned)
                    .ok_or_else(|| rejected(Failure::unavailable("default-installation")))?,
            );
            catalog
                .retain_installed_schema(&installed, &self.call, &context)
                .map_err(|error| publication_error(error, request_id))?;
            update_catalog = Some(catalog);
            PathBuf::from(installed.install_root.0)
        } else {
            self.root(input.install_root.as_deref()).map_err(rejected)?
        };
        self.prepare_path(
            input.install_root.as_deref(),
            &root_path,
            &[".local", "share", "migra", "installations"],
        )
        .map_err(rejected)?;
        let root = open(&root_path, RootMode::ExistingReadWrite, &self.id)
            .and_then(|directory| {
                ManagedDirectory::admit(directory, &context).map_err(|error| error.code)
            })
            .map_err(|_| rejected(Failure::unavailable("private-install-root")))?;
        if external {
            retain_verified_bundle(&state, &verified, &context).map_err(|error| {
                publication_error(InstallCatalogError::Materialization(error), request_id)
            })?;
        }
        let mut catalog = match update_catalog {
            Some(catalog) => catalog,
            None => InstallCatalog::open(state, true, true, &context)
                .map_err(|error| publication_error(error, request_id))?,
        };
        let (installed, reused) = catalog
            .install(&root, &root_path, &verified, &context)
            .map_err(|error| publication_error(error, request_id))?;
        let mut data = install_data(installed, reused);
        if input.activate || input.update {
            let activated = update_bin
                .map_or_else(|| self.activation_paths(input.bin_dir.as_deref()), Ok)
                .and_then(|bin_dir| {
                    let Nullable::Value(id) = &data.installation_id else {
                        return Err(Failure::unavailable("installation-id"));
                    };
                    match catalog.activate(ActivationRequest {
                        installation_id: id,
                        expected_selection: expected.as_ref(),
                        install_root: &root_path,
                        bin_dir: &bin_dir,
                        release: &self.call,
                        native: &context,
                    }) {
                        Ok(value) => {
                            data.activation_status = if value.reused {
                                ActivationStatus::AlreadySelected
                            } else {
                                ActivationStatus::Activated
                            };
                            data.selection_revision = Nullable::Value(value.selected.revision);
                            data.previous_selection = nullable(value.previous);
                            Ok(())
                        }
                        Err(error) => {
                            data.recovery = nullable(recovery(&error, request_id));
                            Err(catalog_failure(error))
                        }
                    }
                });
            if let Err(mut failure) = activated {
                data.activation_status = if failure.effect == EffectStatus::Unknown {
                    ActivationStatus::Unknown
                } else {
                    ActivationStatus::Rejected
                };
                if failure.effect != EffectStatus::Unknown {
                    failure.effect = EffectStatus::Partial;
                }
                return Err((failure, Some(Box::new(InstallerData::Install(data)))));
            }
        }
        Ok((InstallerData::Install(data), EffectStatus::Complete))
    }

    fn list(&self, input: InstallListInput) -> CommandResult {
        let root = self.root(input.install_root.as_deref()).map_err(rejected)?;
        let context = native(&self.id);
        let state = self.state(RootMode::ExistingReadWrite).map_err(rejected)?;
        let catalog = InstallCatalog::open(state, false, false, &context)
            .map_err(|error| rejected(catalog_failure(error)))?;
        let list = catalog
            .list(&self.state_path, &root, &context)
            .map_err(|error| rejected(catalog_failure(error)))?;
        Ok((InstallerData::List(list), EffectStatus::None))
    }

    fn activate(&self, input: ActivateInput, request_id: &OpaqueId) -> CommandResult {
        let root_path = self.root(input.install_root.as_deref()).map_err(rejected)?;
        let context = native(&self.id);
        let state = self.state(RootMode::ExistingReadWrite).map_err(rejected)?;
        let mut catalog = InstallCatalog::open(state, true, false, &context)
            .map_err(|error| rejected(catalog_failure(error)))?;
        let bin_dir = self
            .activation_paths(input.bin_dir.as_deref())
            .map_err(rejected)?;
        match catalog.activate(ActivationRequest {
            installation_id: &input.installation_id,
            expected_selection: Some(&input.if_revision),
            install_root: &root_path,
            bin_dir: &bin_dir,
            release: &self.call,
            native: &context,
        }) {
            Ok(value) => {
                let status = if value.reused {
                    ActivateStatus::AlreadySelected
                } else {
                    ActivateStatus::Activated
                };
                Ok((
                    InstallerData::Activate(ActivateData {
                        installation_id: input.installation_id,
                        activation_status: status,
                        selection: Nullable::Value(value.selected),
                        previous_selection: nullable(value.previous),
                        recovery: Nullable::Null,
                    }),
                    if value.reused {
                        EffectStatus::None
                    } else {
                        EffectStatus::Complete
                    },
                ))
            }
            Err(error) => {
                let recovery = recovery(&error, request_id);
                let failure = catalog_failure(error);
                let activation_status = if failure.effect == EffectStatus::Unknown {
                    ActivateStatus::Unknown
                } else {
                    ActivateStatus::Rejected
                };
                Err((
                    failure,
                    Some(Box::new(InstallerData::Activate(ActivateData {
                        installation_id: input.installation_id,
                        activation_status,
                        selection: Nullable::Null,
                        previous_selection: Nullable::Null,
                        recovery: nullable(recovery),
                    }))),
                ))
            }
        }
    }

    fn root(&self, supplied: Option<&str>) -> Result<PathBuf, Failure> {
        supplied.map_or_else(
            || Ok(self.home.join(".local/share/migra/installations")),
            |path| std::path::absolute(path).map_err(|_| Failure::invalid("--install-root")),
        )
    }

    fn activation_paths(&self, supplied: Option<&str>) -> Result<PathBuf, Failure> {
        let path = supplied.map_or_else(
            || Ok(self.home.join(".local/bin")),
            |path| std::path::absolute(path).map_err(|_| Failure::invalid("--bin-dir")),
        )?;
        self.prepare_path(supplied, &path, &[".local", "bin"])?;
        Ok(path)
    }

    fn prepare_path(
        &self,
        supplied: Option<&str>,
        path: &Path,
        default_parts: &[&str],
    ) -> Result<(), Failure> {
        let prepare = |path: &Path| match open(path, RootMode::ExistingReadWrite, &self.id) {
            Ok(_) => Ok(()),
            Err(PlatformErrorCode::Missing) => {
                open(path, RootMode::CreatePrivateIfAbsent, &self.id).map(|_| ())
            }
            Err(error) => Err(error),
        };
        if supplied.is_none() {
            let mut current = self.home.clone();
            for component in default_parts {
                current.push(component);
                prepare(&current)
                    .map_err(|_| Failure::unavailable("private-installation-directory"))?;
            }
        } else {
            prepare(path).map_err(|_| Failure::unavailable("private-installation-directory"))?;
        }
        Ok(())
    }
}

fn nullable<T>(value: Option<T>) -> Nullable<T> {
    value.map_or(Nullable::Null, Nullable::Value)
}

fn open(path: &Path, mode: RootMode, id: &OpaqueId) -> Result<Directory, PlatformErrorCode> {
    Directory::open(RootOpen {
        path: native_path(path.as_os_str()),
        mode,
        ctx: native(id),
    })
    .map_err(|error| error.code)
}

fn native(id: &OpaqueId) -> PlatformContext {
    const PACKAGE_BUDGET: u64 = 512 * 1024 * 1024;
    PlatformContext {
        operation_id: NativeOperationId(id.0.as_bytes().to_vec()),
        deadline_monotonic_ns: None,
        max_entries: 512,
        max_read_bytes: PACKAGE_BUDGET,
        max_write_bytes: PACKAGE_BUDGET,
        max_processes: 0,
    }
}

fn install_data(record: InstallationRecord, replayed: bool) -> InstallData {
    InstallData {
        installation_id: Nullable::Value(record.installation_id),
        version: Nullable::Value(record.version),
        target: Nullable::Value(record.target),
        digest: Nullable::Value(record.release_manifest_ref.digest.clone()),
        archive_digest: Nullable::Value(record.archive_digest),
        executable_digest: Nullable::Value(record.executable_digest),
        executable_path: Nullable::Value(record.executable_path),
        release_manifest_ref: Nullable::Value(record.release_manifest_ref),
        release_manifest_path: Nullable::Value(record.release_manifest_path),
        installation_status: InstallationStatus::Installed,
        activation_status: ActivationStatus::NotRequested,
        selection_revision: Nullable::Null,
        previous_selection: Nullable::Null,
        replayed,
        staging_evidence: vec![record.owner_receipt],
        recovery: Nullable::Null,
    }
}

fn rejected(error: Failure) -> (Failure, Option<Box<InstallerData>>) {
    (error, None)
}

fn integrity_failure(code: &'static str) -> Failure {
    Failure::phase(code, Retry::Never, 3, EffectStatus::None)
}

fn release_failure(error: CachedReleaseError) -> Failure {
    match error {
        CachedReleaseError::Bundle(
            OfflineBundleError::MissingFile
            | OfflineBundleError::UnavailableFile
            | OfflineBundleError::Admission(OfflineReleaseError::Assets(
                ReleaseAssetError::Unavailable(_),
            )),
        )
        | CachedReleaseError::Missing
        | CachedReleaseError::Unavailable => Failure::unavailable("verified-release-inputs"),
        CachedReleaseError::Denied
        | CachedReleaseError::InvalidPin
        | CachedReleaseError::Changed
        | CachedReleaseError::Bundle(_) => integrity_failure("migra.release.bundle_invalid"),
        _ => Failure::unavailable("verified-release-inputs"),
    }
}

fn catalog_failure(error: InstallCatalogError) -> Failure {
    match error {
        InstallCatalogError::Materialization(NativeMaterializationError::TrustConflict) => {
            Failure::phase(
                "migra.release.bundle_conflict",
                Retry::AfterInput,
                4,
                EffectStatus::None,
            )
        }
        InstallCatalogError::Conflict
        | InstallCatalogError::Catalog(CatalogErrorCode::Conflict)
        | InstallCatalogError::Native(
            PlatformErrorCode::IdentityChanged | PlatformErrorCode::AlreadyExists,
        ) => Failure::phase(
            "migra.release.activation_conflict",
            Retry::AfterInput,
            4,
            EffectStatus::None,
        ),
        InstallCatalogError::Unknown { .. }
        | InstallCatalogError::Materialization(NativeMaterializationError::Unknown { .. }) => {
            Failure::phase(
                "migra.release.install_publish_unknown",
                Retry::ReconcileFirst,
                6,
                EffectStatus::Unknown,
            )
        }
        InstallCatalogError::Materialization(
            NativeMaterializationError::Archive(_) | NativeMaterializationError::Integrity,
        )
        | InstallCatalogError::Integrity => integrity_failure("migra.release.archive_invalid"),
        InstallCatalogError::Catalog(CatalogErrorCode::UnsupportedProfile) => {
            Failure::unavailable("compatible-installation-catalog")
        }
        _ => Failure::unavailable("native-installation-catalog"),
    }
}

fn recovery(error: &InstallCatalogError, request_id: &OpaqueId) -> Option<RecoveryHint> {
    let (operation_id, reconcile_key) = match error {
        InstallCatalogError::Unknown {
            operation_id,
            reconcile_key,
        } => (Nullable::Value(operation_id.clone()), reconcile_key.clone()),
        InstallCatalogError::Materialization(NativeMaterializationError::Unknown {
            directory_name,
        }) => (Nullable::Null, directory_name.clone()),
        _ => return None,
    };
    Some(RecoveryHint {
        request_id: request_id.clone(),
        operation_id,
        evidence_refs: vec![],
        reconcile_key,
    })
}

fn publication_error(
    error: InstallCatalogError,
    request_id: &OpaqueId,
) -> (Failure, Option<Box<InstallerData>>) {
    let recovery = recovery(&error, request_id);
    let failure = catalog_failure(error);
    let data = recovery.map(|hint| {
        InstallerData::Install(InstallData {
            installation_id: Nullable::Null,
            version: Nullable::Null,
            target: Nullable::Null,
            digest: Nullable::Null,
            archive_digest: Nullable::Null,
            executable_digest: Nullable::Null,
            executable_path: Nullable::Null,
            release_manifest_ref: Nullable::Null,
            release_manifest_path: Nullable::Null,
            installation_status: InstallationStatus::Unknown,
            activation_status: ActivationStatus::NotRequested,
            selection_revision: Nullable::Null,
            previous_selection: Nullable::Null,
            replayed: false,
            staging_evidence: vec![],
            recovery: Nullable::Value(hint),
        })
    });
    (failure, data.map(Box::new))
}
