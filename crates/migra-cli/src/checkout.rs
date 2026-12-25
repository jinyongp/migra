//! `migra init` in a folder that already has `migra.toml`, such as a new
//! checkout of a repository. The folder is connected to its project. A Migra
//! home that does not know the project yet registers it first.
use crate::{
    build_artifacts as objects, build_command,
    environment_outcome::Progress,
    initialization_command::{Folder, Stage, Wanted, create, native},
    local_errors,
    local_initialization::{self, LocalInitializationHost, open_roots},
    local_project_session::{self, Access, Session},
    lock_command, lock_file, lock_update, project_config,
    worktree_links::{self, Change},
};
use migra_app::foundation::{CallContext, PortError};
use migra_authoring::initialization::BuiltinProjectTemplate;
use migra_contracts::{
    self as w, ArtifactRef, Nullable, OpaqueId,
    cli::{AbsolutePath, FileResult, InitData, InitInput},
    codec::CodecFailure,
    commands::CodecError,
    documents::PROJECT_FILENAME,
    initialization_journal::project_catalog_location,
    registry::BuiltinRegistry,
    storage::{CatalogError, CatalogViewKind, ExpectedRevision, ProjectInitializationReservation},
    worktree_links::Link,
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault,
    local_roots::LocalRootMode,
};
use migra_platform::{PlatformError, PlatformErrorCode, RootMode, input::ExplicitInputs};
use migra_store::{
    initialization::{
        InitializationReservationObservation, completion::InitialCompletionObservation,
    },
    native_catalog::{
        BuiltinCatalogProfile, NativeCatalogMode, NativeCatalogOutcome, NativeCatalogRegistration,
        recorded_creation,
    },
};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

/// Where a Migra home keeps the projects that it registered for a checkout.
const REGISTRATIONS: &str = "registrations";

/// A folder with `migra.toml` that `init` did not create itself.
pub(crate) struct Checkout {
    project: OpaqueId,
}

/// What this home knows about an `init` in one folder.
enum Slot {
    Free,
    /// It started and can go on with the files that are there.
    Unfinished,
    Finished,
    Linked,
}

/// The project that the folder belongs to already, or none if `init` creates
/// or finishes a project here.
pub(crate) async fn find<E: Fn(CodecFailure) -> CodecError, R: Read + Send>(
    registry: &BuiltinRegistry<E>,
    inputs: &ExplicitInputs<R>,
    folder: &Folder<'_>,
    input: &InitInput,
) -> Result<Option<Checkout>, PortError> {
    let publications = folder.publications;
    let error = |code, label| publications.error(code, label);
    let config = folder.directory.join(PROJECT_FILENAME);
    if std::fs::symlink_metadata(&config).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(None);
    }
    if matches!(slot(folder).await?, Slot::Unfinished | Slot::Finished) {
        return Ok(None);
    }
    let project = inputs
        .file(&config, objects::MAX_BYTES)
        .ok()
        .and_then(|bytes| project_config::parse(&bytes))
        .ok_or_else(|| error(ErrorCode::InvalidInput, "project.config"))?
        .project_id;
    if (input.project_id.as_ref()).is_some_and(|expected| *expected != project) {
        return Err(error(ErrorCode::Conflict, "project.config-identity"));
    }
    if input.name.is_some() {
        // A name is only written into a new file.
        return Err(error(ErrorCode::InvalidInput, "project.config-exists"));
    }
    match inputs.file(&folder.directory.join(lock_file::FILE), objects::MAX_BYTES) {
        Ok(bytes) => {
            lock_file::parse(registry, &project.0, bytes)
                .map_err(|(code, label)| error(code, label))?;
        }
        Err(failure) if failure.code == PlatformErrorCode::Missing => {}
        Err(failure) => {
            return Err(error(
                local_errors::native(&failure.code),
                "lock.worktree-file",
            ));
        }
    }
    Ok(Some(Checkout { project }))
}

async fn slot(folder: &Folder<'_>) -> Result<Slot, PortError> {
    let Folder {
        directory,
        state,
        call,
        publications,
    } = *folder;
    let host = LocalInitializationHost::open_history(
        native(directory),
        native(state),
        call.clone(),
        None,
        |fault: LocalAuthorizationFault, _: &CallContext| {
            publications.error(local_errors::policy(&fault), "local.owner-policy")
        },
        |fault: AuthorizationFault, _: &CallContext| {
            publications.error(fault.code, "local.initialization-policy")
        },
    )
    .await;
    let failed = |code| publications.error(code, "local.initialization-host");
    let host = match host.map_err(|failure| local_errors::host(&failure)) {
        Ok(host) => host,
        // This home has no project at all yet.
        Err(ErrorCode::NotFound) => return Ok(Slot::Free),
        Err(code) => return Err(failed(code)),
    };
    let roots = host.roots();
    let links = worktree_links::list(roots, call).map_err(failed)?;
    if (links.iter()).any(|link| link.linked && link.source_root.0 == roots.source_id().as_str()) {
        return Ok(Slot::Linked);
    }
    let context = (host.authorize().await).map_err(|cause| failed(local_errors::host(&cause)))?;
    let diagnostics = publications.store(&context.actor.policy, call)?;
    let journal =
        (host.history(diagnostics).await).map_err(|cause| failed(local_errors::host(&cause)))?;
    let original = match journal.observe(call)? {
        InitializationReservationObservation::NotRecorded => return Ok(Slot::Free),
        InitializationReservationObservation::Reserved { original, .. } => original,
        _ => return Err(failed(ErrorCode::Unavailable)),
    };
    match journal.observe_completion(call) {
        Ok(InitialCompletionObservation::Completed { .. }) => Ok(Slot::Finished),
        Ok(_) if owns_files(&original, directory) => Ok(Slot::Unfinished),
        // An `init` that stopped here before it wrote any file.
        Ok(_) => Ok(Slot::Free),
        Err(_) => Err(failed(ErrorCode::Unavailable)),
    }
}

/// Whether the project files in `directory` can be from the `init` that made
/// this reservation.
fn owns_files(original: &ProjectInitializationReservation, directory: &Path) -> bool {
    let files = || {
        let template = BuiltinProjectTemplate::new().ok()?;
        let profile = w::semantic_json::artifact_ref(template.profile()).ok()?;
        let project = w::raw_core::identity(&original.project_id).ok()?;
        (profile == original.template_profile).then_some(())?;
        (template.prepare(&project, "local", original.name.as_deref())).ok()
    };
    files().is_some_and(|prepared| {
        prepared.files().iter().all(|file| {
            let name = file.path.segments.iter().map(|name| name.as_str());
            match std::fs::read(directory.join(name.collect::<PathBuf>())) {
                Ok(bytes) => bytes == file.bytes,
                Err(error) => error.kind() == std::io::ErrorKind::NotFound,
            }
        })
    })
}

impl Checkout {
    /// Connects the folder. Every step can run again after an interruption.
    pub(crate) async fn connect<E: Fn(CodecFailure) -> CodecError>(
        self,
        registry: &BuiltinRegistry<E>,
        folder: &Folder<'_>,
        request: Option<&OpaqueId>,
        stage: &mut Stage,
    ) -> Result<InitData, PortError> {
        let Folder {
            directory,
            state,
            call,
            publications,
        } = *folder;
        let error = |code, label| publications.error(code, label);
        let (anchor, registered) = self.registered(folder, stage).await?;
        let linked = self.link(folder, &anchor, request, stage).await?;
        let access = Access::UpdateLock;
        let Session { owner, stores, .. } = local_project_session::open(
            native(directory),
            native(state),
            call.clone(),
            publications,
            access,
        )
        .await?;
        let roots = owner.roots();
        let observe = |name| {
            lock_file::observe(roots, name, call)
                .map_err(|code| error(code, "project.checkout-file"))
        };
        let lock = lock_command::read_lock(registry, roots, &stores, call, publications).await?;
        let locked = &lock.record.payload;
        let writes_lock = observe(lock_file::FILE)?.is_none();
        if writes_lock {
            stage.no_effects = false;
            let folder_lock: c::OperationId = StandardScalars
                .identity("folder-lock-file".into())
                .expect("fixed operation");
            let operation = objects::address(
                &folder_lock,
                roots.worktree_id().as_str(),
                call.correlation_id.as_str(),
            );
            let mut progress = Progress::default();
            let pin = build_command::retain(
                &stores,
                &operation,
                locked,
                call,
                publications,
                &mut progress,
            )
            .await?;
            lock_update::write_file(
                &stores,
                roots,
                &operation,
                &lock.record,
                (&lock.bytes, ExpectedRevision::Absent {}),
                pin,
                progress.reporting(call, publications),
            )
            .await?;
        }
        lock_file::check(registry, &stores, roots, locked, call, publications)?;

        let mut files = Vec::new();
        let mut revisions = Vec::new();
        for (name, kind) in [
            (PROJECT_FILENAME, "configuration"),
            (lock_file::FILE, "lock"),
        ] {
            let file = observe(name)?
                .ok_or_else(|| error(ErrorCode::Conflict, "project.checkout-file"))?;
            files.push(FileResult {
                path: absolute(&directory.join(name), publications)?,
                blob: crate::archive_file::blob_ref(&file.bytes),
                kind: kind.into(),
                created: writes_lock && name == lock_file::FILE,
                source_ref: Nullable::Value(anchor.clone()),
            });
            revisions.push(file.revision);
        }
        let lock_revision = revisions.pop().expect("two files");
        stage.completed = true;
        stage.replay = !(registered || linked || writes_lock);
        stage.receipt = Some(anchor);
        let pinned = lock.document.cli.is_some();
        Ok(InitData {
            project_id: self.project,
            files,
            config_revision: revisions.pop().expect("two files"),
            lock_revision: Nullable::Value(lock_revision),
            execution_eligible: pinned,
            missing_pins: if pinned {
                vec![]
            } else {
                vec!["cli.release".into()]
            },
        })
    }

    /// The creation receipt of the project in this home, and whether this call
    /// registered the project.
    async fn registered(
        &self,
        folder: &Folder<'_>,
        stage: &mut Stage,
    ) -> Result<(ArtifactRef, bool), PortError> {
        let publications = folder.publications;
        let error = |code| publications.error(code, "project.registration");
        // A newer Migra starts a new registration instead of an old one's rest.
        let template = BuiltinProjectTemplate::new()
            .ok()
            .and_then(|template| w::semantic_json::artifact_ref(template.profile()).ok())
            .ok_or_else(|| error(ErrorCode::Internal))?;
        let key = w::codec::canonical_json(
            "migra/project-registration/1/jcs-rfc8785-v1",
            &serde_json::json!({"project": self.project, "template": template.digest}),
        )
        .map_err(|_| error(ErrorCode::InvalidInput))?;
        let name = &key.digest.0[7..];
        let own = Folder {
            directory: &folder.state.join(REGISTRATIONS).join(name),
            ..*folder
        };
        let known = |found: Option<ArtifactRef>| found.map(|receipt| (receipt, false));
        let finished = !own.directory.is_dir() || !matches!(slot(&own).await?, Slot::Unfinished);
        if finished && let Some(found) = known(self.recorded(folder)?) {
            return Ok(found);
        }

        stage.no_effects = false;
        let call = folder.call;
        let roots = open_roots(
            native(folder.directory),
            native(folder.state),
            LocalRootMode::Initialize,
            call,
        )
        .map_err(|failure| error(local_errors::host(&failure)))?;
        let platform = || local_initialization::native(call);
        let failed = |failure: PlatformError| error(local_errors::native(&failure.code));
        // Checkouts of one project can start at the same time in a new home.
        let _alone = worktree_links::waiting(call, || {
            roots.state().acquire_resource_writer(name, &platform())
        })
        .map_err(error)?;
        let recorded = self.recorded(folder)?;
        if finished && let Some(found) = known(recorded.clone()) {
            return Ok(found);
        }
        roots
            .state()
            .open_private_child(REGISTRATIONS, RootMode::CreatePrivateIfAbsent, &platform())
            .and_then(|child| {
                child.open_private_child(name, RootMode::CreatePrivateIfAbsent, &platform())
            })
            .map_err(failed)?;
        let wanted = Wanted {
            project_id: Some(
                w::raw_core::identity(&self.project).map_err(|_| error(ErrorCode::InvalidInput))?,
            ),
            name: None,
            replacement: None,
        };
        let mut request = Some(OpaqueId(format!("registration:{name}")));
        let mut created = Stage::default();
        match (
            create(&own, wanted, &mut request, &mut created).await,
            recorded,
        ) {
            (Ok(_), _) => match created.receipt {
                Some(receipt) => Ok((receipt, !created.replay)),
                None => Err(error(ErrorCode::IntegrityFailed)),
            },
            // Another folder created the project after this one had stopped.
            (Err(_), Some(receipt)) => Ok((receipt, false)),
            (Err(failure), None) => Err(failure),
        }
    }

    /// The creation receipt of the project, if this home has the project.
    fn recorded(&self, folder: &Folder<'_>) -> Result<Option<ArtifactRef>, PortError> {
        let publications = folder.publications;
        let error = |code| publications.error(code, "project.registration");
        let roots = match open_roots(
            native(folder.directory),
            native(folder.state),
            LocalRootMode::ReadOnly,
            folder.call,
        )
        .map_err(|failure| local_errors::host(&failure))
        {
            Ok(roots) => roots,
            Err(ErrorCode::NotFound) => return Ok(None),
            Err(code) => return Err(error(code)),
        };
        let catalog = |failure: CatalogError| error(local_errors::catalog(&failure.code));
        let location =
            project_catalog_location(&self.project).map_err(|_| error(ErrorCode::InvalidInput))?;
        let creation = recorded_creation(roots.state().clone(), &location, folder.call);
        if creation
            .map_err(catalog)?
            .is_none_or(|created| created.unused)
        {
            return Ok(None);
        }
        let registration = NativeCatalogRegistration {
            root: roots.state().clone(),
            location,
            scope: CatalogViewKind::Project {
                project_id: self.project.clone(),
            },
            profile: BuiltinCatalogProfile::new(roots.state().profile_id())
                .map_err(|_| error(ErrorCode::Internal))?
                .profile()
                .clone(),
        };
        match registration.open(NativeCatalogMode::ExistingReadOnly, folder.call) {
            NativeCatalogOutcome::Opened(opened) => {
                let receipt = opened.creation_receipt(folder.call).map_err(catalog)?;
                receipt
                    .map(Some)
                    .ok_or_else(|| error(ErrorCode::IntegrityFailed))
            }
            NativeCatalogOutcome::Rejected { error } => Err(catalog(error)),
            NativeCatalogOutcome::Unknown { .. } => Err(error(ErrorCode::Unavailable)),
        }
    }

    /// Links the folder to the project. Returns whether that changed anything.
    async fn link(
        &self,
        folder: &Folder<'_>,
        anchor: &ArtifactRef,
        request: Option<&OpaqueId>,
        stage: &mut Stage,
    ) -> Result<bool, PortError> {
        let Folder {
            directory,
            state,
            call,
            publications,
        } = *folder;
        let error = |code| publications.error(code, "project.checkout-link");
        let roots = open_roots(
            native(directory),
            native(state),
            LocalRootMode::Existing,
            call,
        )
        .map_err(|failure| error(local_errors::host(&failure)))?;
        let path = absolute(directory, publications)?;
        let links = worktree_links::list(&roots, call).map_err(error)?;
        let own = (links.iter()).find(|link| link.source_root.0 == roots.source_id().as_str());
        let created_in = (links.iter())
            .find(|link| link.anchor == *anchor)
            .map(|link| link.primary_root.clone());
        let wanted = Link {
            project: self.project.clone(),
            anchor: anchor.clone(),
            primary_root: match created_in {
                Some(path) => path,
                None => absolute(&state.join(REGISTRATIONS), publications)?,
            },
            source_root: OpaqueId(roots.source_id().as_str().into()),
            worktree: OpaqueId(roots.worktree_id().as_str().into()),
            path: path.clone(),
            revision: w::Revision(String::new()),
            linked: true,
        };
        let meaning = w::codec::canonical_json(
            "migra/worktree-request/1/jcs-rfc8785-v1",
            &serde_json::json!({"command": "init", "project": self.project, "input": path}),
        )
        .map_err(|_| error(ErrorCode::InvalidInput))?
        .digest;
        let replayed = match request {
            Some(id) => (worktree_links::replay(&roots, call, id, &meaning))
                .map_err(error)?
                .is_some(),
            None => false,
        };
        if own.is_some_and(|link| worktree_links::same(link, &wanted)) {
            return Ok(false);
        }
        if replayed {
            // The folder was unlinked after this request had linked it.
            return Err(error(ErrorCode::Conflict));
        }
        worktree_links::change(
            &roots,
            call,
            request,
            &meaning,
            Change::Link(wanted),
            own.map(|link| &link.revision),
            async { worktree_links::match_project(&roots, &self.project, call) },
        )
        .await
        .map_err(|(code, unknown)| {
            stage.no_effects &= !unknown;
            error(code)
        })?;
        stage.no_effects = false;
        Ok(true)
    }
}

fn absolute(
    path: &Path,
    publications: &crate::initialization_command::Publications,
) -> Result<AbsolutePath, PortError> {
    path.to_str()
        .map(|path| AbsolutePath(path.into()))
        .ok_or_else(|| publications.error(ErrorCode::Unsupported, "output.path-encoding"))
}
