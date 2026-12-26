//! Local NTFS storage for user-owned runtime and project records.
use super::*;
use migra_platform_sys::windows as native;
use std::sync::Arc;

mod directory_stage;
pub use directory_stage::StagedDirectory;

const PROFILE: &str = "windows-ntfs-write-through";
const SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];

pub type CatalogDirectory = ManagedDirectory;
pub type ResourceWriterGuard = ResourceGuard;
pub type ResourceReaderGuard = ResourceGuard;

pub struct ManagedDirectory {
    pub(super) root: Directory,
    _ancestors: Vec<File>,
    owner: File,
    sid: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct OwnerObservation {
    pub directory: NativeObjectKey,
    pub owner_sid: Vec<u8>,
    pub creation_time: u64,
    pub writable_handle: bool,
    pub filesystem_profile: &'static str,
}

pub struct CatalogFile {
    root: Arc<ManagedDirectory>,
    guard: ResourceGuard,
    alone: bool,
    _main: File,
    _readonly_sidecars: Vec<File>,
    key: NativeObjectKey,
    path: PathBuf,
    name: String,
}

pub struct SqliteTargetFile {
    root: Arc<ManagedDirectory>,
    _pin: File,
    key: NativeObjectKey,
    pub creation_time: u64,
    path: PathBuf,
    name: String,
}

impl SqliteTargetFile {
    pub fn sqlite_path(&self) -> &Path {
        &self.path
    }
    pub fn identity(&self) -> &NativeObjectKey {
        &self.key
    }

    pub fn recheck(&self, ctx: &PlatformContext) -> Result<(), PlatformError> {
        self.root.observe_owner(ctx)?;
        if self.root.regular_key(&self.name, ctx)? != self.key {
            return Err(failure(
                ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        self.root.check_sidecars(&self.name, ctx)
    }
}

pub struct CatalogStage {
    root: Arc<ManagedDirectory>,
    guard: ResourceGuard,
    key: NativeObjectKey,
    name: String,
    path: PathBuf,
    destination: String,
    ctx: PlatformContext,
}

impl ManagedDirectory {
    /// Admit an existing user-owned file. SQLite owns the journal and locking.
    pub fn sqlite_target(
        self: &Arc<Self>,
        relative_name: &str,
        ctx: &PlatformContext,
    ) -> Result<SqliteTargetFile, PlatformError> {
        let phase = PlatformPhase::BeforeOpen;
        let name = catalog_name(relative_name, ctx)?;
        self.observe_owner(ctx)?;
        let units: Vec<_> = name.encode_utf16().collect();
        let pin = native::pin_file_identity(&self.root.handle, &units)
            .map_err(|cause| io_failure(ctx, phase, cause))?;
        let key = self.private_regular(&pin, ctx)?;
        let creation_time = pin
            .metadata()
            .map_err(|cause| io_failure(ctx, phase, cause))?
            .creation_time();
        let file = SqliteTargetFile {
            root: Arc::clone(self),
            _pin: pin,
            key,
            creation_time,
            path: self.root.path.join(name),
            name: name.into(),
        };
        file.recheck(ctx)?;
        Ok(file)
    }

    pub fn owned_files(
        &self,
        ctx: &PlatformContext,
    ) -> Result<super::source::SourceDirectory, PlatformError> {
        self.observe_owner(ctx)?;
        let root = &self.root;
        let handle = root
            .handle
            .try_clone()
            .map_err(|cause| io_failure(ctx, PlatformPhase::Opened, cause))?;
        super::source::SourceDirectory::admit(
            Directory {
                handle,
                key: root.key.clone(),
                path: root.path.clone(),
                writable: root.writable,
            },
            ctx,
        )
    }

    pub fn admit(root: Directory, ctx: &PlatformContext) -> Result<Self, PlatformError> {
        let phase = PlatformPhase::Opened;
        live(ctx, phase)?;
        let io = |cause| io_failure(ctx, phase, cause);
        let (drive, segments) = absolute_components(&root.path, u64::MAX).map_err(io)?;
        let (last, parents) = segments
            .split_last()
            .ok_or_else(|| failure(ctx, phase, PlatformErrorCode::InvalidPath))?;
        let mut pins = Vec::with_capacity(segments.len() + 1);
        let mut current = open_drive(&drive, false).map_err(io)?;
        for segment in parents {
            let child = native::pin_directory(&current, segment).map_err(io)?;
            attribute_check(&child).map_err(io)?;
            pins.push(current);
            current = child;
        }
        let pinned = native::pin_directory(&current, last).map_err(io)?;
        attribute_check(&pinned).map_err(io)?;
        let owner = native::open_metadata(&current, last, true).map_err(io)?;
        if identity(&pinned, ctx)? != root.key || identity(&owner, ctx)? != root.key {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        if !native::local_ntfs(&pinned).map_err(io)? {
            return Err(failure(ctx, phase, PlatformErrorCode::Unsupported));
        }
        let sid = native::private_owner(&owner, true).map_err(io)?;
        pins.extend([current, pinned]);
        Ok(Self {
            root,
            _ancestors: pins,
            owner,
            sid,
        })
    }

    pub fn profile_id(&self) -> &'static str {
        PROFILE
    }

    pub(super) fn resolved_path(&self) -> &Path {
        &self.root.path
    }

    pub fn observe_owner(&self, ctx: &PlatformContext) -> Result<OwnerObservation, PlatformError> {
        let phase = PlatformPhase::Opened;
        live(ctx, phase)?;
        let io = |cause| io_failure(ctx, phase, cause);
        let directory = identity(&self.owner, ctx)?;
        let owner_sid = native::private_owner(&self.owner, true).map_err(io)?;
        if self.root.key != directory || self.sid != owner_sid {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        Ok(OwnerObservation {
            directory,
            owner_sid,
            creation_time: self.owner.metadata().map_err(io)?.creation_time(),
            writable_handle: self.root.writable,
            filesystem_profile: PROFILE,
        })
    }

    pub fn sync_metadata(&self, ctx: &PlatformContext) -> Result<NativeDurability, PlatformError> {
        self.observe_owner(ctx)?;
        self.root
            .handle
            .sync_all()
            .map_err(|cause| io_failure(ctx, PlatformPhase::Synced, cause))?;
        self.observe_owner(ctx)?;
        Ok(NativeDurability::Confirmed {
            profile_id: PROFILE.as_bytes().into(),
        })
    }

    pub fn read_file(&self, request: ReadOpen<Identity>) -> Result<OpenFile, PlatformError> {
        self.observe_owner(&request.ctx)?;
        self.root.read(request)
    }

    pub fn private_input(
        &self,
        request: ReadOpen<Identity>,
    ) -> Result<PrivateFileRead, PlatformError> {
        self.observe_owner(&request.ctx)?;
        self.root.private_input(request)
    }

    /// Write one owner-only file, replacing a file of that name in one step.
    /// The previous content is not kept anywhere, unlike the revision-checked
    /// writes of `owned_files`, so this fits a file that holds a secret.
    pub fn write_private_file(
        &self,
        file: &str,
        bytes: &[u8],
        ctx: PlatformContext,
    ) -> Result<(), PlatformError> {
        self.observe_owner(&ctx)?;
        let name = private_name(file, &ctx)?;
        let mut stage = self.root.stage_file(ctx)?;
        let written = (|| {
            stage.append(0, bytes)?;
            stage
                .file
                .sync_all()
                .and_then(|()| native::rename_replacing(&stage.file, &self.root.handle, &name))
                .map_err(|cause| io_failure(&stage.ctx, PlatformPhase::Staged, cause))
        })();
        if written.is_err() {
            // Nothing refers to the staged content yet, which may be a secret.
            let _ = native::delete_on_close(&stage.file);
        }
        written
    }

    /// Remove a file written by `write_private_file`, if it is there.
    pub fn remove_private_file(
        &self,
        file: &str,
        ctx: &PlatformContext,
    ) -> Result<(), PlatformError> {
        let phase = PlatformPhase::BeforeOpen;
        self.observe_owner(ctx)?;
        private_name(file, ctx)?;
        if !self.root.writable {
            return Err(failure(ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        match std::fs::remove_file(self.root.path.join(file)) {
            Err(cause) if cause.kind() != std::io::ErrorKind::NotFound => {
                Err(io_failure(ctx, phase, cause))
            }
            _ => Ok(()),
        }
    }

    pub fn sync_member(
        &self,
        relative: RelativePath,
        snapshot: OpenFile,
        ctx: &PlatformContext,
    ) -> Result<(), PlatformError> {
        let phase = PlatformPhase::Synced;
        self.observe_owner(ctx)?;
        if !self.root.writable {
            return Err(failure(ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        paths::validate_relative(&relative, paths::Encoding::Windows)
            .map_err(|_| failure(ctx, phase, PlatformErrorCode::InvalidPath))?;
        let [NativePath::Windows { utf16 }] = relative.segments.as_slice() else {
            return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
        };
        let previous = snapshot.observe()?.change;
        drop(snapshot);
        let io = |cause| io_failure(ctx, phase, cause);
        let file = native::open_for_sync(&self.root.handle, utf16).map_err(io)?;
        self.private_regular(&file, ctx)?;
        if file_state(&file, ctx)? != previous {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        file.sync_all().map_err(io)?;
        if file_state(&file, ctx)? != previous {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        Ok(())
    }

    pub fn open_directory(
        &self,
        relative: RelativePath,
        ctx: &PlatformContext,
    ) -> Result<Directory, PlatformError> {
        use std::os::windows::ffi::OsStringExt;
        let phase = PlatformPhase::BeforeOpen;
        self.observe_owner(ctx)?;
        paths::validate_relative(&relative, paths::Encoding::Windows)
            .map_err(|_| failure(ctx, phase, PlatformErrorCode::InvalidPath))?;
        if relative.segments.len() as u64 > ctx.max_entries {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let io = |cause| io_failure(ctx, phase, cause);
        let mut handle = self.root.handle.try_clone().map_err(io)?;
        let mut path = self.root.path.clone();
        for part in relative.segments {
            let NativePath::Windows { utf16 } = part else {
                return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
            };
            live(ctx, phase)?;
            handle = native::open_metadata(&handle, &utf16, true).map_err(io)?;
            attribute_check(&handle).map_err(io)?;
            if native::private_owner(&handle, true).map_err(io)? != self.sid {
                return Err(failure(ctx, phase, PlatformErrorCode::PermissionDenied));
            }
            path.push(std::ffi::OsString::from_wide(&utf16));
        }
        let key = identity(&handle, ctx)?;
        Ok(Directory {
            handle,
            path,
            key,
            writable: false,
        })
    }

    pub fn open_private_child(
        &self,
        name: &str,
        mode: RootMode,
        ctx: &PlatformContext,
    ) -> Result<Self, PlatformError> {
        use std::os::windows::ffi::OsStrExt;
        self.observe_owner(ctx)?;
        let relative = RelativePath {
            segments: vec![NativePath::Windows {
                utf16: name.encode_utf16().collect(),
            }],
        };
        paths::validate_relative(&relative, paths::Encoding::Windows).map_err(|_| {
            failure(
                ctx,
                PlatformPhase::BeforeOpen,
                PlatformErrorCode::InvalidPath,
            )
        })?;
        if mode != RootMode::ExistingReadOnly && !self.root.writable {
            return Err(failure(
                ctx,
                PlatformPhase::BeforeOpen,
                PlatformErrorCode::PermissionDenied,
            ));
        }
        let child = Directory::open(RootOpen {
            path: NativePath::Windows {
                utf16: self
                    .root
                    .path
                    .join(name)
                    .as_os_str()
                    .encode_wide()
                    .collect(),
            },
            mode,
            ctx: copy_context(ctx),
        })?;
        Self::admit(child, ctx)
    }

    pub fn acquire_resource_writer(
        &self,
        subject_digest: &str,
        ctx: &PlatformContext,
    ) -> Result<ResourceGuard, PlatformError> {
        self.observe_owner(ctx)?;
        self.root.acquire_resource_guard(subject_digest, true, ctx)
    }

    pub fn acquire_resource_reader(
        &self,
        subject_digest: &str,
        ctx: &PlatformContext,
    ) -> Result<ResourceGuard, PlatformError> {
        self.observe_owner(ctx)?;
        self.root.acquire_resource_guard(subject_digest, false, ctx)
    }

    pub fn stage_file(&self, ctx: PlatformContext) -> Result<StagedFile, PlatformError> {
        self.observe_owner(&ctx)?;
        self.root.stage_file(ctx)
    }

    pub fn publish_file(
        &self,
        staged: StagedFile,
        relative: RelativePath,
    ) -> FsMutation<PublishedEntry<Identity>> {
        if let Err(error) = self.observe_owner(&staged.ctx) {
            return FsMutation::Rejected { error };
        }
        staged.publish(&self.root, relative)
    }

    fn regular_key(
        &self,
        name: &str,
        ctx: &PlatformContext,
    ) -> Result<NativeObjectKey, PlatformError> {
        let units: Vec<_> = name.encode_utf16().collect();
        let file = native::open_metadata(&self.root.handle, &units, false)
            .map_err(|cause| io_failure(ctx, PlatformPhase::Opened, cause))?;
        self.private_regular(&file, ctx)
    }

    fn private_regular(
        &self,
        file: &File,
        ctx: &PlatformContext,
    ) -> Result<NativeObjectKey, PlatformError> {
        self.check_regular(file, ctx, |file| native::private_owner(file, false))
    }

    fn check_regular(
        &self,
        file: &File,
        ctx: &PlatformContext,
        private_owner: impl FnOnce(&File) -> std::io::Result<Vec<u8>>,
    ) -> Result<NativeObjectKey, PlatformError> {
        let phase = PlatformPhase::Opened;
        let io = |cause| io_failure(ctx, phase, cause);
        let metadata = attribute_check(file).map_err(io)?;
        if !metadata.is_file()
            || native::file_links(file).map_err(io)? != 1
            || private_owner(file).map_err(io)? != self.sid
        {
            return Err(failure(ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        identity(file, ctx)
    }

    pub fn open_existing(
        self: &Arc<Self>,
        relative_name: &str,
        read_only: bool,
        ctx: &PlatformContext,
    ) -> Result<CatalogFile, PlatformError> {
        let phase = PlatformPhase::BeforeOpen;
        let key = self.published_key(relative_name, read_only, ctx)?;
        let guard = self
            .root
            .acquire_resource_guard(
                &catalog_scope(relative_name),
                false,
                &PlatformContext {
                    max_write_bytes: 0,
                    ..copy_context(ctx)
                },
            )
            .map_err(|error| {
                if error.code == PlatformErrorCode::Missing {
                    failure(ctx, phase, PlatformErrorCode::Corrupt)
                } else {
                    error
                }
            })?;
        self.open_catalog(relative_name, read_only, key, guard, false, ctx)
    }

    /// Opens a catalog for writing while no other command has it. The others
    /// find it busy until [`CatalogFile::share`].
    pub fn open_alone(
        self: &Arc<Self>,
        relative_name: &str,
        ctx: &PlatformContext,
    ) -> Result<CatalogFile, PlatformError> {
        let key = self.published_key(relative_name, false, ctx)?;
        let guard = self
            .root
            .acquire_resource_guard(&catalog_scope(relative_name), true, ctx)?;
        self.open_catalog(relative_name, false, key, guard, true, ctx)
    }

    /// Existence is checked before the coordination file is looked up. A missing
    /// catalog is a distinct result from a published catalog missing its guard.
    fn published_key(
        &self,
        relative_name: &str,
        read_only: bool,
        ctx: &PlatformContext,
    ) -> Result<NativeObjectKey, PlatformError> {
        let name = catalog_name(relative_name, ctx)?;
        self.observe_owner(ctx)?;
        if !read_only && !self.root.writable {
            return Err(failure(
                ctx,
                PlatformPhase::BeforeOpen,
                PlatformErrorCode::PermissionDenied,
            ));
        }
        self.regular_key(name, ctx)
    }

    fn open_catalog(
        self: &Arc<Self>,
        name: &str,
        read_only: bool,
        key: NativeObjectKey,
        guard: ResourceGuard,
        alone: bool,
        ctx: &PlatformContext,
    ) -> Result<CatalogFile, PlatformError> {
        let phase = PlatformPhase::BeforeOpen;
        let units: Vec<_> = name.encode_utf16().collect();
        let main = native::pin_file_identity(&self.root.handle, &units)
            .map_err(|cause| io_failure(ctx, phase, cause))?;
        if self.private_regular(&main, ctx)? != key {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        let mut readonly_sidecars = Vec::new();
        if read_only {
            for suffix in ["-wal", "-shm"] {
                let units: Vec<_> = format!("{name}{suffix}").encode_utf16().collect();
                let file =
                    native::pin_file_identity(&self.root.handle, &units).map_err(|cause| {
                        let error = io_failure(ctx, phase, cause);
                        if error.code == PlatformErrorCode::Missing {
                            failure(ctx, phase, PlatformErrorCode::Unsupported)
                        } else {
                            error
                        }
                    })?;
                self.check_regular(&file, ctx, native::private_sqlite_sidecar)?;
                readonly_sidecars.push(file);
            }
        }
        let file = CatalogFile {
            root: Arc::clone(self),
            guard,
            alone,
            _main: main,
            _readonly_sidecars: readonly_sidecars,
            key,
            path: self.root.path.join(name),
            name: name.into(),
        };
        file.recheck(ctx)?;
        Ok(file)
    }

    /// SQLite deletes these files when a transaction ends or the last connection
    /// closes, which another process may do at this moment. One that goes counts
    /// as missing.
    fn check_sidecars(&self, name: &str, ctx: &PlatformContext) -> Result<(), PlatformError> {
        for suffix in SIDECARS {
            let units: Vec<_> = format!("{name}{suffix}").encode_utf16().collect();
            let file = match native::open_metadata(&self.root.handle, &units, false) {
                Ok(file) => file,
                Err(cause) if native::delete_pending(&cause) => continue,
                Err(cause) => match io_failure(ctx, PlatformPhase::Opened, cause) {
                    error if error.code == PlatformErrorCode::Missing => continue,
                    error => return Err(error),
                },
            };
            if let Err(error) = self.check_regular(&file, ctx, native::private_sqlite_sidecar)
                && !native::deleted(&file).unwrap_or(false)
            {
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn stage(
        self: &Arc<Self>,
        relative_name: &str,
        ctx: &PlatformContext,
    ) -> Result<CatalogStage, PlatformError> {
        let phase = PlatformPhase::Staged;
        let destination = catalog_name(relative_name, ctx)?;
        if ctx.max_entries < 4 {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let guard = self.acquire_resource_writer(&catalog_scope(destination), ctx)?;
        let mut random = [0u8; 16];
        crate::startup::random_bytes(&mut random, ctx)?;
        let name = format!(".migra-catalog-stage-{:032x}", u128::from_le_bytes(random));
        let units: Vec<_> = name.encode_utf16().collect();
        let file = native::create_private_file(&self.root.handle, &units)
            .map_err(|cause| io_failure(ctx, phase, cause))?;
        let key = self.private_regular(&file, ctx).map_err(mark_mutated)?;
        // SQLite opens the stage with a sharing mode that excludes DELETE.
        // Only the guard and file ID are retained across this handoff.
        drop(file);
        Ok(CatalogStage {
            root: Arc::clone(self),
            guard,
            key,
            path: self.root.path.join(&name),
            name,
            destination: destination.into(),
            ctx: copy_context(ctx),
        })
    }
}

/// One name below the directory that no staged file uses.
fn private_name(file: &str, ctx: &PlatformContext) -> Result<Vec<u16>, PlatformError> {
    let utf16: Vec<u16> = file.encode_utf16().collect();
    let relative = RelativePath {
        segments: vec![NativePath::Windows {
            utf16: utf16.clone(),
        }],
    };
    if file.starts_with(".migra-")
        || paths::validate_relative(&relative, paths::Encoding::Windows).is_err()
    {
        return Err(failure(
            ctx,
            PlatformPhase::BeforeOpen,
            PlatformErrorCode::InvalidPath,
        ));
    }
    Ok(utf16)
}

fn catalog_name<'a>(name: &'a str, ctx: &PlatformContext) -> Result<&'a str, PlatformError> {
    let base = name.strip_suffix(".sqlite").unwrap_or_default();
    if base.is_empty()
        || base.len() > 120
        || !base.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
        || paths::validate_relative(
            &RelativePath {
                segments: vec![NativePath::Windows {
                    utf16: name.encode_utf16().collect(),
                }],
            },
            paths::Encoding::Windows,
        )
        .is_err()
    {
        return Err(failure(
            ctx,
            PlatformPhase::BeforeOpen,
            PlatformErrorCode::InvalidPath,
        ));
    }
    Ok(name)
}

fn catalog_scope(name: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"migra/windows/sqlite/catalog\0");
    hash.update(name);
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl CatalogFile {
    pub fn sqlite_path(&self) -> &Path {
        &self.path
    }

    pub fn recheck(&self, ctx: &PlatformContext) -> Result<(), PlatformError> {
        self.root.observe_owner(ctx)?;
        if self.root.regular_key(&self.name, ctx)? != self.key {
            return Err(failure(
                ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        self.root.check_sidecars(&self.name, ctx)
    }

    pub fn sync_namespace(&self, ctx: &PlatformContext) -> Result<(), PlatformError> {
        self.recheck(ctx)?;
        self.root.sync_metadata(ctx).map(|_| ())
    }

    /// Lets other commands open a catalog that this command had alone. Another
    /// command can take the guard at that moment; then this one is busy and can
    /// try again.
    pub fn share(&mut self, ctx: &PlatformContext) -> Result<(), PlatformError> {
        let phase = PlatformPhase::Opened;
        live(ctx, phase)?;
        if self.alone {
            let guard = &self.guard.handle;
            guard
                .unlock()
                .map_err(|cause| io_failure(ctx, phase, cause))?;
            guard.try_lock_shared().map_err(|cause| match cause {
                std::fs::TryLockError::WouldBlock => failure(ctx, phase, PlatformErrorCode::Busy),
                std::fs::TryLockError::Error(cause) => io_failure(ctx, phase, cause),
            })?;
            self.alone = false;
        }
        Ok(())
    }
}

impl CatalogStage {
    pub fn sqlite_path(&self) -> &Path {
        &self.path
    }

    pub fn recheck(&self, ctx: &PlatformContext) -> Result<(), PlatformError> {
        self.root.observe_owner(ctx)?;
        if self.root.regular_key(&self.name, ctx)? != self.key {
            return Err(failure(
                ctx,
                PlatformPhase::Staged,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        Ok(())
    }

    /// Gives the file its name. It stays busy for other commands until
    /// [`CatalogFile::share`], so none of them opens an unfinished catalog.
    pub fn publish(self, relative_name: &str, ctx: &PlatformContext) -> FsMutation<CatalogFile> {
        let phase = PlatformPhase::Staged;
        let unknown = || FsMutation::Unknown {
            operation_id: NativeOperationId(ctx.operation_id.0.clone()),
            phase: PlatformPhase::NameChanged,
        };
        let prepare = || {
            if self.destination != relative_name || self.ctx.operation_id.0 != ctx.operation_id.0 {
                return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
            }
            self.recheck(ctx)?;
            for suffix in SIDECARS {
                match self
                    .root
                    .regular_key(&format!("{}{suffix}", self.name), ctx)
                {
                    Err(error) if error.code == PlatformErrorCode::Missing => {}
                    Err(error) => return Err(error),
                    Ok(_) => return Err(failure(ctx, phase, PlatformErrorCode::AlreadyExists)),
                }
            }
            let io = |cause| io_failure(ctx, phase, cause);
            let units: Vec<_> = self.name.encode_utf16().collect();
            let file = native::reopen_stage(&self.root.root.handle, &units).map_err(io)?;
            if self.root.private_regular(&file, ctx)? != self.key {
                return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
            }
            let length = file.metadata().map_err(io)?.file_size();
            if length == 0 || length > ctx.max_write_bytes.min(self.ctx.max_write_bytes) {
                return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
            }
            if !native::ntfs_write_through(&file).map_err(io)? {
                return Err(failure(ctx, phase, PlatformErrorCode::Unsupported));
            }
            file.sync_all().map_err(io)?;
            Ok(file)
        };
        let file = match prepare() {
            Ok(file) => file,
            Err(error) => return FsMutation::Rejected { error },
        };
        let units: Vec<_> = relative_name.encode_utf16().collect();
        if let Err(cause) = native::rename_no_replace(&file, &self.root.root.handle, &units) {
            let error = io_failure(ctx, phase, cause);
            return match error.code {
                PlatformErrorCode::AlreadyExists
                | PlatformErrorCode::PermissionDenied
                | PlatformErrorCode::Busy
                | PlatformErrorCode::InvalidPath => FsMutation::Rejected { error },
                _ => unknown(),
            };
        }
        drop(file);
        let Self {
            root, guard, key, ..
        } = self;
        let published = root
            .published_key(relative_name, false, ctx)
            .and_then(|found| root.open_catalog(relative_name, false, found, guard, true, ctx));
        match published {
            Ok(value) if value.key == key => FsMutation::Applied {
                value,
                durability: NativeDurability::Confirmed {
                    profile_id: PROFILE.as_bytes().into(),
                },
            },
            _ => unknown(),
        }
    }
}

pub(super) fn copy_context(ctx: &PlatformContext) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(ctx.operation_id.0.clone()),
        deadline_monotonic_ns: ctx.deadline_monotonic_ns,
        max_read_bytes: ctx.max_read_bytes,
        max_write_bytes: ctx.max_write_bytes,
        max_entries: ctx.max_entries,
        max_processes: ctx.max_processes,
    }
}
