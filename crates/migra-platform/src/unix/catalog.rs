//! Private Unix catalog admission and no-replace creation. The standard SQLite
//! VFS still owns its SQL locks. File guards protect cooperating namespace
//! writers; same-UID hostile code is not an OS security boundary.
use super::*;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

pub struct ManagedDirectory {
    root: Arc<Directory>,
    profile: &'static str,
}

pub type CatalogDirectory = ManagedDirectory;

/// Current native identity for an admitted owner-only directory. This is not
/// application permission, a durable policy record or a same-UID sandbox.
#[derive(Debug, PartialEq, Eq)]
pub struct OwnerObservation {
    pub effective_uid: u32,
    pub effective_gid: u32,
    pub directory: NativeObjectKey,
    pub writable_handle: bool,
    pub owner_permissions: u32,
    pub filesystem_profile: &'static str,
}

/// Held for the entire original content producer and publication, including
/// catalog confirmation. Another process may reconcile only after acquiring it.
pub struct ResourceWriterGuard {
    _lock: ResourceLock,
    _root: Arc<Directory>,
    key: String,
}
impl RootMutationGuard for ResourceWriterGuard {}
pub struct ResourceReaderGuard {
    _lock: ResourceLock,
    _root: Arc<Directory>,
}

struct ResourceLock(File);

impl Drop for ResourceLock {
    fn drop(&mut self) {
        // A child can briefly retain the lock descriptor between fork and exec.
        let _ = self.0.unlock();
    }
}

pub struct CatalogFile {
    root: Arc<Directory>,
    _root_guard: File,
    catalog_guard: Option<File>,
    alone: bool,
    key: NativeObjectKey,
    name: OsString,
    path: PathBuf,
    profile: &'static str,
}

pub struct SqliteTargetFile {
    root: Arc<Directory>,
    key: NativeObjectKey,
    name: OsString,
    path: PathBuf,
}

#[cfg(target_os = "linux")]
use regular_key as target_key;

#[cfg(target_os = "macos")]
fn target_key(
    root: &Directory,
    name: &OsStr,
    ctx: &PlatformContext,
) -> Result<NativeObjectKey, PlatformError> {
    // A metadata lookup does not open a descriptor whose close releases SQLite locks.
    live(ctx, PlatformPhase::Opened)?;
    let meta = std::fs::symlink_metadata(root.path.join(name))
        .map_err(|cause| io_error(ctx, cause, PlatformPhase::Opened, false))?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(error(
            ctx,
            PlatformErrorCode::PermissionDenied,
            PlatformPhase::Opened,
            false,
        ));
    }
    let (device, inode, birthtime_ns) = super::apple::identity(&meta, ctx)?;
    Ok(NativeObjectKey::Posix {
        device,
        inode,
        birthtime_ns: Some(birthtime_ns),
    })
}

impl SqliteTargetFile {
    pub fn sqlite_path(&self) -> &Path {
        &self.path
    }
    pub fn identity(&self) -> &NativeObjectKey {
        &self.key
    }

    pub fn recheck(&self, ctx: &PlatformContext) -> Result<(), PlatformError> {
        root_current(&self.root, ctx)?;
        if target_key(&self.root, &self.name, ctx)? != self.key {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = self.name.clone();
            sidecar.push(suffix);
            match target_key(&self.root, &sidecar, ctx) {
                Ok(_) => {}
                Err(error) if error.code == PlatformErrorCode::Missing => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

pub struct CatalogStage {
    root: Arc<Directory>,
    root_guard: File,
    guard: File,
    destination: OsString,
    main: File,
    name: OsString,
    path: PathBuf,
    profile: &'static str,
    operation_id: NativeOperationId,
    max_bytes: u64,
}

fn private(file: &File, directory: bool, ctx: &PlatformContext) -> Result<(), PlatformError> {
    let meta = file
        .metadata()
        .map_err(|e| io_error(ctx, e, PlatformPhase::Opened, false))?;
    if meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
        || (directory && !meta.is_dir())
        || (!directory && (!meta.is_file() || meta.nlink() != 1))
    {
        return Err(error(
            ctx,
            PlatformErrorCode::PermissionDenied,
            PlatformPhase::Opened,
            false,
        ));
    }
    #[cfg(target_os = "macos")]
    super::apple::private_acl(file, ctx)?;
    Ok(())
}

fn same(left: &File, right: &File, ctx: &PlatformContext) -> Result<bool, PlatformError> {
    let a = left
        .metadata()
        .map_err(|e| io_error(ctx, e, PlatformPhase::Opened, false))?;
    let b = right
        .metadata()
        .map_err(|e| io_error(ctx, e, PlatformPhase::Opened, false))?;
    Ok(a.dev() == b.dev() && a.ino() == b.ino() && a.created().ok() == b.created().ok())
}

fn regular(root: &Directory, name: &OsStr, ctx: &PlatformContext) -> Result<File, PlatformError> {
    live(ctx, PlatformPhase::BeforeOpen)?;
    let fd = fs::openat(
        &root.fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| native_error(ctx, e, PlatformPhase::BeforeOpen, false))?;
    let file: File = fd.into();
    private(&file, false, ctx)?;
    Ok(file)
}

#[cfg(target_os = "linux")]
fn regular_key(
    root: &Directory,
    name: &OsStr,
    ctx: &PlatformContext,
) -> Result<NativeObjectKey, PlatformError> {
    live(ctx, PlatformPhase::Opened)?;
    let requested = fs::StatxFlags::TYPE
        | fs::StatxFlags::MODE
        | fs::StatxFlags::NLINK
        | fs::StatxFlags::UID
        | fs::StatxFlags::INO
        | fs::StatxFlags::BTIME;
    let stat = fs::statx(&root.fd, name, fs::AtFlags::SYMLINK_NOFOLLOW, requested)
        .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
    if stat.stx_mask & requested.bits() != requested.bits() {
        return Err(error(
            ctx,
            PlatformErrorCode::Unsupported,
            PlatformPhase::Opened,
            false,
        ));
    }
    if stat.stx_mode & 0o170000 != 0o100000
        || stat.stx_nlink != 1
        || stat.stx_uid != rustix::process::geteuid().as_raw()
        || stat.stx_mode & 0o077 != 0
    {
        return Err(error(
            ctx,
            PlatformErrorCode::PermissionDenied,
            PlatformPhase::Opened,
            false,
        ));
    }
    let birthtime_ns = u64::try_from(stat.stx_btime.tv_sec)
        .ok()
        .and_then(|sec| sec.checked_mul(1_000_000_000))
        .and_then(|ns| ns.checked_add(stat.stx_btime.tv_nsec.into()))
        .ok_or_else(|| {
            error(
                ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                false,
            )
        })?;
    Ok(NativeObjectKey::Posix {
        device: fs::makedev(stat.stx_dev_major, stat.stx_dev_minor),
        inode: stat.stx_ino,
        birthtime_ns: Some(birthtime_ns),
    })
}

#[cfg(target_os = "macos")]
fn regular_key(
    root: &Directory,
    name: &OsStr,
    ctx: &PlatformContext,
) -> Result<NativeObjectKey, PlatformError> {
    // This process may already have the catalog open. Opening and closing the
    // database or its sidecars here would release SQLite's record locks, and
    // another process could then truncate the shared memory this one maps.
    let key = target_key(root, name, ctx)?;
    super::apple::private_acl_at(&root.path.join(name), ctx)?;
    Ok(key)
}

fn lock_error(ctx: &PlatformContext, cause: std::fs::TryLockError) -> PlatformError {
    match cause {
        std::fs::TryLockError::WouldBlock => {
            error(ctx, PlatformErrorCode::Busy, PlatformPhase::Opened, false)
        }
        std::fs::TryLockError::Error(cause) => io_error(ctx, cause, PlatformPhase::Opened, false),
    }
}

fn guard(root: &Directory, create: bool, ctx: &PlatformContext) -> Result<File, PlatformError> {
    guard_file(root, OsStr::new(".migra-catalog.guard"), create, false, ctx)
}

fn catalog_guard_name(relative_name: &str) -> OsString {
    let digest = Sha256::digest(relative_name.as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    OsString::from(format!(".migra-catalog-{hex}.guard"))
}

fn guard_file(
    root: &Directory,
    name: &OsStr,
    create: bool,
    exclusive: bool,
    ctx: &PlatformContext,
) -> Result<File, PlatformError> {
    if create && !root.writable {
        return Err(error(
            ctx,
            PlatformErrorCode::PermissionDenied,
            PlatformPhase::BeforeOpen,
            false,
        ));
    }
    if ctx.max_entries == 0 || (create && ctx.max_write_bytes == 0) {
        return Err(error(
            ctx,
            PlatformErrorCode::BudgetExceeded,
            PlatformPhase::BeforeOpen,
            false,
        ));
    }
    let mut created = false;
    if create {
        match fs::openat(
            &root.fd,
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => {
                created = true;
                fs::fsync(&fd)
                    .and_then(|_| fs::fsync(&root.fd))
                    .map_err(|e| native_error(ctx, e, PlatformPhase::Staged, true))?;
            }
            Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(native_error(ctx, e, PlatformPhase::BeforeOpen, false)),
        }
    }
    let result = (|| {
        let file = regular(root, name, ctx)?;
        let lock = if exclusive {
            file.try_lock()
        } else {
            file.try_lock_shared()
        };
        lock.map_err(|e| lock_error(ctx, e))?;
        if !same(&file, &regular(root, name, ctx)?, ctx)? {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(file)
    })();
    result.map_err(|mut error: PlatformError| {
        error.may_have_mutated |= created;
        error
    })
}

fn name(raw: &str, ctx: &PlatformContext) -> Result<OsString, PlatformError> {
    if raw.is_empty()
        || raw == "."
        || raw == ".."
        || raw.bytes().any(|b| [0, b'/', b'\\', b':'].contains(&b))
        || raw.starts_with(".migra-")
    {
        return Err(error(
            ctx,
            PlatformErrorCode::InvalidPath,
            PlatformPhase::BeforeOpen,
            false,
        ));
    }
    Ok(OsString::from(raw))
}

pub(super) fn source_root_current(
    root: &Directory,
    ctx: &PlatformContext,
) -> Result<(), PlatformError> {
    let reopened = Directory::open(RootOpen {
        path: NativePath::Unix {
            bytes: root.path.as_os_str().as_bytes().to_vec(),
        },
        mode: RootMode::ExistingReadOnly,
        ctx: PlatformContext {
            operation_id: NativeOperationId(ctx.operation_id.0.clone()),
            deadline_monotonic_ns: ctx.deadline_monotonic_ns,
            max_read_bytes: ctx.max_read_bytes,
            max_write_bytes: ctx.max_write_bytes,
            max_entries: ctx.max_entries,
            max_processes: ctx.max_processes,
        },
    })?;
    let old =
        fs::fstat(&root.fd).map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
    let new =
        fs::fstat(&reopened.fd).map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
    if old.st_dev != new.st_dev || old.st_ino != new.st_ino {
        return Err(error(
            ctx,
            PlatformErrorCode::IdentityChanged,
            PlatformPhase::Opened,
            false,
        ));
    }
    Ok(())
}

pub(super) fn root_current(root: &Directory, ctx: &PlatformContext) -> Result<(), PlatformError> {
    source_root_current(root, ctx)?;
    let held =
        fs::fstat(&root.fd).map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
    if held.st_uid != rustix::process::geteuid().as_raw() || held.st_mode & 0o077 != 0 {
        return Err(error(
            ctx,
            PlatformErrorCode::PermissionDenied,
            PlatformPhase::Opened,
            false,
        ));
    }
    #[cfg(target_os = "macos")]
    super::apple::private_acl(&root.fd, ctx)?;
    Ok(())
}

impl ManagedDirectory {
    /// Admit an existing user-owned file. SQLite owns the journal and locking.
    pub fn sqlite_target(
        &self,
        relative_name: &str,
        ctx: &PlatformContext,
    ) -> Result<SqliteTargetFile, PlatformError> {
        let name = name(relative_name, ctx)?;
        root_current(&self.root, ctx)?;
        let key = target_key(&self.root, &name, ctx)?;
        let file = SqliteTargetFile {
            root: Arc::clone(&self.root),
            key,
            path: self.root.path.join(&name),
            name,
        };
        file.recheck(ctx)?;
        Ok(file)
    }

    /// Use the existing private native owner for revision-checked file writes.
    pub fn owned_files(
        &self,
        ctx: &PlatformContext,
    ) -> Result<super::source::SourceDirectory, PlatformError> {
        root_current(&self.root, ctx)?;
        super::source::SourceDirectory::admit_shared(self.root.clone(), ctx)
    }

    pub fn read_file(&self, request: ReadOpen<Identity>) -> Result<OpenFile, PlatformError> {
        root_current(&self.root, &request.ctx)?;
        self.root.read(request)
    }

    pub fn private_input(
        &self,
        request: ReadOpen<Identity>,
    ) -> Result<super::private_input::PrivateFileRead, PlatformError> {
        root_current(&self.root, &request.ctx)?;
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
        root_current(&self.root, &ctx)?;
        let name = name(file, &ctx)?;
        let mut stage = self.root.stage_file(ctx)?;
        let written = (|| {
            stage.append(0, bytes)?;
            stage.sync()?;
            fs::renameat(&stage.parent, &stage.name, &self.root.fd, &name)
                .map_err(|cause| native_error(&stage.ctx, cause, PlatformPhase::Staged, false))
        })();
        if let Err(failed) = written {
            // Nothing refers to the staged content yet, which may be a secret.
            let _ = fs::unlinkat(&stage.parent, &stage.name, fs::AtFlags::empty());
            return Err(failed);
        }
        fs::fsync(&self.root.fd)
            .map_err(|cause| native_error(&stage.ctx, cause, PlatformPhase::NameChanged, true))
    }

    /// Remove a file written by `write_private_file`, if it is there.
    pub fn remove_private_file(
        &self,
        file: &str,
        ctx: &PlatformContext,
    ) -> Result<(), PlatformError> {
        root_current(&self.root, ctx)?;
        let name = name(file, ctx)?;
        if !self.root.writable {
            return Err(error(
                ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        match fs::unlinkat(&self.root.fd, &name, fs::AtFlags::empty()) {
            Ok(()) => fs::fsync(&self.root.fd)
                .map_err(|cause| native_error(ctx, cause, PlatformPhase::NameChanged, true)),
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(cause) => Err(native_error(ctx, cause, PlatformPhase::BeforeOpen, false)),
        }
    }

    /// Register one private child relative to this already opened owner. Only
    /// explicit create mode may add it; existing paths are never repaired.
    pub fn open_private_child(
        &self,
        name: &str,
        mode: RootMode,
        ctx: &PlatformContext,
    ) -> Result<Self, PlatformError> {
        live(ctx, PlatformPhase::BeforeOpen)?;
        root_current(&self.root, ctx)?;
        if name.is_empty() || name.len() > 255 {
            return Err(error(
                ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let relative = RelativePath {
            segments: vec![NativePath::Unix {
                bytes: name.as_bytes().to_vec(),
            }],
        };
        paths::validate_relative(&relative, paths::Encoding::Unix).map_err(|_| {
            error(
                ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::BeforeOpen,
                false,
            )
        })?;
        let writable = !matches!(mode, RootMode::ExistingReadOnly);
        let create = matches!(mode, RootMode::CreatePrivateIfAbsent);
        if ctx.max_entries == 0 || (create && ctx.max_write_bytes == 0) {
            return Err(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        if writable && !self.root.writable {
            return Err(error(
                ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let created = if create {
            match fs::mkdirat(&self.root.fd, name, Mode::RWXU) {
                Ok(()) => true,
                Err(rustix::io::Errno::EXIST) => false,
                Err(cause) => {
                    return Err(native_error(ctx, cause, PlatformPhase::BeforeOpen, false));
                }
            }
        } else {
            false
        };
        let preserve_effect = |mut original: PlatformError| {
            original.may_have_mutated |= created;
            original
        };
        let mut child = self
            .root
            .open_directory(relative, ctx)
            .map_err(preserve_effect)?;
        child.writable = writable;
        let parent_stat = fs::fstat(&self.root.fd).map_err(|cause| {
            preserve_effect(native_error(ctx, cause, PlatformPhase::Opened, false))
        })?;
        let child_stat = fs::fstat(&child.fd).map_err(|cause| {
            preserve_effect(native_error(ctx, cause, PlatformPhase::Opened, false))
        })?;
        if parent_stat.st_dev != child_stat.st_dev {
            return Err(error(
                ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                created,
            ));
        }
        let required = if writable { 0o700 } else { 0o500 };
        if child_stat.st_mode & required != required {
            return Err(error(
                ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::Opened,
                created,
            ));
        }
        let child = Self::admit(child, ctx).map_err(preserve_effect)?;
        if child.profile_id() != self.profile_id() {
            return Err(error(
                ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                created,
            ));
        }
        if created {
            fs::fsync(&self.root.fd)
                .map_err(|cause| native_error(ctx, cause, PlatformPhase::NameChanged, true))?;
        }
        root_current(&self.root, ctx).map_err(preserve_effect)?;
        root_current(&child.root, ctx).map_err(preserve_effect)?;
        Ok(child)
    }

    pub fn observe_owner(&self, ctx: &PlatformContext) -> Result<OwnerObservation, PlatformError> {
        live(ctx, PlatformPhase::Opened)?;
        root_current(&self.root, ctx)?;
        let filesystem_profile = local_profile(&self.root, ctx)?;
        if filesystem_profile != self.profile {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        if rustix::process::getuid() != rustix::process::geteuid()
            || rustix::process::getgid() != rustix::process::getegid()
        {
            return Err(error(
                ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::Opened,
                false,
            ));
        }
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let (directory, owner_permissions) = owner_key(&self.root, uid, ctx)?;
        let value = OwnerObservation {
            effective_uid: uid,
            effective_gid: gid,
            directory,
            writable_handle: self.root.writable,
            owner_permissions,
            filesystem_profile,
        };
        root_current(&self.root, ctx)?;
        if uid != rustix::process::geteuid().as_raw() || gid != rustix::process::getegid().as_raw()
        {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(value)
    }
    /// Caller must obtain its authoritative deletion tombstone before remove;
    /// admission may precede that catalog transition. Only the
    /// supplied flat file names are eligible; no recursive deletion is exposed.
    /// The original resource writer guard survives admission and completion.
    pub fn prepare_flat_removal(
        &self,
        relative: RelativePath,
        files: Vec<super::flat_removal::RemovalEntry>,
        guard: ResourceWriterGuard,
        guard_key: &str,
        ctx: PlatformContext,
    ) -> Result<super::flat_removal::RemovalAdmission, PlatformError> {
        if !Arc::ptr_eq(&guard._root, &self.root) || guard.key != guard_key {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        super::flat_removal::RemovalPlan::prepare(
            Arc::clone(&self.root),
            self.profile,
            relative,
            files,
            guard,
            ctx,
        )
    }
    pub fn sync_metadata(&self, ctx: &PlatformContext) -> Result<NativeDurability, PlatformError> {
        root_current(&self.root, ctx)?;
        self.root.sync_metadata(ctx)?;
        root_current(&self.root, ctx)?;
        Ok(NativeDurability::Confirmed {
            profile_id: self.profile.as_bytes().to_vec(),
        })
    }
    pub fn acquire_resource_writer(
        &self,
        subject_digest: &str,
        ctx: &PlatformContext,
    ) -> Result<ResourceWriterGuard, PlatformError> {
        Ok(ResourceWriterGuard {
            _lock: self.resource_lock(subject_digest, true, ctx)?,
            _root: Arc::clone(&self.root),
            key: subject_digest.into(),
        })
    }
    pub fn acquire_resource_reader(
        &self,
        subject_digest: &str,
        ctx: &PlatformContext,
    ) -> Result<ResourceReaderGuard, PlatformError> {
        Ok(ResourceReaderGuard {
            _lock: self.resource_lock(subject_digest, false, ctx)?,
            _root: Arc::clone(&self.root),
        })
    }
    fn resource_lock(
        &self,
        subject_digest: &str,
        exclusive: bool,
        ctx: &PlatformContext,
    ) -> Result<ResourceLock, PlatformError> {
        live(ctx, PlatformPhase::BeforeOpen)?;
        if subject_digest.len() != 64
            || !subject_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(error(
                ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        root_current(&self.root, ctx)?;
        let name: OsString = format!(".migra-object-{subject_digest}.guard").into();
        guard_file(
            &self.root,
            &name,
            exclusive || self.root.writable,
            exclusive,
            ctx,
        )
        .map(ResourceLock)
    }
    pub fn stage_directory(&self, ctx: PlatformContext) -> Result<StagedDirectory, PlatformError> {
        StagedDirectory::create(&self.root, ctx, Some(self.profile))
    }

    pub fn stage_owned_directory(
        &self,
        ctx: PlatformContext,
    ) -> Result<StagedDirectory, PlatformError> {
        StagedDirectory::create_owned(&self.root, ctx, Some(self.profile))
    }
    pub fn recover_owned_payload_stage(
        &self,
        ctx: PlatformContext,
    ) -> Result<StagedDirectory, PlatformError> {
        StagedDirectory::recover_owned_payload(&self.root, ctx, self.profile)
    }

    pub fn publish_directory(
        &self,
        stage: StagedDirectory,
        relative: RelativePath,
    ) -> FsMutation<PublishedEntry<Identity>> {
        stage.publish(&self.root, relative)
    }

    pub fn open_directory(
        &self,
        relative: RelativePath,
        ctx: &PlatformContext,
    ) -> Result<Directory, PlatformError> {
        root_current(&self.root, ctx)?;
        self.root.open_directory(relative, ctx)
    }
    pub fn admit(root: Directory, ctx: &PlatformContext) -> Result<Self, PlatformError> {
        live(ctx, PlatformPhase::Opened)?;
        let directory: File = rustix::io::fcntl_dupfd_cloexec(&root.fd, 3)
            .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?
            .into();
        private(&directory, true, ctx)?;
        root_current(&root, ctx)?;
        let profile = local_profile(&root, ctx)?;
        // The profile requires the actual primitive to be available on this
        // opened filesystem; an OS name alone does not establish that fact.
        fs::fsync(&root.fd).map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
        Ok(Self {
            root: Arc::new(root),
            profile,
        })
    }

    pub fn profile_id(&self) -> &str {
        self.profile
    }

    pub fn open_existing(
        &self,
        relative_name: &str,
        read_only: bool,
        ctx: &PlatformContext,
    ) -> Result<CatalogFile, PlatformError> {
        self.open_catalog(relative_name, read_only, false, ctx)
    }

    /// Opens a catalog for writing while no other command has it. The others
    /// find it busy until [`CatalogFile::share`].
    pub fn open_alone(
        &self,
        relative_name: &str,
        ctx: &PlatformContext,
    ) -> Result<CatalogFile, PlatformError> {
        self.open_catalog(relative_name, false, true, ctx)
    }

    fn open_catalog(
        &self,
        relative_name: &str,
        read_only: bool,
        alone: bool,
        ctx: &PlatformContext,
    ) -> Result<CatalogFile, PlatformError> {
        let name = name(relative_name, ctx)?;
        if !read_only && !self.root.writable {
            return Err(error(
                ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        if ctx.max_entries < 4 {
            return Err(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        root_current(&self.root, ctx)?;
        let root_guard = guard(&self.root, false, ctx)?;
        let key = regular_key(&self.root, &name, ctx)?;
        // A new catalog's guard exists before its name is published. A file
        // already observed without that guard belongs to the old layout and
        // remains protected by the shared root guard and no-replace creation.
        let guard_name = catalog_guard_name(relative_name);
        let catalog_guard = match guard_file(&self.root, &guard_name, alone, alone, ctx) {
            Ok(guard) => Some(guard),
            Err(error) if error.code == PlatformErrorCode::Missing => None,
            Err(error) => return Err(error),
        };
        if read_only {
            // SQLite READONLY is allowed to create sidecars. Admit only an
            // existing persistent WAL/SHM set. Our writer always uses PersistWal.
            for suffix in ["-wal", "-shm"] {
                let sidecar = OsString::from(format!("{relative_name}{suffix}"));
                regular_key(&self.root, &sidecar, ctx).map_err(|e| {
                    if e.code == PlatformErrorCode::Missing {
                        error(
                            ctx,
                            PlatformErrorCode::Unsupported,
                            PlatformPhase::BeforeOpen,
                            false,
                        )
                    } else {
                        e
                    }
                })?;
            }
        } else {
            for suffix in ["-wal", "-shm", "-journal"] {
                let sidecar = OsString::from(format!("{relative_name}{suffix}"));
                match regular_key(&self.root, &sidecar, ctx) {
                    Ok(_) => {}
                    Err(e) if e.code == PlatformErrorCode::Missing => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let file = CatalogFile {
            root: Arc::clone(&self.root),
            _root_guard: root_guard,
            catalog_guard,
            alone,
            key,
            path: self.root.path.join(&name),
            name,
            profile: self.profile,
        };
        file.recheck(ctx)?;
        Ok(file)
    }

    pub fn stage(
        &self,
        relative_name: &str,
        ctx: &PlatformContext,
    ) -> Result<CatalogStage, PlatformError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        live(ctx, PlatformPhase::BeforeOpen)?;
        if ctx.max_entries < 4 || ctx.max_write_bytes == 0 {
            return Err(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let destination = name(relative_name, ctx)?;
        root_current(&self.root, ctx)?;
        // The runtime database and project databases share a directory. Only
        // stages for the same catalog name contend with its writer/readers.
        let root_guard = guard(&self.root, true, ctx)?;
        let guard_name = catalog_guard_name(relative_name);
        let guard = guard_file(&self.root, &guard_name, true, true, ctx)?;
        let hash = Sha256::digest(&ctx.operation_id.0);
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        // A process that stopped left its stage behind, under its own name.
        let name = OsString::from(format!(
            ".migra-catalog-stage-{hex}-{:x}-{:x}-{:x}",
            std::process::id(),
            monotonic_ns(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let fd = fs::openat(
            &self.root.fd,
            &name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| native_error(ctx, e, PlatformPhase::BeforeOpen, false))?;
        Ok(CatalogStage {
            root: Arc::clone(&self.root),
            root_guard,
            guard,
            destination,
            main: fd.into(),
            path: self.root.path.join(&name),
            name,
            profile: self.profile,
            operation_id: NativeOperationId(ctx.operation_id.0.clone()),
            max_bytes: ctx.max_write_bytes,
        })
    }
}

/// A cooperating selection writer can compare and publish only its exact link.
/// Foreign entries are never opened as executable code or used as targets.
pub struct ManagedExecutableLink {
    root: Directory,
    _guard: File,
    ctx: PlatformContext,
}

impl ManagedExecutableLink {
    pub fn lock(root: Directory, ctx: PlatformContext) -> Result<Self, PlatformError> {
        root_current(&root, &ctx)?;
        let stat = fs::fstat(&root.fd)
            .map_err(|cause| native_error(&ctx, cause, PlatformPhase::Opened, false))?;
        if !root.writable
            || stat.st_uid != rustix::process::geteuid().as_raw()
            || stat.st_mode & 0o022 != 0
        {
            return Err(error(
                &ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::Opened,
                false,
            ));
        }
        let guard = guard_file(&root, OsStr::new(".migra-selector.guard"), true, true, &ctx)?;
        Ok(Self {
            root,
            _guard: guard,
            ctx,
        })
    }

    pub fn matches(&self, target: Option<&std::path::Path>) -> Result<bool, PlatformError> {
        root_current(&self.root, &self.ctx)?;
        match fs::readlinkat(&self.root.fd, "migra", Vec::new()) {
            Ok(link) => {
                Ok(target.is_some_and(|target| link.as_bytes() == target.as_os_str().as_bytes()))
            }
            Err(rustix::io::Errno::NOENT) => Ok(target.is_none()),
            Err(rustix::io::Errno::INVAL) => Ok(false),
            Err(cause) => Err(native_error(&self.ctx, cause, PlatformPhase::Opened, false)),
        }
    }

    pub fn publish(
        &self,
        previous: Option<&std::path::Path>,
        target: &std::path::Path,
    ) -> Result<(), PlatformError> {
        let ctx = &self.ctx;
        if !target.is_absolute() || ctx.max_write_bytes == 0 {
            return Err(error(
                ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        if self.matches(Some(target))? {
            return fs::fsync(&self.root.fd)
                .map_err(|cause| native_error(ctx, cause, PlatformPhase::NameChanged, true));
        }
        if !self.matches(previous)? {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = format!(
            ".migra-link-{:x}-{:x}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        fs::symlinkat(target, &self.root.fd, path.as_str())
            .map_err(|cause| native_error(ctx, cause, PlatformPhase::Opened, false))?;
        let flags = if previous.is_some() {
            fs::RenameFlags::empty()
        } else {
            fs::RenameFlags::NOREPLACE
        };
        let moved = fs::renameat_with(&self.root.fd, path.as_str(), &self.root.fd, "migra", flags);
        if let Err(cause) = moved {
            let _ = fs::unlinkat(&self.root.fd, path.as_str(), fs::AtFlags::empty());
            return Err(native_error(ctx, cause, PlatformPhase::Opened, false));
        }
        root_current(&self.root, ctx).map_err(|mut cause| {
            cause.may_have_mutated = true;
            cause
        })?;
        fs::fsync(&self.root.fd)
            .map_err(|cause| native_error(ctx, cause, PlatformPhase::NameChanged, true))
    }
}

/// Observation shared by private managed storage and ordinary source roots.
/// Source admission does not inherit private-directory or durability claims.
#[cfg(target_os = "linux")]
pub(super) fn local_profile(
    root: &Directory,
    ctx: &PlatformContext,
) -> Result<&'static str, PlatformError> {
    let stat =
        fs::fstatfs(&root.fd).map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
    let profile = match stat.f_type as u64 {
        // EXT2/EXT3/EXT4 share one magic; no exact driver is inferred.
        0xef53 => "linux.ext.local-v1",
        0x9123683e => "linux.btrfs.local-v1",
        0x58465342 => "linux.xfs.local-v1",
        _ => {
            return Err(error(
                ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                false,
            ));
        }
    };
    let flags = fs::ioctl_getflags(&root.fd)
        .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
    if flags.bits() & 0x4000_0000 != 0 {
        return Err(error(
            ctx,
            PlatformErrorCode::Unsupported,
            PlatformPhase::Opened,
            false,
        ));
    }
    Ok(profile)
}

#[cfg(target_os = "macos")]
pub(super) use super::apple::local_profile;

#[cfg(target_os = "linux")]
fn owner_key(
    root: &Directory,
    uid: u32,
    ctx: &PlatformContext,
) -> Result<(NativeObjectKey, u32), PlatformError> {
    let required = fs::StatxFlags::UID
        | fs::StatxFlags::GID
        | fs::StatxFlags::MODE
        | fs::StatxFlags::INO
        | fs::StatxFlags::BTIME;
    let stat = fs::statx(
        &root.fd,
        "",
        fs::AtFlags::EMPTY_PATH | fs::AtFlags::SYMLINK_NOFOLLOW,
        required,
    )
    .map_err(|cause| native_error(ctx, cause, PlatformPhase::Opened, false))?;
    if stat.stx_mask & required.bits() != required.bits() {
        return Err(error(
            ctx,
            PlatformErrorCode::Unsupported,
            PlatformPhase::Opened,
            false,
        ));
    }
    if stat.stx_uid != uid {
        return Err(error(
            ctx,
            PlatformErrorCode::PermissionDenied,
            PlatformPhase::Opened,
            false,
        ));
    }
    let birthtime_ns = u64::try_from(stat.stx_btime.tv_sec)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000_000))
        .and_then(|seconds| seconds.checked_add(u64::from(stat.stx_btime.tv_nsec)))
        .ok_or_else(|| {
            error(
                ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                false,
            )
        })?;
    Ok((
        NativeObjectKey::Posix {
            device: fs::makedev(stat.stx_dev_major, stat.stx_dev_minor),
            inode: stat.stx_ino,
            birthtime_ns: Some(birthtime_ns),
        },
        u32::from(stat.stx_mode) & 0o700,
    ))
}

#[cfg(target_os = "macos")]
fn owner_key(
    root: &Directory,
    uid: u32,
    ctx: &PlatformContext,
) -> Result<(NativeObjectKey, u32), PlatformError> {
    let meta = super::apple::root_metadata(root, ctx)?;
    if meta.uid() != uid {
        return Err(error(
            ctx,
            PlatformErrorCode::PermissionDenied,
            PlatformPhase::Opened,
            false,
        ));
    }
    let (device, inode, birth) = super::apple::identity(&meta, ctx)?;
    Ok((
        NativeObjectKey::Posix {
            device,
            inode,
            birthtime_ns: Some(birth),
        },
        meta.mode() & 0o700,
    ))
}

impl CatalogFile {
    /// Interop with the fixed SQLite VFS only. The lease and rechecks must remain
    /// alive for the entire connection lifetime; this path is not portable data.
    pub fn sqlite_path(&self) -> &Path {
        &self.path
    }
    pub fn profile_id(&self) -> &str {
        self.profile
    }

    pub fn recheck(&self, ctx: &PlatformContext) -> Result<(), PlatformError> {
        live(ctx, PlatformPhase::Opened)?;
        root_current(&self.root, ctx)?;
        // Never open-and-close another descriptor for the live SQLite inode.
        // Closing any such descriptor releases this process's POSIX record
        // locks, including locks held by SQLite on its own descriptor.
        if self.key != regular_key(&self.root, &self.name, ctx)? {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let root_file: File = rustix::io::fcntl_dupfd_cloexec(&self.root.fd, 3)
            .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?
            .into();
        private(&root_file, true, ctx)?;
        Ok(())
    }

    pub fn sync_namespace(&self, ctx: &PlatformContext) -> Result<(), PlatformError> {
        self.recheck(ctx)?;
        fs::fsync(&self.root.fd).map_err(|e| native_error(ctx, e, PlatformPhase::Synced, true))
    }

    /// Lets other commands open a catalog that this command had alone. Another
    /// command can take the guard at that moment; then this one is busy and can
    /// try again.
    pub fn share(&mut self, ctx: &PlatformContext) -> Result<(), PlatformError> {
        live(ctx, PlatformPhase::Opened)?;
        if self.alone
            && let Some(guard) = &self.catalog_guard
        {
            guard
                .unlock()
                .map_err(|e| io_error(ctx, e, PlatformPhase::Opened, false))?;
            guard.try_lock_shared().map_err(|e| lock_error(ctx, e))?;
            self.alone = false;
        }
        Ok(())
    }
}

impl CatalogStage {
    pub fn sqlite_path(&self) -> &Path {
        &self.path
    }

    /// Gives the file its name. It stays busy for other commands until
    /// [`CatalogFile::share`], so none of them opens an unfinished catalog.
    pub fn publish(self, relative_name: &str, ctx: &PlatformContext) -> FsMutation<CatalogFile> {
        let reject = |error| FsMutation::Rejected { error };
        let name = match name(relative_name, ctx) {
            Ok(v) => v,
            Err(e) => return reject(e),
        };
        if name != self.destination || ctx.operation_id.0 != self.operation_id.0 {
            return reject(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        if let Err(e) = root_current(&self.root, ctx) {
            return reject(e);
        }
        let current = match regular(&self.root, &self.name, ctx) {
            Ok(v) => v,
            Err(e) => return reject(e),
        };
        match same(&self.main, &current, ctx) {
            Ok(true) => {}
            Ok(false) => {
                return reject(error(
                    ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            Err(e) => return reject(e),
        }
        drop(current);
        let metadata = match self.main.metadata() {
            Ok(v) => v,
            Err(e) => return reject(io_error(ctx, e, PlatformPhase::Staged, false)),
        };
        if metadata.len() > self.max_bytes {
            return reject(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Staged,
                false,
            ));
        }
        // The engine must checkpoint, leave DELETE mode and close before this
        // transition. Publishing only a main file while a stage WAL exists loses data.
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = self.name.clone();
            sidecar.push(suffix);
            match fs::statat(&self.root.fd, sidecar, fs::AtFlags::SYMLINK_NOFOLLOW) {
                Err(rustix::io::Errno::NOENT) => {}
                Ok(_) => {
                    return reject(error(
                        ctx,
                        PlatformErrorCode::AlreadyExists,
                        PlatformPhase::Staged,
                        false,
                    ));
                }
                Err(e) => return reject(native_error(ctx, e, PlatformPhase::Staged, false)),
            }
        }
        if let Err(e) = sync_file(&self.main) {
            return reject(io_error(ctx, e, PlatformPhase::Staged, false));
        }
        if let Err(e) = fs::renameat_with(
            &self.root.fd,
            &self.name,
            &self.root.fd,
            &name,
            fs::RenameFlags::NOREPLACE,
        ) {
            if e == rustix::io::Errno::INTR || e == rustix::io::Errno::IO {
                return FsMutation::Unknown {
                    operation_id: self.operation_id,
                    phase: PlatformPhase::NameChanged,
                };
            }
            return reject(native_error(ctx, e, PlatformPhase::Staged, false));
        }
        drop(self.main);
        let key = match regular_key(&self.root, &name, ctx) {
            Ok(v) => v,
            Err(_) => {
                return FsMutation::Unknown {
                    operation_id: self.operation_id,
                    phase: PlatformPhase::NameChanged,
                };
            }
        };
        if fs::fsync(&self.root.fd).is_err() {
            return FsMutation::Unknown {
                operation_id: self.operation_id,
                phase: PlatformPhase::NameChanged,
            };
        }
        let file = CatalogFile {
            root: self.root,
            _root_guard: self.root_guard,
            catalog_guard: Some(self.guard),
            alone: true,
            key,
            path: self.path.with_file_name(&name),
            name,
            profile: self.profile,
        };
        if file.recheck(ctx).is_err() {
            return FsMutation::Unknown {
                operation_id: self.operation_id,
                phase: PlatformPhase::NameChanged,
            };
        }
        FsMutation::Applied {
            value: file,
            durability: NativeDurability::Confirmed {
                profile_id: self.profile.as_bytes().to_vec(),
            },
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::ResourceLock;
    use std::fs::{File, TryLockError};
    use std::os::fd::AsRawFd;

    #[test]
    fn dropping_a_resource_lock_releases_it_with_an_inherited_descriptor() {
        let owner = File::from(
            rustix::fs::memfd_create("resource-lock", rustix::fs::MemfdFlags::CLOEXEC).unwrap(),
        );
        let contender = File::open(format!("/proc/self/fd/{}", owner.as_raw_fd())).unwrap();
        let inherited = owner.try_clone().unwrap();
        owner.try_lock_shared().unwrap();
        let guard = ResourceLock(owner);

        assert!(matches!(
            contender.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        drop(guard);
        contender.try_lock().unwrap();
        drop(inherited);
    }
}
