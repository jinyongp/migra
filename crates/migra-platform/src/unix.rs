//! Opened-directory native primitives. No ambient path is reopened after root
//! acquisition. Higher layers retain publication journals and managed markers.
//! The process/IPC providers compose these primitives separately.
//! Every duplicated capability descriptor uses atomic CLOEXEC duplication;
//! ordinary dup clears it and races concurrent writer/adapter process spawning.

use crate::{paths, *};
use rustix::{
    fd::OwnedFd,
    fs::{self, Mode, OFlags},
};
use sha2::{Digest as _, Sha256};
use std::{
    cell::Cell,
    ffi::{OsStr, OsString},
    fs::File,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{FileExt, MetadataExt},
    },
    sync::atomic::{AtomicU64, Ordering},
    time::UNIX_EPOCH,
};

#[cfg(target_os = "macos")]
mod apple;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod catalog;
mod directory_stage;
#[cfg(target_os = "linux")]
pub mod executable;
#[cfg(target_os = "macos")]
#[path = "unix/apple_executable.rs"]
pub mod executable;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod flat_removal;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod ipc;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod private_input;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod process;
pub use crate::read_only;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod source;
pub use directory_stage::StagedDirectory;

pub fn terminal_columns(output: impl std::os::fd::AsFd) -> Option<u16> {
    let columns = rustix::termios::tcgetwinsize(output).ok()?.ws_col;
    (columns != 0).then_some(columns)
}

pub struct Directory {
    fd: OwnedFd,
    writable: bool,
    path: std::path::PathBuf,
}

fn stat_device(stat: &fs::Stat) -> u64 {
    #[cfg(target_os = "macos")]
    {
        stat.st_dev as u64
    }
    #[cfg(not(target_os = "macos"))]
    {
        stat.st_dev
    }
}

fn sync_file(file: &File) -> std::io::Result<()> {
    file.sync_all()?;
    #[cfg(target_os = "macos")]
    fs::fcntl_fullfsync(file)?;
    Ok(())
}
impl RootHandle for Directory {}

/// A process-local observation, not authority recovered from a serialized key.
pub struct Identity {
    key: NativeObjectKey,
}
impl FileIdentity for Identity {}

#[derive(PartialEq, Eq)]
pub struct Change {
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    links: u64,
}
impl ChangeToken for Change {}

pub struct Observation {
    pub identity: Identity,
    pub change: Change,
    pub byte_length: u64,
}

pub struct OpenFile {
    file: File,
    initial: Change,
    ctx: PlatformContext,
    limit: u64,
    consumed: Cell<u64>,
}

pub struct StagedFile {
    parent: OwnedFd,
    name: OsString,
    file: File,
    ctx: PlatformContext,
    length: u64,
    synced: Option<Change>,
    verified: Option<Change>,
    read: u64,
}

fn error(
    ctx: &PlatformContext,
    code: PlatformErrorCode,
    phase: PlatformPhase,
    mutated: bool,
) -> PlatformError {
    PlatformError {
        code,
        phase,
        os_code: None,
        operation_id: NativeOperationId(ctx.operation_id.0.clone()),
        may_have_mutated: mutated,
    }
}

fn io_error(
    ctx: &PlatformContext,
    source: std::io::Error,
    phase: PlatformPhase,
    mutated: bool,
) -> PlatformError {
    let code = match source.kind() {
        std::io::ErrorKind::NotFound => PlatformErrorCode::Missing,
        std::io::ErrorKind::PermissionDenied => PlatformErrorCode::PermissionDenied,
        std::io::ErrorKind::AlreadyExists => PlatformErrorCode::AlreadyExists,
        std::io::ErrorKind::WouldBlock => PlatformErrorCode::Busy,
        std::io::ErrorKind::Unsupported => PlatformErrorCode::Unsupported,
        _ => PlatformErrorCode::Io,
    };
    let mut out = error(ctx, code, phase, mutated);
    out.os_code = source.raw_os_error();
    out
}

fn native_error(
    ctx: &PlatformContext,
    source: rustix::io::Errno,
    phase: PlatformPhase,
    mutated: bool,
) -> PlatformError {
    io_error(ctx, source.into(), phase, mutated)
}

/// Bounded nonblocking OS entropy. No PRNG seed, clock, PID, file fallback or
/// weak identity is substituted when the kernel cannot supply entropy.
#[cfg(target_os = "linux")]
pub fn random_bytes(bytes: &mut [u8], ctx: &PlatformContext) -> Result<(), PlatformError> {
    if bytes.is_empty() || bytes.len() > 4096 || bytes.len() as u64 > ctx.max_read_bytes {
        return Err(error(
            ctx,
            PlatformErrorCode::BudgetExceeded,
            PlatformPhase::BeforeOpen,
            false,
        ));
    }
    let mut offset = 0;
    for _ in 0..32 {
        live(ctx, PlatformPhase::BeforeOpen)?;
        match rustix::rand::getrandom(&mut bytes[offset..], rustix::rand::GetRandomFlags::NONBLOCK)
        {
            Ok(0) => {
                return Err(error(
                    ctx,
                    PlatformErrorCode::Io,
                    PlatformPhase::BeforeOpen,
                    false,
                ));
            }
            Ok(count) => {
                offset += count;
                if offset == bytes.len() {
                    live(ctx, PlatformPhase::BeforeOpen)?;
                    return Ok(());
                }
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(rustix::io::Errno::AGAIN) => {
                return Err(error(
                    ctx,
                    PlatformErrorCode::Busy,
                    PlatformPhase::BeforeOpen,
                    false,
                ));
            }
            Err(source) => return Err(native_error(ctx, source, PlatformPhase::BeforeOpen, false)),
        }
    }
    Err(error(
        ctx,
        PlatformErrorCode::Busy,
        PlatformPhase::BeforeOpen,
        false,
    ))
}

/// Uses the OS monotonic clock, matching PlatformContext's nanosecond domain.
pub fn monotonic_ns() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    u64::try_from(now.tv_sec)
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
        .saturating_add(now.tv_nsec as u64)
}

fn live(ctx: &PlatformContext, phase: PlatformPhase) -> Result<(), PlatformError> {
    if ctx.operation_id.0.is_empty() {
        return Err(error(ctx, PlatformErrorCode::Internal, phase, false));
    }
    if ctx
        .deadline_monotonic_ns
        .is_some_and(|deadline| monotonic_ns() >= deadline)
    {
        return Err(error(ctx, PlatformErrorCode::Deadline, phase, false));
    }
    Ok(())
}

fn component<'a>(path: &'a NativePath, ctx: &PlatformContext) -> Result<&'a OsStr, PlatformError> {
    match path {
        NativePath::Unix { bytes } => Ok(OsStr::from_bytes(bytes)),
        _ => Err(error(
            ctx,
            PlatformErrorCode::InvalidPath,
            PlatformPhase::BeforeOpen,
            false,
        )),
    }
}

fn directory_at(
    parent: &OwnedFd,
    name: &OsStr,
    ctx: &PlatformContext,
) -> Result<OwnedFd, PlatformError> {
    live(ctx, PlatformPhase::BeforeOpen)?;
    fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| native_error(ctx, e, PlatformPhase::BeforeOpen, false))
}

fn parent_at(
    root: &OwnedFd,
    relative: &RelativePath,
    ctx: &PlatformContext,
) -> Result<(OwnedFd, OsString), PlatformError> {
    live(ctx, PlatformPhase::BeforeOpen)?;
    paths::validate_relative(relative, paths::Encoding::Unix).map_err(|_| {
        error(
            ctx,
            PlatformErrorCode::InvalidPath,
            PlatformPhase::BeforeOpen,
            false,
        )
    })?;
    if relative.segments.len() as u64 > ctx.max_entries {
        return Err(error(
            ctx,
            PlatformErrorCode::BudgetExceeded,
            PlatformPhase::BeforeOpen,
            false,
        ));
    }
    let mut parent = rustix::io::fcntl_dupfd_cloexec(root, 3)
        .map_err(|e| native_error(ctx, e, PlatformPhase::BeforeOpen, false))?;
    for segment in &relative.segments[..relative.segments.len() - 1] {
        parent = directory_at(&parent, component(segment, ctx)?, ctx)?;
    }
    Ok((
        parent,
        component(
            relative.segments.last().expect("validated nonempty path"),
            ctx,
        )?
        .to_owned(),
    ))
}

impl Directory {
    pub fn sync_metadata(&self, ctx: &PlatformContext) -> Result<(), PlatformError> {
        live(ctx, PlatformPhase::Synced)?;
        fs::fsync(&self.fd).map_err(|e| native_error(ctx, e, PlatformPhase::Synced, true))
    }
    pub fn stage_directory(&self, ctx: PlatformContext) -> Result<StagedDirectory, PlatformError> {
        StagedDirectory::create(self, ctx, None)
    }

    pub fn open_directory(
        &self,
        relative: RelativePath,
        ctx: &PlatformContext,
    ) -> Result<Self, PlatformError> {
        let (parent, name) = parent_at(&self.fd, &relative, ctx)?;
        let fd = directory_at(&parent, &name, ctx)?;
        let mut path = self.path.clone();
        for segment in &relative.segments {
            path.push(component(segment, ctx)?);
        }
        Ok(Self {
            fd,
            path,
            writable: self.writable,
        })
    }
    pub fn open(request: RootOpen) -> Result<Self, PlatformError> {
        let RootOpen { path, mode, ctx } = request;
        live(&ctx, PlatformPhase::BeforeOpen)?;
        if ctx.max_entries == 0 {
            return Err(error(
                &ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let bytes = match path {
            NativePath::Unix { bytes } if bytes.first() == Some(&b'/') && !bytes.contains(&0) => {
                bytes
            }
            _ => {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::InvalidPath,
                    PlatformPhase::BeforeOpen,
                    false,
                ));
            }
        };
        let mut fd = fs::open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| native_error(&ctx, e, PlatformPhase::BeforeOpen, false))?;
        let path = std::path::PathBuf::from(OsStr::from_bytes(&bytes));
        let writable = mode != RootMode::ExistingReadOnly;
        if bytes == b"/" {
            if mode == RootMode::CreatePrivateIfAbsent {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::PermissionDenied,
                    PlatformPhase::Opened,
                    false,
                ));
            }
            return Ok(Self { fd, writable, path });
        }
        let segments: Vec<&[u8]> = bytes[1..].split(|b| *b == b'/').collect();
        if segments.len() as u64 > ctx.max_entries {
            return Err(error(
                &ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        for (index, segment) in segments.iter().enumerate() {
            let relative = RelativePath {
                segments: vec![NativePath::Unix {
                    bytes: segment.to_vec(),
                }],
            };
            paths::validate_relative(&relative, paths::Encoding::Unix).map_err(|_| {
                error(
                    &ctx,
                    PlatformErrorCode::InvalidPath,
                    PlatformPhase::BeforeOpen,
                    false,
                )
            })?;
            let name = OsStr::from_bytes(segment);
            let mut created = false;
            if index + 1 == segments.len() && mode == RootMode::CreatePrivateIfAbsent {
                if ctx.max_write_bytes == 0 {
                    return Err(error(
                        &ctx,
                        PlatformErrorCode::BudgetExceeded,
                        PlatformPhase::BeforeOpen,
                        false,
                    ));
                }
                match fs::mkdirat(&fd, name, Mode::RWXU) {
                    Ok(()) => {
                        created = true;
                    }
                    Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(native_error(&ctx, e, PlatformPhase::BeforeOpen, false)),
                }
            }
            let next = directory_at(&fd, name, &ctx).map_err(|mut e| {
                e.may_have_mutated = created;
                e
            })?;
            if index + 1 == segments.len() && mode == RootMode::CreatePrivateIfAbsent {
                let stat = fs::fstat(&next)
                    .map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, created))?;
                if stat.st_mode & 0o077 != 0 || stat.st_uid != rustix::process::geteuid().as_raw() {
                    return Err(error(
                        &ctx,
                        PlatformErrorCode::PermissionDenied,
                        PlatformPhase::Opened,
                        created,
                    ));
                }
                if created {
                    fs::fsync(&next)
                        .and_then(|_| fs::fsync(&fd))
                        .map_err(|e| native_error(&ctx, e, PlatformPhase::NameChanged, true))?;
                }
            }
            fd = next;
        }
        Ok(Self { fd, writable, path })
    }

    /// List one directory below the root without following any component or
    /// child. An empty path lists the root itself.
    pub fn list(
        &self,
        relative: &RelativePath,
        ctx: &PlatformContext,
    ) -> Result<Vec<ListedEntry>, PlatformError> {
        live(ctx, PlatformPhase::BeforeOpen)?;
        if relative.segments.len() as u64 > ctx.max_entries {
            return Err(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let mut directory = rustix::io::fcntl_dupfd_cloexec(&self.fd, 3)
            .map_err(|e| native_error(ctx, e, PlatformPhase::BeforeOpen, false))?;
        for segment in &relative.segments {
            let path = RelativePath {
                segments: vec![match segment {
                    NativePath::Unix { bytes } => NativePath::Unix {
                        bytes: bytes.clone(),
                    },
                    NativePath::Windows { .. } => {
                        return Err(error(
                            ctx,
                            PlatformErrorCode::InvalidPath,
                            PlatformPhase::BeforeOpen,
                            false,
                        ));
                    }
                }],
            };
            paths::validate_relative(&path, paths::Encoding::Unix).map_err(|_| {
                error(
                    ctx,
                    PlatformErrorCode::InvalidPath,
                    PlatformPhase::BeforeOpen,
                    false,
                )
            })?;
            directory = directory_at(&directory, component(segment, ctx)?, ctx)?;
        }
        let mut entries = vec![];
        for item in fs::Dir::read_from(&directory)
            .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?
        {
            live(ctx, PlatformPhase::Opened)?;
            let item = item.map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
            let name = item.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            if entries.len() as u64 >= ctx.max_entries {
                return Err(error(
                    ctx,
                    PlatformErrorCode::BudgetExceeded,
                    PlatformPhase::Opened,
                    false,
                ));
            }
            let os = OsStr::from_bytes(name);
            let stat = fs::statat(&directory, os, fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
            let kind = match fs::FileType::from_raw_mode(stat.st_mode) {
                fs::FileType::RegularFile => ListedKind::File,
                fs::FileType::Directory => ListedKind::Directory,
                fs::FileType::Symlink => ListedKind::Link {
                    target: OsString::from_vec(
                        fs::readlinkat(&directory, os, Vec::new())
                            .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?
                            .into_bytes(),
                    ),
                },
                _ => ListedKind::Other,
            };
            entries.push(ListedEntry {
                name: NativePath::Unix {
                    bytes: name.to_vec(),
                },
                kind,
            });
        }
        Ok(entries)
    }

    pub fn read(&self, request: ReadOpen<Identity>) -> Result<OpenFile, PlatformError> {
        let ReadOpen {
            relative,
            expected_identity,
            max_bytes,
            ctx,
        } = request;
        live(&ctx, PlatformPhase::BeforeOpen)?;
        let (parent, name) = parent_at(&self.fd, &relative, &ctx)?;
        // NONBLOCK prevents a substituted FIFO/device from hanging before the
        // regular-file check. Every path component has already been no-follow.
        let fd = fs::openat(
            &parent,
            &name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| native_error(&ctx, e, PlatformPhase::BeforeOpen, false))?;
        let native_file: File = fd.into();
        let observed = observation(&native_file, &ctx)?;
        let file = OpenFile {
            file: native_file,
            initial: observed.change,
            ctx,
            limit: max_bytes,
            consumed: Cell::new(0),
        };
        if observed.byte_length > max_bytes {
            return Err(error(
                &file.ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Opened,
                false,
            ));
        }
        if expected_identity.is_some_and(|expected| expected.key != observed.identity.key) {
            return Err(error(
                &file.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(file)
    }

    /// The staging name is exclusive and retained after failures/drop for the
    /// original operation's reconciliation. Dropping is never an abort proof.
    pub fn stage_file(&self, ctx: PlatformContext) -> Result<StagedFile, PlatformError> {
        self.stage_file_kind(ctx, false)
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn stage_owned_file(
        &self,
        ctx: PlatformContext,
    ) -> Result<StagedFile, PlatformError> {
        self.stage_file_kind(ctx, true)
    }
    fn stage_file_kind(
        &self,
        ctx: PlatformContext,
        owned: bool,
    ) -> Result<StagedFile, PlatformError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        live(&ctx, PlatformPhase::BeforeOpen)?;
        if !self.writable {
            return Err(error(
                &ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        if ctx.max_entries == 0 || ctx.max_write_bytes == 0 {
            return Err(error(
                &ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let digest = Sha256::digest(&ctx.operation_id.0);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let name: OsString = if owned {
            format!(".migra-owned-file-{hex}").into()
        } else {
            format!(
                ".migra-stage-{hex}-{:x}-{:x}-{:x}",
                std::process::id(),
                monotonic_ns(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )
            .into()
        };
        let fd = fs::openat(
            &self.fd,
            &name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| native_error(&ctx, e, PlatformPhase::BeforeOpen, false))?;
        let parent = rustix::io::fcntl_dupfd_cloexec(&self.fd, 3)
            .map_err(|e| native_error(&ctx, e, PlatformPhase::Staged, true))?;
        Ok(StagedFile {
            parent,
            name,
            file: fd.into(),
            ctx,
            length: 0,
            synced: None,
            verified: None,
            read: 0,
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn recover_owned_file(
        &self,
        ctx: PlatformContext,
    ) -> Result<StagedFile, PlatformError> {
        self.recover_owned_file_kind(ctx, true)
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn recover_owned_replacement(
        &self,
        ctx: PlatformContext,
    ) -> Result<StagedFile, PlatformError> {
        self.recover_owned_file_kind(ctx, false)
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn recover_owned_file_kind(
        &self,
        ctx: PlatformContext,
        private: bool,
    ) -> Result<StagedFile, PlatformError> {
        live(&ctx, PlatformPhase::BeforeOpen)?;
        if !self.writable {
            return Err(error(
                &ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let hex: String = Sha256::digest(&ctx.operation_id.0)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let name: OsString = format!(".migra-owned-file-{hex}").into();
        let file: File = fs::openat(
            &self.fd,
            &name,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .or_else(|e| {
            if !private && e == rustix::io::Errno::ACCESS {
                fs::openat(
                    &self.fd,
                    &name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                )
            } else {
                Err(e)
            }
        })
        .map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?
        .into();
        let stat = file
            .metadata()
            .map_err(|e| io_error(&ctx, e, PlatformPhase::Opened, false))?;
        let root =
            fs::fstat(&self.fd).map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?;
        if !stat.is_file()
            || stat.nlink() != 1
            || (private && stat.uid() != rustix::process::geteuid().as_raw())
            || (private && stat.mode() & 0o777 != 0o600)
            || (private && stat.mode() & 0o7000 != 0)
            || stat.dev() != stat_device(&root)
            || stat.len()
                > if private {
                    ctx.max_write_bytes
                } else {
                    ctx.max_write_bytes.max(ctx.max_read_bytes)
                }
        {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(StagedFile {
            parent: rustix::io::fcntl_dupfd_cloexec(&self.fd, 3)
                .map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?,
            name,
            file,
            ctx,
            length: stat.len(),
            synced: None,
            verified: None,
            read: 0,
        })
    }
}

fn observation(file: &File, ctx: &PlatformContext) -> Result<Observation, PlatformError> {
    live(ctx, PlatformPhase::Opened)?;
    let meta = file
        .metadata()
        .map_err(|e| io_error(ctx, e, PlatformPhase::Opened, false))?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(error(
            ctx,
            PlatformErrorCode::Unsupported,
            PlatformPhase::Opened,
            false,
        ));
    }
    let birthtime_ns = meta
        .created()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| u64::try_from(d.as_nanos()).ok());
    Ok(Observation {
        identity: Identity {
            key: NativeObjectKey::Posix {
                device: meta.dev(),
                inode: meta.ino(),
                birthtime_ns,
            },
        },
        change: Change {
            length: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
            links: meta.nlink(),
        },
        byte_length: meta.len(),
    })
}

impl OpenFile {
    pub(crate) fn require_unchanged(&self, change: &Change) -> Result<(), PlatformError> {
        if change != &self.initial {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(())
    }

    /// Check the opened file's current owner and exact private access mode.
    pub fn require_private_mode(&self, executable: bool) -> Result<(), PlatformError> {
        live(&self.ctx, PlatformPhase::Opened)?;
        let metadata = self
            .file
            .metadata()
            .map_err(|cause| io_error(&self.ctx, cause, PlatformPhase::Opened, false))?;
        let expected = if executable { 0o700 } else { 0o600 };
        if metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.mode() & 0o7777 != expected
        {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::Opened,
                false,
            ));
        }
        self.observe()?;
        Ok(())
    }

    /// Charge a new caller-supplied read budget to the same previously opened
    /// file. Reopening a path after verification could select unrelated bytes.
    pub fn duplicate_reader(
        &self,
        ctx: PlatformContext,
        maximum: u64,
    ) -> Result<Self, PlatformError> {
        let observed = observation(&self.file, &ctx)?;
        if observed.change != self.initial {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        if observed.byte_length > maximum || observed.byte_length > ctx.max_read_bytes {
            return Err(error(
                &ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Opened,
                false,
            ));
        }
        let file = self
            .file
            .try_clone()
            .map_err(|cause| io_error(&ctx, cause, PlatformPhase::Opened, false))?;
        Ok(Self {
            file,
            initial: observed.change,
            ctx,
            limit: maximum,
            consumed: Cell::new(0),
        })
    }

    pub fn sync_snapshot(&self) -> Result<(), PlatformError> {
        if self.observe()?.change != self.initial {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        sync_file(&self.file).map_err(|e| io_error(&self.ctx, e, PlatformPhase::Synced, true))?;
        if self.observe()?.change != self.initial {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Synced,
                true,
            ));
        }
        Ok(())
    }
    pub fn observe(&self) -> Result<Observation, PlatformError> {
        observation(&self.file, &self.ctx)
    }

    pub fn read_chunk(&self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        live(&self.ctx, PlatformPhase::Opened)?;
        let remaining = self.ctx.max_read_bytes.saturating_sub(self.consumed.get());
        if range.max_bytes == 0 || range.offset > self.limit {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Opened,
                false,
            ));
        }
        let before = self.observe()?;
        if before.change != self.initial {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        if before.byte_length > self.limit || (remaining == 0 && range.offset < before.byte_length)
        {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Opened,
                false,
            ));
        }
        let count = range
            .max_bytes
            .min(remaining)
            .min(self.limit.saturating_sub(range.offset))
            .min(1024 * 1024);
        let mut bytes = vec![0; count as usize];
        let read = self
            .file
            .read_at(&mut bytes, range.offset)
            .map_err(|e| io_error(&self.ctx, e, PlatformPhase::Opened, false))?;
        bytes.truncate(read);
        self.consumed.set(self.consumed.get() + read as u64);
        if before.change != self.observe()?.change {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(NativeChunk {
            offset: range.offset,
            end: range.offset.saturating_add(read as u64) >= before.byte_length,
            bytes,
        })
    }

    pub fn digest(&self) -> Result<Sha256Bytes, PlatformError> {
        self.digest_framed(None)
    }
    pub fn digest_domain(&self, domain: &[u8]) -> Result<Sha256Bytes, PlatformError> {
        if domain.is_empty() || domain.contains(&0) {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                false,
            ));
        }
        self.digest_framed(Some(domain))
    }
    fn digest_framed(&self, domain: Option<&[u8]>) -> Result<Sha256Bytes, PlatformError> {
        let before = self.observe()?;
        let mut hash = Sha256::new();
        if let Some(domain) = domain {
            hash.update(domain);
            hash.update([0]);
        }
        let mut offset = 0;
        loop {
            let chunk = self.read_chunk(NativeReadRange {
                offset,
                max_bytes: 65536,
            })?;
            offset += chunk.bytes.len() as u64;
            hash.update(&chunk.bytes);
            if chunk.end {
                break;
            }
            if chunk.bytes.is_empty() {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::Corrupt,
                    PlatformPhase::Opened,
                    false,
                ));
            }
        }
        if before.change != self.observe()?.change {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(hash.finalize().into())
    }

    pub fn capture_evidence(
        &self,
        generation: Vec<u8>,
        marker: &Self,
        marker_relative: RelativePath,
        expected_sha256: Sha256Bytes,
    ) -> Result<NativeFileEvidence, PlatformError> {
        paths::validate_relative(&marker_relative, paths::Encoding::Unix).map_err(|_| {
            error(
                &self.ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::Opened,
                false,
            )
        })?;
        let before = self.observe()?;
        if generation.is_empty()
            || !matches!(
                &before.identity.key,
                NativeObjectKey::Posix {
                    birthtime_ns: Some(_),
                    ..
                }
            )
        {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                false,
            ));
        }
        let marker_before = marker.observe()?;
        let marker_sha256 = marker.digest()?;
        let content_sha256 = self.digest()?;
        if content_sha256 != expected_sha256 || marker_before.byte_length == 0 {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::Corrupt,
                PlatformPhase::Opened,
                false,
            ));
        }
        if before.change != self.observe()?.change
            || marker_before.change != marker.observe()?.change
        {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(NativeFileEvidence {
            profile_id: b"unix-openat-unverified".to_vec(),
            object_key: before.identity.key,
            managed_generation: generation,
            marker_relative,
            marker_sha256,
            content_sha256,
            byte_length: before.byte_length,
        })
    }
}

impl StagedFile {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn publish_replacing(
        self,
        root: &Directory,
        relative: RelativePath,
        expected: &source::SourceFile,
    ) -> FsMutation<PublishedEntry<Identity>> {
        let prepare = (|| {
            if !root.writable {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::PermissionDenied,
                    PlatformPhase::BeforeOpen,
                    false,
                ));
            }
            expected.current()?;
            let current = observation(&self.file, &self.ctx)?;
            if self.synced.as_ref() != Some(&current.change)
                || self.verified.as_ref() != Some(&current.change)
            {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            let source = fs::statat(&self.parent, &self.name, fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Staged, false))?;
            if !matches!(&current.identity.key, NativeObjectKey::Posix { device, inode, .. } if stat_device(&source) == *device && source.st_ino == *inode)
            {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            let (parent, name) = parent_at(&root.fd, &relative, &self.ctx)?;
            let target = fs::statat(&parent, &name, fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Opened, false))?;
            let old = expected.file.observe()?;
            if !matches!(&old.identity.key, NativeObjectKey::Posix { device, inode, .. } if stat_device(&target) == *device && target.st_ino == *inode)
            {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Opened,
                    false,
                ));
            }
            expected.current()?;
            Ok((parent, name, current.identity))
        })();
        let (parent, name, identity) = match prepare {
            Ok(value) => value,
            Err(error) => return FsMutation::Rejected { error },
        };
        if let Err(e) = fs::renameat_with(
            &self.parent,
            &self.name,
            &parent,
            &name,
            fs::RenameFlags::EXCHANGE,
        ) {
            if e == rustix::io::Errno::INTR || e == rustix::io::Errno::IO {
                return FsMutation::Unknown {
                    operation_id: self.ctx.operation_id,
                    phase: PlatformPhase::NameChanged,
                };
            }
            return FsMutation::Rejected {
                error: native_error(&self.ctx, e, PlatformPhase::Staged, false),
            };
        }
        // Exchange retains whichever file actually occupied the target. A
        // racing external replacement is never unlinked or exchanged back.
        let retained = fs::statat(&self.parent, &self.name, fs::AtFlags::SYMLINK_NOFOLLOW);
        let original = expected.file.observe();
        if !matches!((retained, original), (Ok(retained), Ok(original)) if matches!(original.identity.key,
            NativeObjectKey::Posix { device, inode, .. } if stat_device(&retained) == device && retained.st_ino == inode))
        {
            return FsMutation::Unknown {
                operation_id: self.ctx.operation_id,
                phase: PlatformPhase::NameChanged,
            };
        }
        let named = fs::statat(&parent, &name, fs::AtFlags::SYMLINK_NOFOLLOW);
        if !named.is_ok_and(|stat| matches!(&identity.key, NativeObjectKey::Posix { device, inode, .. } if stat_device(&stat) == *device && stat.st_ino == *inode))
            || fs::fsync(&parent).and_then(|_| fs::fsync(&self.parent)).is_err() {
            return FsMutation::Unknown { operation_id: self.ctx.operation_id, phase: PlatformPhase::NameChanged };
        }
        FsMutation::Applied {
            value: PublishedEntry {
                relative,
                identity,
                kind: StageKind::RegularFile,
            },
            durability: NativeDurability::Unknown {
                profile_id: b"unix-openat-unverified".to_vec(),
                phase: PlatformPhase::NameChanged,
            },
        }
    }
    pub fn read_chunk(&mut self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        let before = observation(&self.file, &self.ctx)?;
        if range.max_bytes == 0
            || range.offset > self.length
            || before.byte_length != self.length
            || self
                .verified
                .as_ref()
                .is_some_and(|change| change != &before.change)
        {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::Staged,
                false,
            ));
        }
        let count = range.max_bytes.min(self.length - range.offset).min(65536);
        if count > self.remaining_read_bytes() {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Staged,
                false,
            ));
        }
        let mut bytes = vec![0; count as usize];
        let mut read = 0;
        while read < bytes.len() {
            live(&self.ctx, PlatformPhase::Staged)?;
            let n = self
                .file
                .read_at(&mut bytes[read..], range.offset + read as u64)
                .map_err(|e| io_error(&self.ctx, e, PlatformPhase::Staged, false))?;
            if n == 0 {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            self.read += n as u64;
            read += n;
        }
        if observation(&self.file, &self.ctx)?.change != before.change {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        Ok(NativeChunk {
            offset: range.offset,
            end: range.offset + read as u64 == self.length,
            bytes,
        })
    }
    pub fn byte_length(&self) -> u64 {
        self.length
    }
    pub fn remaining_read_bytes(&self) -> u64 {
        self.ctx.max_read_bytes.saturating_sub(self.read)
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn object_identity(&self) -> Result<Sha256Bytes, PlatformError> {
        source::identity_digest(observation(&self.file, &self.ctx)?.identity, &self.ctx)
    }
    pub fn digest(&mut self) -> Result<Sha256Bytes, PlatformError> {
        let before = observation(&self.file, &self.ctx)?;
        let file = rustix::io::fcntl_dupfd_cloexec(&self.file, 3)
            .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Staged, false))?;
        let snapshot = OpenFile {
            file: file.into(),
            initial: observation(&self.file, &self.ctx)?.change,
            ctx: PlatformContext {
                operation_id: NativeOperationId(self.ctx.operation_id.0.clone()),
                deadline_monotonic_ns: self.ctx.deadline_monotonic_ns,
                max_read_bytes: self.ctx.max_read_bytes.saturating_sub(self.read),
                max_write_bytes: 0,
                max_entries: self.ctx.max_entries,
                max_processes: 0,
            },
            limit: self.length,
            consumed: Cell::new(0),
        };
        let digest = snapshot.digest();
        self.read = self.read.saturating_add(snapshot.consumed.get());
        let after = observation(&self.file, &self.ctx)?;
        if before.change != after.change || before.byte_length != self.length {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        let digest = digest?;
        self.verified = Some(after.change);
        Ok(digest)
    }
    pub fn append(&mut self, offset: u64, bytes: &[u8]) -> Result<u64, PlatformError> {
        live(&self.ctx, PlatformPhase::Staged)?;
        if offset != self.length {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        let next = offset
            .checked_add(bytes.len() as u64)
            .filter(|length| *length <= self.ctx.max_write_bytes)
            .ok_or_else(|| {
                error(
                    &self.ctx,
                    PlatformErrorCode::BudgetExceeded,
                    PlatformPhase::Staged,
                    false,
                )
            })?;
        self.synced = None;
        self.verified = None;
        let mut written = 0;
        while written < bytes.len() {
            live(&self.ctx, PlatformPhase::Staged).map_err(|mut e| {
                e.may_have_mutated = written > 0;
                e
            })?;
            let n = self
                .file
                .write_at(&bytes[written..], offset + written as u64)
                .map_err(|e| io_error(&self.ctx, e, PlatformPhase::Staged, true))?;
            if n == 0 {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::Io,
                    PlatformPhase::Staged,
                    true,
                ));
            }
            written += n;
            // Retain the actual append position even after a later short-write error.
            self.length = offset + written as u64;
        }
        self.length = next;
        Ok(written as u64)
    }

    pub fn sync(&mut self) -> Result<(), PlatformError> {
        live(&self.ctx, PlatformPhase::Staged)?;
        let before = observation(&self.file, &self.ctx)?;
        if self
            .verified
            .as_ref()
            .is_some_and(|change| change != &before.change)
        {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        sync_file(&self.file)
            .and_then(|_| fs::fsync(&self.parent).map_err(Into::into))
            .map_err(|e| io_error(&self.ctx, e, PlatformPhase::Staged, true))?;
        let after = observation(&self.file, &self.ctx)?;
        if before.change != after.change {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                true,
            ));
        }
        self.synced = Some(after.change);
        Ok(())
    }

    /// A successful rename establishes the name only. Directory durability is
    /// reported independently; it is never inferred from rename success.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    pub fn publish(
        self,
        root: &Directory,
        relative: RelativePath,
    ) -> FsMutation<PublishedEntry<Identity>> {
        let rejected = |error| FsMutation::Rejected { error };
        if !root.writable {
            return rejected(error(
                &self.ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let current = match observation(&self.file, &self.ctx) {
            Ok(v) => v,
            Err(e) => return rejected(e),
        };
        if self.synced.as_ref() != Some(&current.change) {
            return rejected(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        let (parent, name) = match parent_at(&root.fd, &relative, &self.ctx) {
            Ok(v) => v,
            Err(e) => return rejected(e),
        };
        let identity = current.identity;
        // Stage must remain the exact opened inode, even if a cooperating caller
        // has moved names. No mutable source path is silently trusted.
        let source = match fs::statat(&self.parent, &self.name, fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(v) => v,
            Err(e) => return rejected(native_error(&self.ctx, e, PlatformPhase::Staged, false)),
        };
        let same = match &identity.key {
            NativeObjectKey::Posix { device, inode, .. } => {
                stat_device(&source) == *device && source.st_ino == *inode
            }
            _ => false,
        };
        if !same {
            return rejected(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        if let Err(e) = fs::renameat_with(
            &self.parent,
            &self.name,
            &parent,
            &name,
            fs::RenameFlags::NOREPLACE,
        ) {
            // EINTR/EIO are conservatively ambiguous; do not retry under a new operation.
            if e == rustix::io::Errno::INTR || e == rustix::io::Errno::IO {
                return FsMutation::Unknown {
                    operation_id: NativeOperationId(self.ctx.operation_id.0),
                    phase: PlatformPhase::NameChanged,
                };
            }
            return rejected(native_error(&self.ctx, e, PlatformPhase::Staged, false));
        }
        let published = fs::statat(&parent, &name, fs::AtFlags::SYMLINK_NOFOLLOW);
        if !published.is_ok_and(|stat| {
            stat.st_dev == source.st_dev
                && stat.st_ino == source.st_ino
                && stat.st_mode == source.st_mode
        }) {
            return FsMutation::Unknown {
                operation_id: NativeOperationId(self.ctx.operation_id.0),
                phase: PlatformPhase::NameChanged,
            };
        }
        // These primitives cannot certify a filesystem's power-loss profile.
        // The conformance-tested profile is supplied only by the provider probe.
        if fs::fsync(&parent)
            .and_then(|_| fs::fsync(&self.parent))
            .is_err()
        {
            return FsMutation::Unknown {
                operation_id: NativeOperationId(self.ctx.operation_id.0),
                phase: PlatformPhase::NameChanged,
            };
        }
        FsMutation::Applied {
            value: PublishedEntry {
                relative,
                identity,
                kind: StageKind::RegularFile,
            },
            durability: NativeDurability::Unknown {
                profile_id: b"unix-openat-unverified".to_vec(),
                phase: PlatformPhase::NameChanged,
            },
        }
    }
}
