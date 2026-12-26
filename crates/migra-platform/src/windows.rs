//! Windows filesystem observations anchored to opened directory handles.
use crate::*;
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    fs::File,
    os::windows::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
};

pub mod catalog;
pub mod executable;
pub mod flat_removal;
pub mod ipc;
pub mod private_input;
pub mod process;
pub mod source;
pub use crate::startup::{monotonic_ns, random_bytes};
pub use catalog::StagedDirectory;

pub struct Directory {
    handle: File,
    key: NativeObjectKey,
    path: PathBuf,
    writable: bool,
}
impl RootHandle for Directory {}

pub struct Identity(NativeObjectKey);
impl FileIdentity for Identity {}

#[derive(PartialEq, Eq)]
pub struct Change {
    identity: NativeObjectKey,
    created: u64,
    written: u64,
    length: u64,
    attributes: u32,
}
impl ChangeToken for Change {}

pub struct Observation {
    pub identity: Identity,
    pub change: Change,
    pub byte_length: u64,
}

pub struct OpenFile {
    handle: File,
    initial: Change,
    ctx: PlatformContext,
    consumed: Cell<u64>,
}

pub struct PrivateFileRead {
    file: OpenFile,
    owner: Vec<u8>,
    offset: u64,
}

pub struct StagedFile {
    file: File,
    length: u64,
    synced: Option<Change>,
    consumed: u64,
    source_stage: Option<catalog::ManagedDirectory>,
    ctx: PlatformContext,
}

pub struct ResourceGuard {
    handle: File,
    root_key: NativeObjectKey,
    subject: String,
}
impl RootMutationGuard for ResourceGuard {}

fn failure(ctx: &PlatformContext, phase: PlatformPhase, code: PlatformErrorCode) -> PlatformError {
    PlatformError {
        code,
        phase,
        os_code: None,
        operation_id: NativeOperationId(ctx.operation_id.0.clone()),
        may_have_mutated: false,
    }
}

fn io_failure(ctx: &PlatformContext, phase: PlatformPhase, cause: std::io::Error) -> PlatformError {
    use std::io::ErrorKind;
    let code = match (cause.kind(), cause.raw_os_error()) {
        (ErrorKind::NotFound, _) => PlatformErrorCode::Missing,
        (ErrorKind::AlreadyExists, _) => PlatformErrorCode::AlreadyExists,
        (ErrorKind::InvalidInput | ErrorKind::NotADirectory | ErrorKind::IsADirectory, _) => {
            PlatformErrorCode::InvalidPath
        }
        (ErrorKind::QuotaExceeded, _) => PlatformErrorCode::BudgetExceeded,
        // Another handle excludes this access, or still holds a deleted file.
        (ErrorKind::WouldBlock, _) | (_, Some(32 | 33 | 303)) => PlatformErrorCode::Busy,
        (ErrorKind::PermissionDenied, _) => PlatformErrorCode::PermissionDenied,
        (ErrorKind::Unsupported, _) => PlatformErrorCode::Unsupported,
        _ => PlatformErrorCode::Io,
    };
    let mut error = failure(ctx, phase, code);
    error.os_code = cause.raw_os_error();
    error
}

fn live(ctx: &PlatformContext, phase: PlatformPhase) -> Result<(), PlatformError> {
    if ctx.operation_id.0.is_empty() {
        return Err(failure(ctx, phase, PlatformErrorCode::Internal));
    }
    if ctx
        .deadline_monotonic_ns
        .is_some_and(|deadline| crate::startup::monotonic_ns() >= deadline)
    {
        return Err(failure(ctx, phase, PlatformErrorCode::Deadline));
    }
    Ok(())
}

fn identity(handle: &File, ctx: &PlatformContext) -> Result<NativeObjectKey, PlatformError> {
    let (volume_serial, file_id) = migra_platform_sys::windows::file_identity(handle)
        .map_err(|cause| io_failure(ctx, PlatformPhase::Opened, cause))?;
    Ok(NativeObjectKey::Windows {
        volume_serial,
        file_id,
    })
}

const REPARSE_POINT: u32 = 0x0000_0400;

fn attribute_check(handle: &File) -> std::io::Result<std::fs::Metadata> {
    let metadata = handle.metadata()?;
    if metadata.file_attributes() & REPARSE_POINT != 0 {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(metadata)
}

fn absolute_components(path: &Path, limit: u64) -> std::io::Result<(PathBuf, Vec<Vec<u16>>)> {
    use std::{
        os::windows::ffi::OsStrExt,
        path::{Component, Prefix},
    };
    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
    let mut components = path.components().peekable();
    let Some(Component::Prefix(drive)) = components.next() else {
        return Err(invalid());
    };
    if !matches!(drive.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        || components.next() != Some(Component::RootDir)
    {
        return Err(invalid());
    }
    let mut segments = Vec::new();
    for component in components {
        let Component::Normal(segment) = component else {
            return Err(invalid());
        };
        let relative = crate::RelativePath {
            segments: vec![crate::NativePath::Windows {
                utf16: segment.encode_wide().collect(),
            }],
        };
        crate::paths::validate_relative(&relative, crate::paths::Encoding::Windows)
            .map_err(|_| invalid())?;
        let Some(crate::NativePath::Windows { utf16 }) = relative.segments.into_iter().next()
        else {
            return Err(invalid());
        };
        if segments.len() as u64 >= limit {
            return Err(std::io::ErrorKind::QuotaExceeded.into());
        }
        segments.push(utf16);
    }
    let mut drive_root = drive.as_os_str().to_os_string();
    drive_root.push("\\");
    Ok((drive_root.into(), segments))
}

fn open_drive(drive: &Path, writable: bool) -> std::io::Result<File> {
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const SHARE_READ: u32 = 1;
    const SHARE_WRITE: u32 = 2;
    const SHARE_DELETE: u32 = 4;
    const TRAVERSE_ATTRIBUTES_SYNC: u32 = 0x0010_00a0;
    const GENERIC_READ_WRITE: u32 = 0xc000_0000;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let root = OpenOptions::new()
        .access_mode(if writable {
            GENERIC_READ_WRITE
        } else {
            TRAVERSE_ATTRIBUTES_SYNC
        })
        .share_mode(SHARE_READ | SHARE_WRITE | SHARE_DELETE)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(drive)?;
    attribute_check(&root)?;
    Ok(root)
}

fn open_absolute(
    path: &Path,
    directory: bool,
    create: bool,
    writable: bool,
    limit: u64,
) -> std::io::Result<(File, bool)> {
    let (drive, segments) = absolute_components(path, limit)?;
    if (!directory || create) && segments.is_empty() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut current = open_drive(&drive, writable && segments.is_empty())?;
    for (index, segment) in segments.iter().enumerate() {
        if create && index + 1 == segments.len() {
            return migra_platform_sys::windows::create_private_directory(&current, segment);
        }
        if writable && index + 1 == segments.len() {
            current = migra_platform_sys::windows::open_writable_directory(&current, segment)?;
            attribute_check(&current)?;
            break;
        }
        current = migra_platform_sys::windows::open_relative(
            &current,
            segment,
            directory || index + 1 < segments.len(),
        )?;
        attribute_check(&current)?;
    }
    Ok((current, false))
}

pub(crate) fn open_input(path: &Path) -> std::io::Result<std::fs::File> {
    open_absolute(path, false, false, false, u64::MAX).map(|(file, _)| file)
}

impl Directory {
    fn pin_path(&self, ctx: &PlatformContext) -> Result<Vec<File>, PlatformError> {
        let phase = PlatformPhase::BeforeOpen;
        let io = |cause| io_failure(ctx, phase, cause);
        let (drive, names) = absolute_components(&self.path, ctx.max_entries).map_err(io)?;
        let mut pins = vec![open_drive(&drive, false).map_err(io)?];
        for name in names {
            live(ctx, phase)?;
            let next = migra_platform_sys::windows::pin_directory(
                pins.last().expect("the drive root is present"),
                &name,
            )
            .map_err(io)?;
            attribute_check(&next).map_err(io)?;
            pins.push(next);
        }
        if identity(pins.last().expect("the drive root is present"), ctx)? != self.key {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        Ok(pins)
    }

    pub fn open(request: RootOpen) -> Result<Self, PlatformError> {
        let phase = PlatformPhase::BeforeOpen;
        live(&request.ctx, phase)?;
        if request.ctx.max_entries == 0 {
            return Err(failure(
                &request.ctx,
                phase,
                PlatformErrorCode::BudgetExceeded,
            ));
        }
        let create = request.mode == RootMode::CreatePrivateIfAbsent;
        let writable = request.mode != RootMode::ExistingReadOnly;
        if create && request.ctx.max_write_bytes == 0 {
            return Err(failure(
                &request.ctx,
                phase,
                PlatformErrorCode::BudgetExceeded,
            ));
        }
        let path = paths::native_string(request.path)
            .map_err(|_| failure(&request.ctx, phase, PlatformErrorCode::InvalidPath))?;
        let (handle, created) = open_absolute(
            Path::new(&path),
            true,
            create,
            writable,
            request.ctx.max_entries,
        )
        .map_err(|cause| io_failure(&request.ctx, phase, cause))?;
        let preserve_effect = |mut cause: PlatformError| {
            cause.may_have_mutated = created;
            cause
        };
        attribute_check(&handle)
            .map_err(|cause| io_failure(&request.ctx, PlatformPhase::Opened, cause))
            .map_err(preserve_effect)?;
        if create {
            migra_platform_sys::windows::private_owner(&handle, true)
                .map_err(|cause| io_failure(&request.ctx, PlatformPhase::Opened, cause))
                .map_err(preserve_effect)?;
        }
        let key = identity(&handle, &request.ctx).map_err(preserve_effect)?;
        Ok(Self {
            handle,
            key,
            path: path.into(),
            writable,
        })
    }

    pub fn object_key(&self) -> &NativeObjectKey {
        &self.key
    }

    pub fn acquire_resource_guard(
        &self,
        subject_digest: &str,
        exclusive: bool,
        ctx: &PlatformContext,
    ) -> Result<ResourceGuard, PlatformError> {
        let phase = PlatformPhase::BeforeOpen;
        live(ctx, phase)?;
        if exclusive && !self.writable {
            return Err(failure(ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        let create = self.writable && ctx.max_write_bytes != 0;
        if ctx.max_entries == 0 || (exclusive && !create) {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        if subject_digest.len() != 64
            || !subject_digest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
        }
        let native = &self.handle;
        if create {
            migra_platform_sys::windows::private_owner(native, true)
                .map_err(|cause| io_failure(ctx, phase, cause))?;
        }
        let name: Vec<_> = format!(".migra-object-{subject_digest}.guard")
            .encode_utf16()
            .collect();
        let (file, created) = migra_platform_sys::windows::open_guard_file(native, &name, create)
            .map_err(|cause| io_failure(ctx, phase, cause))?;
        let phase = PlatformPhase::Opened;
        let check = || {
            let io = |cause| io_failure(ctx, phase, cause);
            let metadata = attribute_check(&file).map_err(io)?;
            if !metadata.is_file()
                || metadata.file_size() != 0
                || migra_platform_sys::windows::file_links(&file).map_err(io)? != 1
            {
                return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
            }
            migra_platform_sys::windows::private_owner(&file, true).map_err(io)?;
            let result = if exclusive {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            result.map_err(|cause| match cause {
                std::fs::TryLockError::WouldBlock => failure(ctx, phase, PlatformErrorCode::Busy),
                std::fs::TryLockError::Error(cause) => io(cause),
            })?;
            live(ctx, phase)
        };
        check().map_err(|mut cause| {
            cause.may_have_mutated |= created;
            cause
        })?;
        Ok(ResourceGuard {
            handle: file,
            root_key: self.key.clone(),
            subject: subject_digest.into(),
        })
    }

    pub fn stage_file(&self, ctx: PlatformContext) -> Result<StagedFile, PlatformError> {
        let phase = PlatformPhase::Staged;
        live(&ctx, phase)?;
        if !self.writable {
            return Err(failure(&ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        if ctx.max_write_bytes == 0 || ctx.max_entries == 0 {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        migra_platform_sys::windows::private_owner(&self.handle, true)
            .map_err(|cause| io_failure(&ctx, phase, cause))?;
        let digest: String = Sha256::digest(&ctx.operation_id.0)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let name: Vec<_> = format!(".migra-stage-{digest}").encode_utf16().collect();
        let file = migra_platform_sys::windows::create_private_file(&self.handle, &name)
            .map_err(|cause| io_failure(&ctx, phase, cause))?;
        Ok(StagedFile {
            file,
            length: 0,
            synced: None,
            consumed: 0,
            source_stage: None,
            ctx,
        })
    }

    /// List one directory below the root. Each component is opened relative
    /// to the root handle and refused when it is a reparse point; children
    /// are observed without following them. An empty path lists the root.
    pub fn list(
        &self,
        relative: &RelativePath,
        ctx: &PlatformContext,
    ) -> Result<Vec<ListedEntry>, PlatformError> {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let phase = PlatformPhase::BeforeOpen;
        live(ctx, phase)?;
        if relative.segments.len() as u64 > ctx.max_entries {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let io = |cause| io_failure(ctx, PlatformPhase::Opened, cause);
        let mut directory = self.handle.try_clone().map_err(io)?;
        let mut path = self.path.clone();
        for segment in &relative.segments {
            live(ctx, phase)?;
            let NativePath::Windows { utf16 } = segment else {
                return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
            };
            let single = RelativePath {
                segments: vec![NativePath::Windows {
                    utf16: utf16.clone(),
                }],
            };
            paths::validate_relative(&single, paths::Encoding::Windows)
                .map_err(|_| failure(ctx, phase, PlatformErrorCode::InvalidPath))?;
            directory =
                migra_platform_sys::windows::open_relative(&directory, utf16, true).map_err(io)?;
            attribute_check(&directory).map_err(io)?;
            path.push(std::ffi::OsString::from_wide(utf16));
        }
        let mut entries = vec![];
        for item in std::fs::read_dir(&path).map_err(io)? {
            live(ctx, PlatformPhase::Opened)?;
            let item = item.map_err(io)?;
            if entries.len() as u64 >= ctx.max_entries {
                return Err(failure(
                    ctx,
                    PlatformPhase::Opened,
                    PlatformErrorCode::BudgetExceeded,
                ));
            }
            let metadata = std::fs::symlink_metadata(item.path()).map_err(io)?;
            let kind = if metadata.file_type().is_symlink()
                || metadata.file_attributes() & REPARSE_POINT != 0
            {
                ListedKind::Link {
                    target: std::fs::read_link(item.path())
                        .map(|target| target.into_os_string())
                        .unwrap_or_default(),
                }
            } else if metadata.is_dir() {
                ListedKind::Directory
            } else if metadata.is_file() {
                ListedKind::File
            } else {
                ListedKind::Other
            };
            entries.push(ListedEntry {
                name: NativePath::Windows {
                    utf16: item.file_name().encode_wide().collect(),
                },
                kind,
            });
        }
        // The directory still answers at the handle opened above.
        attribute_check(&directory).map_err(io)?;
        Ok(entries)
    }

    pub fn read(&self, request: ReadOpen<Identity>) -> Result<OpenFile, PlatformError> {
        let ReadOpen {
            relative,
            expected_identity,
            max_bytes,
            ctx,
        } = request;
        let phase = PlatformPhase::BeforeOpen;
        live(&ctx, phase)?;
        paths::validate_relative(&relative, paths::Encoding::Windows)
            .map_err(|_| failure(&ctx, phase, PlatformErrorCode::InvalidPath))?;
        if relative.segments.len() as u64 > ctx.max_entries || max_bytes == 0 {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let io = |cause| io_failure(&ctx, PlatformPhase::Opened, cause);
        let mut parent = self.handle.try_clone().map_err(io)?;
        let length = relative.segments.len();
        for (index, segment) in relative.segments.iter().enumerate() {
            live(&ctx, phase)?;
            let NativePath::Windows { utf16 } = segment else {
                return Err(failure(&ctx, phase, PlatformErrorCode::InvalidPath));
            };
            parent = migra_platform_sys::windows::open_relative(&parent, utf16, index + 1 < length)
                .map_err(io)?;
            attribute_check(&parent).map_err(io)?;
        }
        let initial = file_state(&parent, &ctx)?;
        if expected_identity
            .as_ref()
            .is_some_and(|expected| initial.identity != expected.0)
        {
            return Err(failure(
                &ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        if initial.length > max_bytes.min(ctx.max_read_bytes) {
            return Err(failure(
                &ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::BudgetExceeded,
            ));
        }
        Ok(OpenFile {
            handle: parent,
            initial,
            ctx,
            consumed: Cell::new(0),
        })
    }

    pub fn private_input(
        &self,
        request: ReadOpen<Identity>,
    ) -> Result<PrivateFileRead, PlatformError> {
        let file = self.read(request)?;
        let owner = private_owner(&file)?;
        Ok(PrivateFileRead {
            file,
            owner,
            offset: 0,
        })
    }
}

impl StagedFile {
    pub fn byte_length(&self) -> u64 {
        self.length
    }

    pub fn object_identity(&self) -> Result<Sha256Bytes, PlatformError> {
        let change = file_state(&self.file, &self.ctx)?;
        source::identity_digest(b"file", &change.identity, change.created, &self.ctx)
    }

    pub fn read_chunk(&mut self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        let ctx = PlatformContext {
            max_read_bytes: self.ctx.max_read_bytes.saturating_sub(self.consumed),
            ..catalog::copy_context(&self.ctx)
        };
        let phase = PlatformPhase::Staged;
        let initial = file_state(&self.file, &ctx)?;
        if initial.length != self.length
            || self.synced.as_ref().is_some_and(|state| state != &initial)
        {
            return Err(failure(&ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        let reader = OpenFile {
            handle: self
                .file
                .try_clone()
                .map_err(|cause| io_failure(&ctx, phase, cause))?,
            initial,
            ctx,
            consumed: Cell::new(0),
        };
        let chunk = reader.read_chunk(range)?;
        self.consumed += chunk.bytes.len() as u64;
        Ok(chunk)
    }

    pub fn append(&mut self, offset: u64, bytes: &[u8]) -> Result<u64, PlatformError> {
        let phase = PlatformPhase::Staged;
        live(&self.ctx, phase)?;
        if offset != self.length || self.synced.is_some() {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::InvalidPath));
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .filter(|&end| end <= self.ctx.max_write_bytes)
            .ok_or_else(|| failure(&self.ctx, phase, PlatformErrorCode::BudgetExceeded))?;
        let mut written = 0;
        while written < bytes.len() {
            live(&self.ctx, phase).map_err(mark_mutated)?;
            let count = self
                .file
                .seek_write(&bytes[written..], self.length)
                .map_err(|cause| mark_mutated(io_failure(&self.ctx, phase, cause)))?;
            if count == 0 {
                return Err(mark_mutated(failure(
                    &self.ctx,
                    phase,
                    PlatformErrorCode::Io,
                )));
            }
            written += count;
            self.length += count as u64;
        }
        Ok(end)
    }

    pub fn sync_verified(&mut self, digest: &Sha256Bytes) -> Result<(), PlatformError> {
        let phase = PlatformPhase::Staged;
        let io = |cause| io_failure(&self.ctx, phase, cause);
        let before = file_state(&self.file, &self.ctx)?;
        if before.length != self.length {
            return Err(failure(
                &self.ctx,
                phase,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        if self.length > self.ctx.max_read_bytes {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        let mut offset = 0;
        while offset < self.length {
            live(&self.ctx, phase)?;
            let size = (self.length - offset).min(buffer.len() as u64) as usize;
            let count = self
                .file
                .seek_read(&mut buffer[..size], offset)
                .map_err(io)?;
            if count == 0 {
                return Err(failure(
                    &self.ctx,
                    phase,
                    PlatformErrorCode::IdentityChanged,
                ));
            }
            offset += count as u64;
            hash.update(&buffer[..count]);
        }
        let observed: Sha256Bytes = hash.finalize().into();
        if &observed != digest {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::Corrupt));
        }
        self.file
            .sync_all()
            .map_err(|cause| mark_mutated(io(cause)))?;
        if file_state(&self.file, &self.ctx)? != before {
            return Err(failure(
                &self.ctx,
                phase,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        self.synced = Some(before);
        Ok(())
    }

    pub fn publish(
        self,
        root: &Directory,
        relative: RelativePath,
    ) -> FsMutation<PublishedEntry<Identity>> {
        let phase = PlatformPhase::Staged;
        let ctx = &self.ctx;
        let reject = |error| FsMutation::Rejected { error };
        if !root.writable {
            return reject(failure(ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        if let Err(error) = live(ctx, phase) {
            return reject(error);
        }
        if paths::validate_relative(&relative, paths::Encoding::Windows).is_err() {
            return reject(failure(ctx, phase, PlatformErrorCode::InvalidPath));
        }
        let [NativePath::Windows { utf16 }] = relative.segments.as_slice() else {
            return reject(failure(ctx, phase, PlatformErrorCode::InvalidPath));
        };
        let Some(synced) = &self.synced else {
            return reject(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        };
        let operation = || NativeOperationId(ctx.operation_id.0.clone());
        match file_state(&self.file, ctx) {
            Ok(current) if &current == synced => {}
            Ok(_) => return reject(failure(ctx, phase, PlatformErrorCode::IdentityChanged)),
            Err(error) => return reject(error),
        }
        if let Err(cause) = migra_platform_sys::windows::private_owner(&root.handle, true) {
            return reject(io_failure(ctx, phase, cause));
        }
        let durable = migra_platform_sys::windows::ntfs_write_through(&self.file).unwrap_or(false);
        if let Err(cause) =
            migra_platform_sys::windows::rename_no_replace(&self.file, &root.handle, utf16)
        {
            let error = io_failure(ctx, phase, cause);
            return if matches!(
                error.code,
                PlatformErrorCode::AlreadyExists
                    | PlatformErrorCode::PermissionDenied
                    | PlatformErrorCode::InvalidPath
                    | PlatformErrorCode::Busy
            ) {
                reject(error)
            } else {
                FsMutation::Unknown {
                    operation_id: operation(),
                    phase: PlatformPhase::NameChanged,
                }
            };
        }
        FsMutation::Applied {
            value: PublishedEntry {
                relative,
                identity: Identity(synced.identity.clone()),
                kind: StageKind::RegularFile,
            },
            durability: if durable {
                NativeDurability::Confirmed {
                    profile_id: b"windows-ntfs-write-through".to_vec(),
                }
            } else {
                NativeDurability::Unknown {
                    profile_id: b"windows-nt-handle".to_vec(),
                    phase: PlatformPhase::NameChanged,
                }
            },
        }
    }
}

fn mark_mutated(mut cause: PlatformError) -> PlatformError {
    cause.may_have_mutated = true;
    cause
}

fn private_owner(file: &OpenFile) -> Result<Vec<u8>, PlatformError> {
    let phase = PlatformPhase::Opened;
    let io = |cause| io_failure(&file.ctx, phase, cause);
    if migra_platform_sys::windows::file_links(&file.handle).map_err(io)? != 1 {
        return Err(failure(
            &file.ctx,
            phase,
            PlatformErrorCode::PermissionDenied,
        ));
    }
    migra_platform_sys::windows::private_owner(&file.handle, false).map_err(io)
}

impl PrivateFileRead {
    pub fn byte_length(&self) -> u64 {
        self.file.initial.length
    }

    /// Read credential material only into the caller's bounded buffer.
    pub fn read_into(&mut self, buffer: &mut [u8]) -> Result<usize, PlatformError> {
        let phase = PlatformPhase::Opened;
        let ctx = &self.file.ctx;
        live(ctx, phase)?;
        if buffer.is_empty() {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let remaining = self.byte_length().saturating_sub(self.offset);
        if remaining == 0 {
            return Ok(0);
        }
        if self.owner != private_owner(&self.file)? {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        let size = remaining.min(buffer.len() as u64).min(65536) as usize;
        let count = self
            .file
            .handle
            .seek_read(&mut buffer[..size], self.offset)
            .map_err(|cause| io_failure(ctx, phase, cause))?;
        if count == 0 {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        self.offset += count as u64;
        Ok(count)
    }

    pub fn finish(self) -> Result<Observation, PlatformError> {
        let ctx = &self.file.ctx;
        let phase = PlatformPhase::Opened;
        if self.offset != self.byte_length() {
            return Err(failure(ctx, phase, PlatformErrorCode::Corrupt));
        }
        if self.owner != private_owner(&self.file)? {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        self.file.observe()
    }
}

fn file_state(file: &File, ctx: &PlatformContext) -> Result<Change, PlatformError> {
    let phase = PlatformPhase::Opened;
    let metadata = attribute_check(file).map_err(|cause| io_failure(ctx, phase, cause))?;
    if !metadata.is_file() {
        return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
    }
    Ok(Change {
        identity: identity(file, ctx)?,
        created: metadata.creation_time(),
        written: metadata.last_write_time(),
        length: metadata.file_size(),
        attributes: metadata.file_attributes(),
    })
}

impl OpenFile {
    pub fn require_private_mode(&self, _executable: bool) -> Result<(), PlatformError> {
        private_owner(self)?;
        self.observe().map(|_| ())
    }

    pub fn duplicate_reader(
        &self,
        ctx: PlatformContext,
        maximum: u64,
    ) -> Result<Self, PlatformError> {
        let observed = self.observe()?;
        let phase = PlatformPhase::Opened;
        live(&ctx, phase)?;
        if observed.byte_length > maximum || observed.byte_length > ctx.max_read_bytes {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let handle = self
            .handle
            .try_clone()
            .map_err(|cause| io_failure(&ctx, phase, cause))?;
        Ok(Self {
            handle,
            initial: observed.change,
            ctx,
            consumed: Cell::new(0),
        })
    }

    pub(crate) fn require_unchanged(&self, change: &Change) -> Result<(), PlatformError> {
        if change != &self.initial {
            return Err(failure(
                &self.ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        Ok(())
    }

    pub fn observe(&self) -> Result<Observation, PlatformError> {
        live(&self.ctx, PlatformPhase::Opened)?;
        let change = file_state(&self.handle, &self.ctx)?;
        self.require_unchanged(&change)?;
        Ok(Observation {
            identity: Identity(change.identity.clone()),
            byte_length: change.length,
            change,
        })
    }

    pub fn read_chunk(&self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        let phase = PlatformPhase::Opened;
        live(&self.ctx, phase)?;
        let available = self.ctx.max_read_bytes.saturating_sub(self.consumed.get());
        if range.max_bytes == 0 || (available == 0 && range.offset < self.initial.length) {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        self.observe()?;
        let size = range
            .max_bytes
            .min(available)
            .min(65536)
            .min(self.initial.length.saturating_sub(range.offset));
        if size == 0 {
            return Ok(NativeChunk {
                offset: range.offset,
                end: true,
                bytes: Vec::new(),
            });
        }
        let mut bytes = vec![0; size as usize];
        let count = self
            .handle
            .seek_read(&mut bytes, range.offset)
            .map_err(|cause| io_failure(&self.ctx, phase, cause))?;
        if count == 0 && range.offset < self.initial.length {
            return Err(failure(
                &self.ctx,
                phase,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        self.observe()?;
        bytes.truncate(count);
        self.consumed.set(self.consumed.get() + count as u64);
        Ok(NativeChunk {
            offset: range.offset,
            end: range.offset.saturating_add(count as u64) >= self.initial.length,
            bytes,
        })
    }

    pub fn capture_evidence(
        &self,
        generation: Vec<u8>,
        marker: &Self,
        marker_relative: RelativePath,
        expected_sha256: Sha256Bytes,
    ) -> Result<NativeFileEvidence, PlatformError> {
        let phase = PlatformPhase::Opened;
        paths::validate_relative(&marker_relative, paths::Encoding::Windows)
            .map_err(|_| failure(&self.ctx, phase, PlatformErrorCode::InvalidPath))?;
        if generation.is_empty() {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::Unsupported));
        }
        let before = self.observe()?;
        let marker_before = marker.observe()?;
        let marker_sha256 = marker.digest()?;
        let content_sha256 = self.digest()?;
        if content_sha256 != expected_sha256 || marker_before.byte_length == 0 {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::Corrupt));
        }
        self.observe()?;
        marker.observe()?;
        Ok(NativeFileEvidence {
            profile_id: b"windows-nt-handle-unverified".to_vec(),
            object_key: before.identity.0,
            managed_generation: generation,
            marker_relative,
            marker_sha256,
            content_sha256,
            byte_length: before.byte_length,
        })
    }

    pub fn digest(&self) -> Result<Sha256Bytes, PlatformError> {
        self.digest_framed(None)
    }

    pub fn digest_domain(&self, domain: &[u8]) -> Result<Sha256Bytes, PlatformError> {
        if domain.is_empty() || domain.contains(&0) {
            return Err(failure(
                &self.ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::Unsupported,
            ));
        }
        self.digest_framed(Some(domain))
    }

    fn digest_framed(&self, domain: Option<&[u8]>) -> Result<Sha256Bytes, PlatformError> {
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
                return Ok(hash.finalize().into());
            }
        }
    }
}
