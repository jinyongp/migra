//! Local NTFS storage for user-owned runtime and project records.
use super::*;
use migra_platform_sys::windows as native;
const PROFILE: &str = "windows-ntfs-write-through";

pub struct ManagedDirectory {
    root: Directory,
    _ancestors: Vec<File>,
    owner: File,
    sid: Vec<u8>,
}

pub struct OwnerObservation {
    pub directory: NativeObjectKey,
    pub owner_sid: Vec<u8>,
    pub writable_handle: bool,
    pub filesystem_profile: &'static str,
}

impl ManagedDirectory {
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
}

fn copy_context(ctx: &PlatformContext) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(ctx.operation_id.0.clone()),
        deadline_monotonic_ns: ctx.deadline_monotonic_ns,
        max_read_bytes: ctx.max_read_bytes,
        max_write_bytes: ctx.max_write_bytes,
        max_entries: ctx.max_entries,
        max_processes: ctx.max_processes,
    }
}
