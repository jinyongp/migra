//! Source identities and cooperating guards for ordinary local NTFS worktrees.
use super::*;
use migra_platform_sys::windows as native;
use std::sync::Arc;

pub struct SourceDirectory {
    root: Arc<Directory>,
    identity: Sha256Bytes,
    creation_time: u64,
}

pub struct SourceFile {
    source: Arc<Directory>,
    source_identity: Sha256Bytes,
    source_creation: u64,
    relative: RelativePath,
    file: OpenFile,
}

pub struct SourceObservation {
    pub revision: Sha256Bytes,
    pub object_identity: Sha256Bytes,
    pub byte_length: u64,
}

pub struct SourceWriterGuard {
    root: Arc<Directory>,
    _guard: ResourceGuard,
}

pub struct SourceReaderGuard {
    _root: Arc<Directory>,
    _guard: ResourceGuard,
}

pub enum SourceExpected {
    Absent,
    Exact { revision: Sha256Bytes },
}

pub struct SourcePublishRequest<'a> {
    pub relative: RelativePath,
    pub root_scope: &'a [u8],
    pub expected: SourceExpected,
    pub expected_sha256: Sha256Bytes,
    pub ctx: PlatformContext,
}

pub struct SourcePublication {
    pub observation: SourceObservation,
}

pub struct RetainedSourceFile(StagedFile);

impl RetainedSourceFile {
    pub fn byte_length(&self) -> u64 {
        self.0.byte_length()
    }

    pub fn read_chunk(&mut self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        self.0.read_chunk(range)
    }
}

const REPLACEMENT: &str = "replacement";
const BEFOREIMAGE: &str = "beforeimage";

struct TargetPath {
    _parents: Vec<File>,
    parent: File,
    name: Vec<u16>,
    absolute: PathBuf,
}

impl SourceDirectory {
    pub fn admit(root: Directory, ctx: &PlatformContext) -> Result<Self, PlatformError> {
        let phase = PlatformPhase::Opened;
        live(ctx, phase)?;
        let io = |cause| io_failure(ctx, phase, cause);
        if !native::local_ntfs(&root.handle).map_err(io)? {
            return Err(failure(ctx, phase, PlatformErrorCode::Unsupported));
        }
        let creation_time = root.handle.metadata().map_err(io)?.creation_time();
        let identity = identity_digest(b"root", &root.key, creation_time, ctx)?;
        source_current(&root, creation_time, ctx)?;
        Ok(Self {
            root: Arc::new(root),
            identity,
            creation_time,
        })
    }

    pub fn profile_id(&self) -> &'static str {
        "windows-ntfs-write-through"
    }

    pub fn root_identity(&self) -> Sha256Bytes {
        self.identity
    }

    fn guard_name(&self) -> String {
        self.identity
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn acquire_writer(
        &self,
        guards: &catalog::ManagedDirectory,
        ctx: &PlatformContext,
    ) -> Result<SourceWriterGuard, PlatformError> {
        source_current(&self.root, self.creation_time, ctx)?;
        let guard = guards.acquire_resource_writer(&self.guard_name(), ctx)?;
        Ok(SourceWriterGuard {
            root: Arc::clone(&self.root),
            _guard: guard,
        })
    }

    pub fn acquire_reader(
        &self,
        guards: &catalog::ManagedDirectory,
        ctx: &PlatformContext,
    ) -> Result<SourceReaderGuard, PlatformError> {
        source_current(&self.root, self.creation_time, ctx)?;
        let guard = guards.acquire_resource_reader(&self.guard_name(), ctx)?;
        Ok(SourceReaderGuard {
            _root: Arc::clone(&self.root),
            _guard: guard,
        })
    }

    /// List one source directory. Children are observed, never followed;
    /// readers open each chosen file again through [`Self::read`].
    pub fn list(
        &self,
        relative: &RelativePath,
        ctx: &PlatformContext,
    ) -> Result<Vec<ListedEntry>, PlatformError> {
        source_current(&self.root, self.creation_time, ctx)?;
        self.root.list(relative, ctx)
    }

    pub fn read(
        &self,
        relative: RelativePath,
        max_bytes: u64,
        ctx: PlatformContext,
    ) -> Result<SourceFile, PlatformError> {
        source_current(&self.root, self.creation_time, &ctx)?;
        let path = copy_relative(&relative);
        let file = self.root.read(ReadOpen {
            relative,
            expected_identity: None,
            max_bytes,
            ctx,
        })?;
        let root_volume = volume(&self.root.key, &file.ctx)?;
        if volume(&file.initial.identity, &file.ctx)? != root_volume {
            return Err(failure(
                &file.ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::Unsupported,
            ));
        }
        Ok(SourceFile {
            source: Arc::clone(&self.root),
            source_identity: self.identity,
            source_creation: self.creation_time,
            relative: path,
            file,
        })
    }

    pub fn stage_file(&self, ctx: PlatformContext) -> Result<StagedFile, PlatformError> {
        let mut nonce = [0u8; 16];
        crate::startup::random_bytes(&mut nonce, &ctx)?;
        self.open_stage(
            format!(".migra-source-{:032x}", u128::from_le_bytes(nonce)),
            REPLACEMENT,
            true,
            ctx,
        )
    }

    pub fn stage_owned_file(&self, ctx: PlatformContext) -> Result<StagedFile, PlatformError> {
        self.open_stage(owned_stage_name(&ctx), REPLACEMENT, true, ctx)
    }

    pub fn recover_owned_file(&self, ctx: PlatformContext) -> Result<StagedFile, PlatformError> {
        self.open_stage(owned_stage_name(&ctx), REPLACEMENT, false, ctx)
    }

    fn open_stage(
        &self,
        name: String,
        member: &str,
        create: bool,
        ctx: PlatformContext,
    ) -> Result<StagedFile, PlatformError> {
        let phase = PlatformPhase::Staged;
        source_current(&self.root, self.creation_time, &ctx)?;
        if !self.root.writable {
            return Err(failure(&ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        if ctx.max_entries == 0 || (create && ctx.max_write_bytes == 0) {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let path = self.root.path.join(name);
        let directory = Directory::open(RootOpen {
            path: paths::native_path(path.as_os_str()),
            mode: if create {
                RootMode::CreatePrivateIfAbsent
            } else {
                RootMode::ExistingReadWrite
            },
            ctx: catalog::copy_context(&ctx),
        })?;
        let directory = catalog::ManagedDirectory::admit(directory, &ctx)?;
        source_current(&self.root, self.creation_time, &ctx)?;
        let units: Vec<_> = member.encode_utf16().collect();
        let io = |cause| io_failure(&ctx, phase, cause);
        let (parent, _) = open_absolute(&path, true, false, true, ctx.max_entries).map_err(io)?;
        let file = if create {
            native::create_private_file(&parent, &units)
        } else {
            native::reopen_stage(&parent, &units)
        }
        .map_err(io)?;
        let state = file_state(&file, &ctx)?;
        if native::file_links(&file).map_err(io)? != 1 {
            return Err(failure(&ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        if member == REPLACEMENT {
            native::private_owner(&file, false).map_err(io)?;
        }
        let cap = if create {
            ctx.max_write_bytes
        } else {
            ctx.max_write_bytes.max(ctx.max_read_bytes)
        };
        if state.length > cap {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        Ok(StagedFile {
            file,
            length: state.length,
            synced: None,
            consumed: 0,
            source_stage: Some(directory),
            ctx,
        })
    }

    pub fn recover_replacement_stage(
        &self,
        guard: &SourceWriterGuard,
        expected_identity: Sha256Bytes,
        ctx: PlatformContext,
    ) -> Result<StagedFile, PlatformError> {
        self.require_guard(guard, &ctx)?;
        let stage = self.recover_owned_file(ctx)?;
        if stage.object_identity()? != expected_identity {
            return Err(failure(
                &stage.ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        Ok(stage)
    }

    pub fn retained_beforeimage(
        &self,
        guard: &SourceWriterGuard,
        expected_identity: Sha256Bytes,
        expected_digest: Sha256Bytes,
        expected_length: u64,
        ctx: PlatformContext,
    ) -> Result<RetainedSourceFile, PlatformError> {
        self.require_guard(guard, &ctx)?;
        let mut file = self.open_stage(owned_stage_name(&ctx), BEFOREIMAGE, false, ctx)?;
        if file.byte_length() != expected_length || file.object_identity()? != expected_identity {
            return Err(failure(
                &file.ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        file.sync_verified(&expected_digest)?;
        Ok(RetainedSourceFile(file))
    }

    fn require_guard(
        &self,
        guard: &SourceWriterGuard,
        ctx: &PlatformContext,
    ) -> Result<(), PlatformError> {
        if !Arc::ptr_eq(&self.root, &guard.root) {
            return Err(failure(
                ctx,
                PlatformPhase::BeforeOpen,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        source_current(&self.root, self.creation_time, ctx)
    }

    fn target_path(
        &self,
        relative: &RelativePath,
        ctx: &PlatformContext,
    ) -> Result<TargetPath, PlatformError> {
        use std::os::windows::ffi::OsStringExt;
        let phase = PlatformPhase::BeforeOpen;
        paths::validate_relative(relative, paths::Encoding::Windows)
            .map_err(|_| failure(ctx, phase, PlatformErrorCode::InvalidPath))?;
        if relative.segments.len() as u64 > ctx.max_entries {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        source_current(&self.root, self.creation_time, ctx)?;
        if !self.root.writable {
            return Err(failure(ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        let io = |cause| io_failure(ctx, phase, cause);
        let mut path = self.root.path.clone();
        let mut anchor = self.root.handle.try_clone().map_err(io)?;
        let mut pins = Vec::new();
        let (last, parents) = relative
            .segments
            .split_last()
            .expect("validated relative path");
        let NativePath::Windows { utf16: name } = last else {
            return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
        };
        for part in parents {
            let NativePath::Windows { utf16 } = part else {
                return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
            };
            live(ctx, phase)?;
            let pin = native::pin_directory(&anchor, utf16).map_err(io)?;
            let child = native::open_writable_directory(&anchor, utf16).map_err(io)?;
            attribute_check(&pin).map_err(io)?;
            attribute_check(&child).map_err(io)?;
            if identity(&pin, ctx)? != identity(&child, ctx)? {
                return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
            }
            pins.push(pin);
            anchor = child;
            path.push(std::ffi::OsString::from_wide(utf16));
        }
        path.push(std::ffi::OsString::from_wide(name));
        Ok(TargetPath {
            _parents: pins,
            parent: anchor,
            name: name.clone(),
            absolute: path,
        })
    }

    pub fn resync_published(
        &self,
        relative: RelativePath,
        root_scope: &[u8],
        expected_identity: Sha256Bytes,
        expected_digest: Sha256Bytes,
        expected_length: u64,
        ctx: PlatformContext,
    ) -> Result<SourceObservation, PlatformError> {
        let target = self.target_path(&relative, &ctx)?;
        let io = |cause| io_failure(&ctx, PlatformPhase::Synced, cause);
        let file = native::reopen_stage(&target.parent, &target.name).map_err(io)?;
        let initial = file_state(&file, &ctx)?;
        if initial.length != expected_length
            || initial.length > ctx.max_read_bytes
            || identity_digest(b"file", &initial.identity, initial.created, &ctx)?
                != expected_identity
        {
            return Err(failure(
                &ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        let file = SourceFile {
            source: Arc::clone(&self.root),
            source_identity: self.identity,
            source_creation: self.creation_time,
            relative,
            file: OpenFile {
                handle: file,
                initial,
                consumed: Cell::new(0),
                ctx: catalog::copy_context(&ctx),
            },
        };
        if file.digest()? != expected_digest {
            return Err(failure(
                &ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        file.file.handle.sync_all().map_err(io)?;
        target.parent.sync_all().map_err(io)?;
        self.root.handle.sync_all().map_err(io)?;
        file.observe(root_scope, expected_digest)
    }

    pub fn publish_absent(
        &self,
        mut stage: StagedFile,
        relative: RelativePath,
        root_scope: &[u8],
        expected_sha256: Sha256Bytes,
        ctx: PlatformContext,
    ) -> FsMutation<SourcePublication> {
        let prepare = || {
            validate_stage(&self.root, &stage, root_scope, &ctx)?;
            if stage.length.saturating_mul(2) > ctx.max_read_bytes {
                return Err(failure(
                    &ctx,
                    PlatformPhase::Staged,
                    PlatformErrorCode::BudgetExceeded,
                ));
            }
            self.target_path(&relative, &ctx)
        };
        let target = match prepare() {
            Ok(target) => target,
            Err(error) => return FsMutation::Rejected { error },
        };
        let expected = match stage.object_identity().and_then(|id| {
            stage.sync_verified(&expected_sha256)?;
            Ok(id)
        }) {
            Ok(expected) => expected,
            Err(error) => return FsMutation::Rejected { error },
        };
        let size = stage.byte_length();
        if let Err(cause) = native::rename_no_replace(&stage.file, &target.parent, &target.name) {
            let error = io_failure(&ctx, PlatformPhase::NameChanged, cause);
            return match error.code {
                PlatformErrorCode::AlreadyExists
                | PlatformErrorCode::PermissionDenied
                | PlatformErrorCode::InvalidPath
                | PlatformErrorCode::Busy => FsMutation::Rejected { error },
                _ => unknown(&ctx),
            };
        }
        drop(stage);
        match self.resync_published(
            relative,
            root_scope,
            expected,
            expected_sha256,
            size,
            catalog::copy_context(&ctx),
        ) {
            Ok(observation) => published(observation),
            Err(_) => unknown(&ctx),
        }
    }

    pub fn compare_publish(
        &self,
        mut stage: StagedFile,
        guard: &SourceWriterGuard,
        request: SourcePublishRequest<'_>,
    ) -> FsMutation<SourcePublication> {
        let SourcePublishRequest {
            relative,
            root_scope,
            expected,
            expected_sha256,
            ctx,
        } = request;
        if let Err(error) = self.require_guard(guard, &ctx) {
            return FsMutation::Rejected { error };
        }
        let SourceExpected::Exact { revision } = expected else {
            return self.publish_absent(stage, relative, root_scope, expected_sha256, ctx);
        };
        let prepare = || {
            validate_stage(&self.root, &stage, root_scope, &ctx)?;
            let target = self.target_path(&relative, &ctx)?;
            let file = self.read(
                copy_relative(&relative),
                ctx.max_read_bytes,
                catalog::copy_context(&ctx),
            )?;
            let old_digest = file.digest()?;
            let observed = file.observe(root_scope, old_digest)?;
            if observed.revision != revision {
                return Err(failure(
                    &ctx,
                    PlatformPhase::Opened,
                    PlatformErrorCode::IdentityChanged,
                ));
            }
            let reads = observed
                .byte_length
                .saturating_add(stage.length)
                .saturating_mul(2);
            if reads > ctx.max_read_bytes {
                return Err(failure(
                    &ctx,
                    PlatformPhase::Staged,
                    PlatformErrorCode::BudgetExceeded,
                ));
            }
            Ok((target, file, old_digest, observed))
        };
        let (target, previous, old_digest, before) = match prepare() {
            Ok(prepared) => prepared,
            Err(error) => return FsMutation::Rejected { error },
        };
        let expected = match stage.object_identity().and_then(|id| {
            stage.sync_verified(&expected_sha256)?;
            Ok(id)
        }) {
            Ok(expected) => expected,
            Err(error) => return FsMutation::Rejected { error },
        };
        let size = stage.byte_length();
        let Some(directory) = stage.source_stage.take() else {
            return FsMutation::Rejected {
                error: failure(&ctx, PlatformPhase::Staged, PlatformErrorCode::Internal),
            };
        };
        let backup = directory.resolved_path().join(BEFOREIMAGE);
        let backup_name: Vec<_> = BEFOREIMAGE.encode_utf16().collect();
        let backup_exists = directory.read_file(ReadOpen {
            relative: RelativePath {
                segments: vec![NativePath::Windows { utf16: backup_name }],
            },
            expected_identity: None,
            max_bytes: ctx.max_read_bytes,
            ctx: catalog::copy_context(&ctx),
        });
        match backup_exists {
            Err(error) if error.code == PlatformErrorCode::Missing => {}
            _ => return unknown(&ctx),
        }
        // ReplaceFile opens the two names itself. Keep the parent directories
        // pinned and verify the exact displaced identity before confirming.
        drop((previous, stage));
        if native::replace_file(
            &target.absolute,
            &directory.resolved_path().join(REPLACEMENT),
            &backup,
        )
        .is_err()
        {
            return unknown(&ctx);
        }
        let verify = || {
            let file = open_input(&backup)
                .map_err(|cause| io_failure(&ctx, PlatformPhase::Opened, cause))?;
            let change = file_state(&file, &ctx)?;
            if change.length != before.byte_length
                || identity_digest(b"file", &change.identity, change.created, &ctx)?
                    != before.object_identity
            {
                return Err(failure(
                    &ctx,
                    PlatformPhase::NameChanged,
                    PlatformErrorCode::IdentityChanged,
                ));
            }
            let backup = OpenFile {
                handle: file,
                initial: change,
                ctx: catalog::copy_context(&ctx),
                consumed: Cell::new(0),
            };
            if backup.digest()? != old_digest {
                return Err(failure(
                    &ctx,
                    PlatformPhase::NameChanged,
                    PlatformErrorCode::IdentityChanged,
                ));
            }
            if !matches!(
                directory.sync_metadata(&ctx)?,
                NativeDurability::Confirmed { .. }
            ) {
                return Err(failure(&ctx, PlatformPhase::Synced, PlatformErrorCode::Io));
            }
            self.resync_published(
                relative,
                root_scope,
                expected,
                expected_sha256,
                size,
                catalog::copy_context(&ctx),
            )
        };
        match verify() {
            Ok(observation) => published(observation),
            Err(_) => unknown(&ctx),
        }
    }
}

fn owned_stage_name(ctx: &PlatformContext) -> String {
    let suffix: String = Sha256::digest(&ctx.operation_id.0)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(".migra-source-owned-{suffix}")
}

fn validate_stage(
    root: &Directory,
    stage: &StagedFile,
    scope: &[u8],
    ctx: &PlatformContext,
) -> Result<(), PlatformError> {
    if scope.is_empty()
        || stage
            .source_stage
            .as_ref()
            .is_none_or(|directory| directory.resolved_path().parent() != Some(root.path.as_path()))
        || stage.ctx.operation_id.0 != ctx.operation_id.0
    {
        return Err(failure(
            ctx,
            PlatformPhase::Staged,
            PlatformErrorCode::IdentityChanged,
        ));
    }
    Ok(())
}

fn published(observation: SourceObservation) -> FsMutation<SourcePublication> {
    FsMutation::Applied {
        value: SourcePublication { observation },
        durability: NativeDurability::Confirmed {
            profile_id: b"windows-ntfs-write-through".to_vec(),
        },
    }
}

fn unknown(ctx: &PlatformContext) -> FsMutation<SourcePublication> {
    FsMutation::Unknown {
        operation_id: NativeOperationId(ctx.operation_id.0.clone()),
        phase: PlatformPhase::NameChanged,
    }
}

impl SourceFile {
    pub fn require_private(&self) -> Result<(), PlatformError> {
        self.current()?;
        self.file.require_private_mode(false)
    }

    fn current(&self) -> Result<(), PlatformError> {
        source_current(&self.source, self.source_creation, &self.file.ctx)
    }

    pub fn byte_length(&self) -> u64 {
        self.file.initial.length
    }

    pub fn read_chunk(&self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        self.current()?;
        let chunk = self.file.read_chunk(range)?;
        self.current()?;
        Ok(chunk)
    }

    pub fn digest(&self) -> Result<Sha256Bytes, PlatformError> {
        self.current()?;
        let digest = self.file.digest()?;
        self.current()?;
        Ok(digest)
    }

    pub fn digest_domain(&self, domain: &[u8]) -> Result<Sha256Bytes, PlatformError> {
        self.current()?;
        let digest = self.file.digest_domain(domain)?;
        self.current()?;
        Ok(digest)
    }

    pub fn observe(
        &self,
        root_scope: &[u8],
        raw_digest: Sha256Bytes,
    ) -> Result<SourceObservation, PlatformError> {
        self.current()?;
        let phase = PlatformPhase::Opened;
        let ctx = &self.file.ctx;
        if root_scope.is_empty() {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        let current = self.file.observe()?;
        let object = identity_digest(b"file", &current.identity.0, current.change.created, ctx)?;
        let mut hash = Sha256::new();
        hash.update(b"migra/source-revision/1/windows\0");
        hash.update((root_scope.len() as u64).to_le_bytes());
        hash.update(root_scope);
        hash.update(self.source_identity);
        hash.update(object);
        hash.update((self.relative.segments.len() as u64).to_le_bytes());
        for part in &self.relative.segments {
            let NativePath::Windows { utf16 } = part else {
                return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
            };
            hash.update((utf16.len() as u64).to_le_bytes());
            for unit in utf16 {
                hash.update(unit.to_le_bytes());
            }
        }
        hash.update(current.byte_length.to_le_bytes());
        hash.update(current.change.written.to_le_bytes());
        hash.update(current.change.attributes.to_le_bytes());
        hash.update(raw_digest);
        self.current()?;
        Ok(SourceObservation {
            revision: hash.finalize().into(),
            object_identity: object,
            byte_length: current.byte_length,
        })
    }
}

fn source_current(
    root: &Directory,
    creation: u64,
    ctx: &PlatformContext,
) -> Result<(), PlatformError> {
    let phase = PlatformPhase::Opened;
    live(ctx, phase)?;
    let io = |cause| io_failure(ctx, phase, cause);
    let (opened, _) = open_absolute(&root.path, true, false, false, u64::MAX).map_err(io)?;
    if identity(&opened, ctx)? != root.key
        || opened.metadata().map_err(io)?.creation_time() != creation
    {
        return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
    }
    Ok(())
}

pub(super) fn identity_digest(
    role: &[u8],
    key: &NativeObjectKey,
    created: u64,
    ctx: &PlatformContext,
) -> Result<Sha256Bytes, PlatformError> {
    let NativeObjectKey::Windows {
        volume_serial,
        file_id,
    } = key
    else {
        return Err(failure(
            ctx,
            PlatformPhase::Opened,
            PlatformErrorCode::Unsupported,
        ));
    };
    let mut digest = Sha256::new();
    digest.update(b"migra/source-identity/1/windows\0");
    digest.update(role);
    digest.update([0]);
    digest.update(volume_serial.to_le_bytes());
    digest.update(file_id);
    // ReplaceFile preserves the old creation time while assigning the staged
    // NTFS file ID to the new name. Keep the file identity stable across it.
    if role == b"root" {
        digest.update(created.to_le_bytes());
    }
    Ok(digest.finalize().into())
}

fn volume(key: &NativeObjectKey, ctx: &PlatformContext) -> Result<u64, PlatformError> {
    match key {
        NativeObjectKey::Windows { volume_serial, .. } => Ok(*volume_serial),
        _ => Err(failure(
            ctx,
            PlatformPhase::Opened,
            PlatformErrorCode::Unsupported,
        )),
    }
}

pub(super) fn copy_relative(relative: &RelativePath) -> RelativePath {
    RelativePath {
        segments: relative
            .segments
            .iter()
            .map(|part| match part {
                NativePath::Windows { utf16 } => NativePath::Windows {
                    utf16: utf16.clone(),
                },
                NativePath::Unix { bytes } => NativePath::Unix {
                    bytes: bytes.clone(),
                },
            })
            .collect(),
    }
}
