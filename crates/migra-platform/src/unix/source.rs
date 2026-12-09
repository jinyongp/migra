//! Opened local source roots. Ordinary repository permissions are accepted;
//! these roots never claim managed-storage privacy or global snapshot atomicity.
use super::*;
use std::sync::Arc;

pub struct SourceDirectory {
    root: Arc<Directory>,
    identity: Sha256Bytes,
    device: u64,
    profile: &'static str,
}
pub struct SourceFile {
    root: Arc<Directory>,
    root_identity: Sha256Bytes,
    segments: Vec<Vec<u8>>,
    pub(super) file: OpenFile,
}
pub struct SourceObservation {
    pub revision: Sha256Bytes,
    pub object_identity: Sha256Bytes,
    pub byte_length: u64,
}
pub struct SourcePublication {
    pub observation: SourceObservation,
}
pub struct SourceWriterGuard {
    root: Arc<Directory>,
    _guard: catalog::ResourceWriterGuard,
}
/// Cooperating source capture barrier; it never grants mutation authority or
/// promises a native snapshot against external editors/Git/filesystem writers.
pub struct SourceReaderGuard {
    _root: Arc<Directory>,
    _guard: catalog::ResourceReaderGuard,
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
pub struct RetainedSourceFile {
    stage: StagedFile,
}
impl RetainedSourceFile {
    pub fn byte_length(&self) -> u64 {
        self.stage.byte_length()
    }
    pub fn read_chunk(&mut self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        self.stage.read_chunk(range)
    }
}

pub(super) fn identity_digest(
    identity: Identity,
    ctx: &PlatformContext,
) -> Result<Sha256Bytes, PlatformError> {
    let NativeObjectKey::Posix {
        device,
        inode,
        birthtime_ns: Some(birth),
    } = identity.key
    else {
        return Err(error(
            ctx,
            PlatformErrorCode::Unsupported,
            PlatformPhase::Opened,
            false,
        ));
    };
    let mut hash = Sha256::new();
    #[cfg(target_os = "linux")]
    hash.update(b"migra/source-file-identity/1/linux\0");
    #[cfg(target_os = "macos")]
    hash.update(b"migra/source-file-identity/1/macos\0");
    hash.update(device.to_le_bytes());
    hash.update(inode.to_le_bytes());
    hash.update(birth.to_le_bytes());
    Ok(hash.finalize().into())
}
fn field(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_le_bytes());
    hash.update(value);
}
#[cfg(target_os = "linux")]
fn root_identity(
    root: &Directory,
    ctx: &PlatformContext,
) -> Result<(Sha256Bytes, u64), PlatformError> {
    let stat = fs::statx(
        &root.fd,
        "",
        fs::AtFlags::EMPTY_PATH | fs::AtFlags::SYMLINK_NOFOLLOW,
        fs::StatxFlags::INO | fs::StatxFlags::BTIME,
    )
    .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
    if stat.stx_mask & fs::StatxFlags::BTIME.bits() == 0 {
        return Err(error(
            ctx,
            PlatformErrorCode::Unsupported,
            PlatformPhase::Opened,
            false,
        ));
    }
    let device = fs::makedev(stat.stx_dev_major, stat.stx_dev_minor);
    let mut hash = Sha256::new();
    hash.update(b"migra/source-root-identity/1/linux\0");
    hash.update(device.to_le_bytes());
    hash.update(stat.stx_ino.to_le_bytes());
    hash.update(stat.stx_btime.tv_sec.to_le_bytes());
    hash.update(stat.stx_btime.tv_nsec.to_le_bytes());
    Ok((hash.finalize().into(), device))
}

#[cfg(target_os = "macos")]
fn root_identity(
    root: &Directory,
    ctx: &PlatformContext,
) -> Result<(Sha256Bytes, u64), PlatformError> {
    let meta = super::apple::root_metadata(root, ctx)?;
    let (device, inode, birth) = super::apple::identity(&meta, ctx)?;
    let mut hash = Sha256::new();
    hash.update(b"migra/source-root-identity/1/macos\0");
    hash.update(device.to_le_bytes());
    hash.update(inode.to_le_bytes());
    hash.update(birth.to_le_bytes());
    Ok((hash.finalize().into(), device))
}
impl SourceDirectory {
    pub fn admit(root: Directory, ctx: &PlatformContext) -> Result<Self, PlatformError> {
        Self::admit_shared(Arc::new(root), ctx)
    }

    pub(super) fn admit_shared(
        root: Arc<Directory>,
        ctx: &PlatformContext,
    ) -> Result<Self, PlatformError> {
        live(ctx, PlatformPhase::Opened)?;
        catalog::source_root_current(&root, ctx)?;
        let profile = catalog::local_profile(&root, ctx)?;
        let (identity, device) = root_identity(&root, ctx)?;
        Ok(Self {
            root,
            identity,
            device,
            profile,
        })
    }
    pub fn profile_id(&self) -> &str {
        self.profile
    }
    pub fn root_identity(&self) -> Sha256Bytes {
        self.identity
    }
    /// All migra source writers sharing this registered root use the same
    /// managed guard. External editors must still obey the source revision check.
    pub fn acquire_writer(
        &self,
        guards: &catalog::ManagedDirectory,
        ctx: &PlatformContext,
    ) -> Result<SourceWriterGuard, PlatformError> {
        catalog::source_root_current(&self.root, ctx)?;
        if root_identity(&self.root, ctx)?.0 != self.identity {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let key: String = self.identity.iter().map(|b| format!("{b:02x}")).collect();
        let guard = guards.acquire_resource_writer(&key, ctx)?;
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
        catalog::source_root_current(&self.root, ctx)?;
        if root_identity(&self.root, ctx)?.0 != self.identity {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let key: String = self
            .identity
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let guard = guards.acquire_resource_reader(&key, ctx)?;
        Ok(SourceReaderGuard {
            _root: Arc::clone(&self.root),
            _guard: guard,
        })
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
        if !Arc::ptr_eq(&self.root, &guard.root)
            || root_scope.is_empty()
            || stage.ctx.operation_id.0 != ctx.operation_id.0
        {
            return FsMutation::Rejected {
                error: error(
                    &ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::BeforeOpen,
                    false,
                ),
            };
        }
        let SourceExpected::Exact { revision } = expected else {
            return self.publish_absent(stage, relative, root_scope, expected_sha256, ctx);
        };
        let prepare = (|| {
            let old = self.read(
                RelativePath {
                    segments: relative
                        .segments
                        .iter()
                        .map(|segment| match segment {
                            NativePath::Unix { bytes } => NativePath::Unix {
                                bytes: bytes.clone(),
                            },
                            NativePath::Windows { utf16 } => NativePath::Windows {
                                utf16: utf16.clone(),
                            },
                        })
                        .collect(),
                },
                ctx.max_read_bytes,
                PlatformContext {
                    operation_id: NativeOperationId(ctx.operation_id.0.clone()),
                    deadline_monotonic_ns: ctx.deadline_monotonic_ns,
                    max_read_bytes: ctx.max_read_bytes,
                    max_write_bytes: 0,
                    max_entries: ctx.max_entries,
                    max_processes: 0,
                },
            )?;
            let digest = old.digest()?;
            if old.observe(root_scope, digest)?.revision != revision {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Opened,
                    false,
                ));
            }
            let mode = old
                .file
                .file
                .metadata()
                .map_err(|e| io_error(&ctx, e, PlatformPhase::Opened, false))?
                .mode()
                & 0o777;
            use std::os::unix::fs::PermissionsExt;
            stage
                .file
                .set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(|e| io_error(&ctx, e, PlatformPhase::Staged, false))?;
            stage.synced = None;
            stage.verified = None;
            if stage.digest()? != expected_sha256 {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::Corrupt,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            stage.sync()?;
            let remaining = ctx
                .max_read_bytes
                .saturating_sub(old.byte_length())
                .min(stage.ctx.max_read_bytes)
                .saturating_sub(stage.read);
            if remaining < stage.length.saturating_add(old.byte_length()) {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::BudgetExceeded,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            old.current()?;
            Ok((old, remaining, digest))
        })();
        let (old, remaining, old_digest) = match prepare {
            Ok(value) => value,
            Err(error) => return FsMutation::Rejected { error },
        };
        let length = stage.length;
        let operation_id = NativeOperationId(ctx.operation_id.0.clone());
        match stage.publish_replacing(&self.root, relative, &old) {
            FsMutation::Applied { value, .. } => {
                let verify = (|| {
                    let identity = identity_digest(value.identity, &ctx)?;
                    let file = rustix::io::fcntl_dupfd_cloexec(&old.file.file, 3)
                        .map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?;
                    let retained = OpenFile {
                        file: file.into(),
                        initial: old.file.observe()?.change,
                        ctx: PlatformContext {
                            operation_id: NativeOperationId(ctx.operation_id.0.clone()),
                            deadline_monotonic_ns: ctx.deadline_monotonic_ns,
                            max_read_bytes: remaining,
                            max_write_bytes: 0,
                            max_entries: ctx.max_entries,
                            max_processes: 0,
                        },
                        limit: old.byte_length(),
                        consumed: Cell::new(0),
                    };
                    if retained.digest()? != old_digest {
                        return Err(error(
                            &ctx,
                            PlatformErrorCode::IdentityChanged,
                            PlatformPhase::NameChanged,
                            true,
                        ));
                    }
                    retained.sync_snapshot()?;
                    self.resync_published(
                        value.relative,
                        root_scope,
                        identity,
                        expected_sha256,
                        length,
                        PlatformContext {
                            operation_id: NativeOperationId(ctx.operation_id.0.clone()),
                            deadline_monotonic_ns: ctx.deadline_monotonic_ns,
                            max_read_bytes: remaining.saturating_sub(retained.consumed.get()),
                            max_write_bytes: ctx.max_write_bytes,
                            max_entries: ctx.max_entries,
                            max_processes: 0,
                        },
                    )
                })();
                match verify {
                    Ok(observation) => FsMutation::Applied {
                        value: SourcePublication { observation },
                        durability: NativeDurability::Confirmed {
                            profile_id: self.profile.as_bytes().to_vec(),
                        },
                    },
                    Err(_) => FsMutation::Unknown {
                        operation_id,
                        phase: PlatformPhase::NameChanged,
                    },
                }
            }
            FsMutation::Rejected { error } => FsMutation::Rejected { error },
            FsMutation::Unknown {
                operation_id,
                phase,
            } => FsMutation::Unknown {
                operation_id,
                phase,
            },
            FsMutation::Unchanged { .. } => FsMutation::Unknown {
                operation_id: ctx.operation_id,
                phase: PlatformPhase::NameChanged,
            },
        }
    }

    pub fn recover_replacement_stage(
        &self,
        guard: &SourceWriterGuard,
        expected_identity: Sha256Bytes,
        ctx: PlatformContext,
    ) -> Result<StagedFile, PlatformError> {
        if !Arc::ptr_eq(&self.root, &guard.root) {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        catalog::source_root_current(&self.root, &ctx)?;
        if root_identity(&self.root, &ctx)?.0 != self.identity {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let stage = self.root.recover_owned_replacement(ctx)?;
        if stage.object_identity()? != expected_identity {
            return Err(error(
                &stage.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(stage)
    }
    /// The old file remains in the original operation's stage name after the
    /// atomic exchange. Recovery must verify it as well as the new target.
    pub fn retained_beforeimage(
        &self,
        guard: &SourceWriterGuard,
        expected_identity: Sha256Bytes,
        expected_digest: Sha256Bytes,
        expected_length: u64,
        ctx: PlatformContext,
    ) -> Result<RetainedSourceFile, PlatformError> {
        let mut stage = self.recover_replacement_stage(guard, expected_identity, ctx)?;
        if stage.byte_length() != expected_length || stage.digest()? != expected_digest {
            return Err(error(
                &stage.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        stage.sync()?;
        Ok(RetainedSourceFile { stage })
    }
    pub fn stage_owned_file(&self, ctx: PlatformContext) -> Result<StagedFile, PlatformError> {
        catalog::source_root_current(&self.root, &ctx)?;
        if root_identity(&self.root, &ctx)?.0 != self.identity {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        self.root.stage_owned_file(ctx)
    }
    pub fn recover_owned_file(&self, ctx: PlatformContext) -> Result<StagedFile, PlatformError> {
        catalog::source_root_current(&self.root, &ctx)?;
        if root_identity(&self.root, &ctx)?.0 != self.identity {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        self.root.recover_owned_file(ctx)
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
        let (parent, _) = parent_at(&self.root.fd, &relative, &ctx)?;
        let file = self.read(
            relative,
            expected_length.max(1),
            PlatformContext {
                operation_id: NativeOperationId(ctx.operation_id.0.clone()),
                deadline_monotonic_ns: ctx.deadline_monotonic_ns,
                max_read_bytes: ctx.max_read_bytes,
                max_write_bytes: 0,
                max_entries: ctx.max_entries,
                max_processes: 0,
            },
        )?;
        let digest = file.digest()?;
        let observed = file.observe(root_scope, digest)?;
        if digest != expected_digest
            || observed.object_identity != expected_identity
            || observed.byte_length != expected_length
        {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        file.file.sync_snapshot()?;
        fs::fsync(&parent)
            .and_then(|_| fs::fsync(&self.root.fd))
            .map_err(|e| native_error(&ctx, e, PlatformPhase::Synced, true))?;
        file.current()?;
        Ok(observed)
    }
    pub fn stage_file(&self, ctx: PlatformContext) -> Result<StagedFile, PlatformError> {
        catalog::source_root_current(&self.root, &ctx)?;
        if root_identity(&self.root, &ctx)?.0 != self.identity {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        self.root.stage_file(ctx)
    }
    pub fn publish_absent(
        &self,
        mut stage: StagedFile,
        relative: RelativePath,
        root_scope: &[u8],
        expected_sha256: Sha256Bytes,
        ctx: PlatformContext,
    ) -> FsMutation<SourcePublication> {
        let prepare = (|| {
            if root_scope.is_empty() || stage.ctx.operation_id.0 != ctx.operation_id.0 {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::InvalidPath,
                    PlatformPhase::BeforeOpen,
                    false,
                ));
            }
            catalog::source_root_current(&self.root, &ctx)?;
            if root_identity(&self.root, &ctx)?.0 != self.identity
                || catalog::local_profile(&self.root, &ctx)? != self.profile
            {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            if stage.digest()? != expected_sha256 {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::Corrupt,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            stage.sync()?;
            Ok(())
        })();
        if let Err(error) = prepare {
            return FsMutation::Rejected { error };
        }
        let remaining = stage.remaining_read_bytes().min(ctx.max_read_bytes);
        if remaining < stage.length {
            return FsMutation::Rejected {
                error: error(
                    &ctx,
                    PlatformErrorCode::BudgetExceeded,
                    PlatformPhase::Staged,
                    false,
                ),
            };
        }
        match stage.publish(&self.root, relative) {
            FsMutation::Applied { value, .. } => {
                let verify = (|| {
                    let expected_identity = identity_digest(value.identity, &ctx)?;
                    let file = self.read(
                        value.relative,
                        remaining,
                        PlatformContext {
                            operation_id: NativeOperationId(ctx.operation_id.0.clone()),
                            deadline_monotonic_ns: ctx.deadline_monotonic_ns,
                            max_read_bytes: remaining,
                            max_write_bytes: 0,
                            max_entries: ctx.max_entries,
                            max_processes: 0,
                        },
                    )?;
                    let digest = file.digest()?;
                    let observation = file.observe(root_scope, digest)?;
                    if digest != expected_sha256 || observation.object_identity != expected_identity
                    {
                        return Err(error(
                            &ctx,
                            PlatformErrorCode::IdentityChanged,
                            PlatformPhase::NameChanged,
                            true,
                        ));
                    }
                    Ok(observation)
                })();
                match verify {
                    Ok(observation) => FsMutation::Applied {
                        value: SourcePublication { observation },
                        durability: NativeDurability::Confirmed {
                            profile_id: self.profile.as_bytes().to_vec(),
                        },
                    },
                    Err(_) => FsMutation::Unknown {
                        operation_id: ctx.operation_id,
                        phase: PlatformPhase::NameChanged,
                    },
                }
            }
            FsMutation::Rejected { error } => FsMutation::Rejected { error },
            FsMutation::Unknown {
                operation_id,
                phase,
            } => FsMutation::Unknown {
                operation_id,
                phase,
            },
            FsMutation::Unchanged { .. } => FsMutation::Unknown {
                operation_id: ctx.operation_id,
                phase: PlatformPhase::NameChanged,
            },
        }
    }
    /// List one source directory. Children are observed, never followed;
    /// readers open each chosen file again through [`Self::read`].
    pub fn list(
        &self,
        relative: &RelativePath,
        ctx: &PlatformContext,
    ) -> Result<Vec<ListedEntry>, PlatformError> {
        catalog::source_root_current(&self.root, ctx)?;
        if root_identity(&self.root, ctx)?.0 != self.identity {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        self.root.list(relative, ctx)
    }
    pub fn read(
        &self,
        relative: RelativePath,
        max_bytes: u64,
        ctx: PlatformContext,
    ) -> Result<SourceFile, PlatformError> {
        catalog::source_root_current(&self.root, &ctx)?;
        if root_identity(&self.root, &ctx)?.0 != self.identity {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let segments = relative
            .segments
            .iter()
            .map(|segment| component(segment, &ctx).map(|name| name.as_bytes().to_vec()))
            .collect::<Result<Vec<_>, _>>()?;
        let file = self.root.read(ReadOpen {
            relative,
            expected_identity: None,
            max_bytes,
            ctx,
        })?;
        if !matches!(file.observe()?.identity.key,
            NativeObjectKey::Posix { device, birthtime_ns: Some(_), .. } if device == self.device)
        {
            return Err(error(
                &file.ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(SourceFile {
            root: self.root.clone(),
            root_identity: self.identity,
            segments,
            file,
        })
    }
}
impl SourceFile {
    pub fn require_private(&self) -> Result<(), PlatformError> {
        self.current()?;
        self.file.require_private_mode(false)?;
        let stat = fs::fstat(&self.file.file)
            .map_err(|cause| native_error(&self.file.ctx, cause, PlatformPhase::Opened, false))?;
        if stat.st_nlink != 1 {
            return Err(error(
                &self.file.ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::Opened,
                false,
            ));
        }
        self.current()
    }

    pub(super) fn current(&self) -> Result<(), PlatformError> {
        catalog::source_root_current(&self.root, &self.file.ctx)?;
        if root_identity(&self.root, &self.file.ctx)?.0 != self.root_identity {
            return Err(error(
                &self.file.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(())
    }
    pub fn byte_length(&self) -> u64 {
        self.file.initial.length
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
    pub fn read_chunk(&self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        self.current()?;
        let chunk = self.file.read_chunk(range)?;
        self.current()?;
        Ok(chunk)
    }
    pub fn observe(
        &self,
        root_scope: &[u8],
        raw_digest: Sha256Bytes,
    ) -> Result<SourceObservation, PlatformError> {
        self.current()?;
        let observation = self.file.observe()?;
        if root_scope.is_empty() || observation.change != self.file.initial {
            return Err(error(
                &self.file.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let object_identity = identity_digest(observation.identity, &self.file.ctx)?;
        let mut hash = Sha256::new();
        #[cfg(target_os = "linux")]
        hash.update(b"migra/source-revision/1/linux\0");
        #[cfg(target_os = "macos")]
        hash.update(b"migra/source-revision/1/macos\0");
        field(&mut hash, root_scope);
        hash.update(self.root_identity);
        hash.update(object_identity);
        hash.update((self.segments.len() as u64).to_le_bytes());
        for segment in &self.segments {
            field(&mut hash, segment);
        }
        hash.update(observation.change.length.to_le_bytes());
        for part in [
            observation.change.modified.0,
            observation.change.modified.1,
            observation.change.changed.0,
            observation.change.changed.1,
        ] {
            hash.update(part.to_le_bytes());
        }
        hash.update(raw_digest);
        self.current()?;
        Ok(SourceObservation {
            revision: hash.finalize().into(),
            object_identity,
            byte_length: observation.byte_length,
        })
    }
}
