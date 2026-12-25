//! Registered private NTFS trees with exact inventory and no-replace publication.
use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    os::windows::ffi::{OsStrExt, OsStringExt},
};

type Key = Vec<Vec<u16>>;

enum Member {
    Directory(File),
    File {
        handle: File,
        length: u64,
        change: Option<Change>,
    },
}

pub struct StagedDirectory {
    handle: File,
    name: String,
    parent: NativeObjectKey,
    members: BTreeMap<Key, Member>,
    ctx: PlatformContext,
    written: u64,
    observed: u64,
    synced: bool,
}

impl ManagedDirectory {
    pub fn stage_directory(&self, ctx: PlatformContext) -> Result<StagedDirectory, PlatformError> {
        let mut nonce = [0u8; 16];
        crate::startup::random_bytes(&mut nonce, &ctx)?;
        self.new_stage(
            format!(".migra-tree-{:032x}", u128::from_le_bytes(nonce)),
            ctx,
        )
    }

    pub fn stage_owned_directory(
        &self,
        ctx: PlatformContext,
    ) -> Result<StagedDirectory, PlatformError> {
        self.new_stage(owned_name(&ctx), ctx)
    }

    pub fn recover_owned_payload_stage(
        &self,
        ctx: PlatformContext,
    ) -> Result<StagedDirectory, PlatformError> {
        let phase = PlatformPhase::Staged;
        self.observe_owner(&ctx)?;
        if !self.root.writable {
            return Err(failure(&ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        if ctx.max_entries < 2 {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let io = |cause| io_failure(&ctx, phase, cause);
        let name = owned_name(&ctx);
        let units: Vec<_> = name.encode_utf16().collect();
        let handle = native::reopen_staged_directory(&self.root.handle, &units).map_err(io)?;
        if native::private_owner(&handle, true).map_err(io)? != self.sid
            || !native::ntfs_write_through(&handle).map_err(io)?
        {
            return Err(failure(&ctx, phase, PlatformErrorCode::Unsupported));
        }
        let mut members = BTreeMap::new();
        let mut written = 0u64;
        for name in ["marker.json", "payload"] {
            let units: Vec<_> = name.encode_utf16().collect();
            let file = match native::reopen_stage(&handle, &units) {
                // The operation stopped before it created this one.
                Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => continue,
                other => other.map_err(io)?,
            };
            if native::private_owner(&file, true).map_err(io)? != self.sid
                || native::file_links(&file).map_err(io)? != 1
            {
                return Err(failure(&ctx, phase, PlatformErrorCode::PermissionDenied));
            }
            let length = file_state(&file, &ctx)?.length;
            written = written
                .checked_add(length)
                .filter(|&total| total <= ctx.max_write_bytes)
                .ok_or_else(|| failure(&ctx, phase, PlatformErrorCode::BudgetExceeded))?;
            members.insert(
                vec![units],
                Member::File {
                    handle: file,
                    length,
                    change: None,
                },
            );
        }
        Ok(StagedDirectory {
            handle,
            name,
            parent: self.root.key.clone(),
            members,
            ctx,
            written,
            observed: 0,
            synced: false,
        })
    }

    fn new_stage(
        &self,
        name: String,
        ctx: PlatformContext,
    ) -> Result<StagedDirectory, PlatformError> {
        let phase = PlatformPhase::Staged;
        self.observe_owner(&ctx)?;
        if !self.root.writable {
            return Err(failure(&ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        if ctx.max_entries == 0 || ctx.max_write_bytes == 0 {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let units: Vec<_> = name.encode_utf16().collect();
        let handle = native::create_staged_directory(&self.root.handle, &units)
            .map_err(|cause| io_failure(&ctx, phase, cause))?;
        let io = |cause| mark_mutated(io_failure(&ctx, phase, cause));
        if !native::ntfs_write_through(&handle).map_err(io)? {
            return Err(mark_mutated(failure(
                &ctx,
                phase,
                PlatformErrorCode::Unsupported,
            )));
        }
        Ok(StagedDirectory {
            handle,
            name,
            parent: self.root.key.clone(),
            members: BTreeMap::new(),
            ctx,
            written: 0,
            observed: 0,
            synced: false,
        })
    }

    pub fn publish_directory(
        &self,
        mut stage: StagedDirectory,
        relative: RelativePath,
    ) -> FsMutation<PublishedEntry<Identity>> {
        let phase = PlatformPhase::Staged;
        let prepare = || {
            if !self.root.writable {
                return Err(failure(
                    &stage.ctx,
                    phase,
                    PlatformErrorCode::PermissionDenied,
                ));
            }
            let path = key(&relative, &stage.ctx)?;
            let [name] = path.as_slice() else {
                return Err(failure(&stage.ctx, phase, PlatformErrorCode::InvalidPath));
            };
            if stage.parent != self.root.key || !stage.synced {
                return Err(failure(
                    &stage.ctx,
                    phase,
                    PlatformErrorCode::IdentityChanged,
                ));
            }
            self.observe_owner(&stage.ctx)?;
            stage.check_tree(self)?;
            Ok((name.clone(), identity(&stage.handle, &stage.ctx)?))
        };
        let (name, held) = match prepare() {
            Ok(admitted) => admitted,
            Err(error) => return FsMutation::Rejected { error },
        };
        let unknown = || FsMutation::Unknown {
            operation_id: NativeOperationId(stage.ctx.operation_id.0.clone()),
            phase: PlatformPhase::NameChanged,
        };
        // NTFS can reject a directory rename while descendants are still open.
        // All their data and directory entries were flushed before this transition.
        stage.members.clear();
        if let Err(cause) = native::rename_no_replace(&stage.handle, &self.root.handle, &name) {
            let error = io_failure(&stage.ctx, phase, cause);
            return match error.code {
                PlatformErrorCode::AlreadyExists
                | PlatformErrorCode::PermissionDenied
                | PlatformErrorCode::Busy
                | PlatformErrorCode::InvalidPath => FsMutation::Rejected { error },
                _ => unknown(),
            };
        }
        let observed = native::open_metadata(&self.root.handle, &name, true)
            .ok()
            .and_then(|file| identity(&file, &stage.ctx).ok());
        if observed.as_ref() != Some(&held) || self.sync_metadata(&stage.ctx).is_err() {
            return unknown();
        }
        FsMutation::Applied {
            value: PublishedEntry {
                relative,
                identity: Identity(held),
                kind: StageKind::Directory,
            },
            durability: NativeDurability::Confirmed {
                profile_id: PROFILE.as_bytes().into(),
            },
        }
    }
}

impl StagedDirectory {
    fn parent(&self, parent: &[Vec<u16>]) -> Result<&File, PlatformError> {
        if parent.is_empty() {
            return Ok(&self.handle);
        }
        match self.members.get(parent) {
            Some(Member::Directory(handle)) => Ok(handle),
            _ => Err(failure(
                &self.ctx,
                PlatformPhase::Staged,
                PlatformErrorCode::Missing,
            )),
        }
    }

    pub fn remaining_read_bytes(&self) -> u64 {
        self.ctx.max_read_bytes.saturating_sub(self.observed)
    }

    pub fn create_entry(&mut self, entry: StageEntry) -> Result<(), PlatformError> {
        let phase = PlatformPhase::Staged;
        live(&self.ctx, phase)?;
        let path = key(&entry.relative, &self.ctx)?;
        if self.synced || self.members.len() as u64 >= self.ctx.max_entries {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        if self.members.contains_key(&path) {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::AlreadyExists));
        }
        let (name, parents) = path.split_last().expect("validated path");
        let parent = self.parent(parents)?;
        let io = |cause| io_failure(&self.ctx, phase, cause);
        let member = match entry.kind {
            StageKind::Directory if !entry.private_executable => {
                let (handle, created) =
                    native::create_private_directory(parent, name).map_err(io)?;
                if !created {
                    return Err(failure(&self.ctx, phase, PlatformErrorCode::AlreadyExists));
                }
                Member::Directory(handle)
            }
            StageKind::Directory => {
                return Err(failure(&self.ctx, phase, PlatformErrorCode::InvalidPath));
            }
            StageKind::RegularFile => Member::File {
                handle: native::create_private_file(parent, name).map_err(io)?,
                length: 0,
                change: None,
            },
        };
        self.members.insert(path, member);
        Ok(())
    }

    pub fn registered_length(&self, relative: &RelativePath) -> Result<u64, PlatformError> {
        match self.members.get(&key(relative, &self.ctx)?) {
            Some(Member::File { length, .. }) => Ok(*length),
            _ => Err(failure(
                &self.ctx,
                PlatformPhase::Staged,
                PlatformErrorCode::InvalidPath,
            )),
        }
    }

    pub fn read_registered(
        &mut self,
        relative: &RelativePath,
        range: NativeReadRange,
    ) -> Result<NativeChunk, PlatformError> {
        let phase = PlatformPhase::Staged;
        let path = key(relative, &self.ctx)?;
        let Some(Member::File {
            handle,
            length,
            change,
        }) = self.members.get(&path)
        else {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::InvalidPath));
        };
        let initial = file_state(handle, &self.ctx)?;
        if initial.length != *length || change.as_ref().is_some_and(|previous| previous != &initial)
        {
            return Err(failure(
                &self.ctx,
                phase,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        let reader = OpenFile {
            handle: handle
                .try_clone()
                .map_err(|cause| io_failure(&self.ctx, phase, cause))?,
            initial,
            ctx: PlatformContext {
                max_read_bytes: self.remaining_read_bytes(),
                ..copy_context(&self.ctx)
            },
            consumed: Cell::new(0),
        };
        let result = reader.read_chunk(range)?;
        self.observed += result.bytes.len() as u64;
        Ok(result)
    }

    pub fn append(
        &mut self,
        relative: &RelativePath,
        offset: u64,
        bytes: &[u8],
    ) -> Result<u64, PlatformError> {
        let phase = PlatformPhase::Staged;
        live(&self.ctx, phase)?;
        let path = key(relative, &self.ctx)?;
        let end = self
            .written
            .checked_add(bytes.len() as u64)
            .filter(|&end| end <= self.ctx.max_write_bytes)
            .ok_or_else(|| failure(&self.ctx, phase, PlatformErrorCode::BudgetExceeded))?;
        let Some(Member::File {
            handle,
            length,
            change,
        }) = self.members.get_mut(&path)
        else {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::InvalidPath));
        };
        if self.synced || *length != offset {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::InvalidPath));
        }
        *change = None;
        let mut remaining = bytes;
        while !remaining.is_empty() {
            live(&self.ctx, phase).map_err(mark_mutated)?;
            let count = handle
                .seek_write(remaining, *length)
                .map_err(|cause| mark_mutated(io_failure(&self.ctx, phase, cause)))?;
            if count == 0 {
                return Err(mark_mutated(failure(
                    &self.ctx,
                    phase,
                    PlatformErrorCode::Io,
                )));
            }
            remaining = &remaining[count..];
            *length += count as u64;
            self.written += count as u64;
        }
        debug_assert_eq!(self.written, end);
        Ok(bytes.len() as u64)
    }

    pub fn digest_registered(
        &mut self,
        relative: &RelativePath,
    ) -> Result<Sha256Bytes, PlatformError> {
        let phase = PlatformPhase::Staged;
        let path = key(relative, &self.ctx)?;
        let Some(Member::File {
            handle,
            length,
            change,
        }) = self.members.get_mut(&path)
        else {
            return Err(failure(&self.ctx, phase, PlatformErrorCode::InvalidPath));
        };
        let budget = self
            .observed
            .checked_add(*length)
            .filter(|&end| end <= self.ctx.max_read_bytes)
            .ok_or_else(|| failure(&self.ctx, phase, PlatformErrorCode::BudgetExceeded))?;
        let current = file_state(handle, &self.ctx)?;
        if current.length != *length {
            return Err(failure(
                &self.ctx,
                phase,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        let file = OpenFile {
            handle: handle
                .try_clone()
                .map_err(|cause| io_failure(&self.ctx, phase, cause))?,
            initial: current,
            ctx: PlatformContext {
                max_read_bytes: *length,
                ..copy_context(&self.ctx)
            },
            consumed: Cell::new(0),
        };
        let digest = file.digest()?;
        self.observed = budget;
        *change = Some(file.initial);
        Ok(digest)
    }

    pub fn sync(&mut self) -> Result<NativeDurability, PlatformError> {
        let phase = PlatformPhase::Staged;
        live(&self.ctx, phase)?;
        let io = |cause| mark_mutated(io_failure(&self.ctx, phase, cause));
        for entry in self.members.values_mut().rev() {
            match entry {
                Member::File {
                    handle,
                    length,
                    change,
                } => {
                    let before = file_state(handle, &self.ctx)?;
                    if *length != before.length || change.as_ref().is_some_and(|old| old != &before)
                    {
                        return Err(failure(
                            &self.ctx,
                            phase,
                            PlatformErrorCode::IdentityChanged,
                        ));
                    }
                    handle.sync_all().map_err(io)?;
                    let after = file_state(handle, &self.ctx)?;
                    if before != after {
                        return Err(failure(
                            &self.ctx,
                            phase,
                            PlatformErrorCode::IdentityChanged,
                        ));
                    }
                    *change = Some(after);
                }
                Member::Directory(handle) => handle.sync_all().map_err(io)?,
            }
        }
        self.handle.sync_all().map_err(io)?;
        self.synced = true;
        Ok(NativeDurability::Confirmed {
            profile_id: PROFILE.as_bytes().into(),
        })
    }

    fn check_tree(&self, root: &ManagedDirectory) -> Result<(), PlatformError> {
        let phase = PlatformPhase::Staged;
        let io = |cause| io_failure(&self.ctx, phase, cause);
        let directory_name: Vec<_> = self.name.encode_utf16().collect();
        let observed =
            native::open_metadata(&root.root.handle, &directory_name, true).map_err(io)?;
        if identity(&observed, &self.ctx)? != identity(&self.handle, &self.ctx)? {
            return Err(failure(
                &self.ctx,
                phase,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        let mut children = BTreeMap::<Key, BTreeSet<&[u16]>>::from([(Vec::new(), BTreeSet::new())]);
        for (path, member) in &self.members {
            live(&self.ctx, phase)?;
            let (name, parents) = path.split_last().expect("validated path");
            let directory = matches!(member, Member::Directory(_));
            let observed =
                native::open_metadata(self.parent(parents)?, name, directory).map_err(io)?;
            let intact = match member {
                Member::Directory(held) => {
                    children.entry(path.clone()).or_default();
                    identity(held, &self.ctx)? == identity(&observed, &self.ctx)?
                }
                Member::File { change, .. } => {
                    change.as_ref() == Some(&file_state(&observed, &self.ctx)?)
                        && native::file_links(&observed).map_err(io)? == 1
                }
            };
            if !intact || native::private_owner(&observed, true).map_err(io)? != root.sid {
                return Err(failure(
                    &self.ctx,
                    phase,
                    PlatformErrorCode::IdentityChanged,
                ));
            }
            children.entry(parents.to_vec()).or_default().insert(name);
        }
        for (parents, mut names) in children {
            let relative = parents
                .iter()
                .map(|name| OsString::from_wide(name))
                .collect::<PathBuf>();
            let path = root.root.path.join(&self.name).join(relative);
            for entry in std::fs::read_dir(path).map_err(io)? {
                live(&self.ctx, phase)?;
                let name: Vec<_> = entry.map_err(io)?.file_name().encode_wide().collect();
                if !names.remove(name.as_slice()) {
                    return Err(failure(
                        &self.ctx,
                        phase,
                        PlatformErrorCode::IdentityChanged,
                    ));
                }
            }
            if !names.is_empty() {
                return Err(failure(
                    &self.ctx,
                    phase,
                    PlatformErrorCode::IdentityChanged,
                ));
            }
        }
        Ok(())
    }
}

fn owned_name(ctx: &PlatformContext) -> String {
    let digest: String = Sha256::digest(&ctx.operation_id.0)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(".migra-owned-tree-{digest}")
}

fn key(relative: &RelativePath, ctx: &PlatformContext) -> Result<Key, PlatformError> {
    let phase = PlatformPhase::Staged;
    paths::validate_relative(relative, paths::Encoding::Windows)
        .map_err(|_| failure(ctx, phase, PlatformErrorCode::InvalidPath))?;
    if relative.segments.len() as u64 > ctx.max_entries {
        return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
    }
    relative
        .segments
        .iter()
        .map(|segment| match segment {
            NativePath::Windows { utf16 } => Ok(utf16.clone()),
            _ => Err(failure(ctx, phase, PlatformErrorCode::InvalidPath)),
        })
        .collect()
}
