//! Private registered trees are published as one native directory name. A drop
//! retains staging for original-operation recovery; it never removes bytes.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

type Key = Vec<Vec<u8>>;
enum Entry {
    Directory(OwnedFd),
    File {
        file: File,
        length: u64,
        executable: bool,
        synced: Option<Change>,
        verified: Option<Change>,
    },
}

pub struct StagedDirectory {
    parent: OwnedFd,
    directory: OwnedFd,
    name: OsString,
    entries: BTreeMap<Key, Entry>,
    children: BTreeMap<Key, BTreeSet<Vec<u8>>>,
    ctx: PlatformContext,
    written: u64,
    read: u64,
    synced: bool,
    profile: Option<&'static str>,
}

fn key(relative: &RelativePath, ctx: &PlatformContext) -> Result<Key, PlatformError> {
    paths::validate_relative(relative, paths::Encoding::Unix).map_err(|_| {
        error(
            ctx,
            PlatformErrorCode::InvalidPath,
            PlatformPhase::Staged,
            false,
        )
    })?;
    if relative.segments.len() as u64 > ctx.max_entries {
        return Err(error(
            ctx,
            PlatformErrorCode::BudgetExceeded,
            PlatformPhase::Staged,
            false,
        ));
    }
    relative
        .segments
        .iter()
        .map(|segment| match segment {
            NativePath::Unix { bytes } => Ok(bytes.clone()),
            _ => Err(error(
                ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::Staged,
                false,
            )),
        })
        .collect()
}

impl StagedDirectory {
    fn owned_name(ctx: &PlatformContext) -> OsString {
        let hex: String = Sha256::digest(&ctx.operation_id.0)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!(".migra-owned-tree-{hex}").into()
    }
    pub fn remaining_read_bytes(&self) -> u64 {
        self.ctx.max_read_bytes.saturating_sub(self.read)
    }
    pub(super) fn create(
        root: &Directory,
        ctx: PlatformContext,
        profile: Option<&'static str>,
    ) -> Result<Self, PlatformError> {
        Self::create_kind(root, ctx, profile, false)
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn create_owned(
        root: &Directory,
        ctx: PlatformContext,
        profile: Option<&'static str>,
    ) -> Result<Self, PlatformError> {
        Self::create_kind(root, ctx, profile, true)
    }
    fn create_kind(
        root: &Directory,
        ctx: PlatformContext,
        profile: Option<&'static str>,
        owned: bool,
    ) -> Result<Self, PlatformError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        live(&ctx, PlatformPhase::BeforeOpen)?;
        if !root.writable {
            return Err(error(
                &ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if profile.is_some() {
            super::catalog::root_current(root, &ctx)?;
        }
        if ctx.max_entries == 0 || ctx.max_write_bytes == 0 {
            return Err(error(
                &ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let hex: String = Sha256::digest(&ctx.operation_id.0)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let name: OsString = if owned {
            Self::owned_name(&ctx)
        } else {
            format!(
                ".migra-tree-stage-{hex}-{:x}-{:x}-{:x}",
                std::process::id(),
                monotonic_ns(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )
            .into()
        };
        fs::mkdirat(&root.fd, &name, Mode::RWXU)
            .map_err(|e| native_error(&ctx, e, PlatformPhase::BeforeOpen, false))?;
        let directory = directory_at(&root.fd, &name, &ctx).map_err(|mut e| {
            e.may_have_mutated = true;
            e
        })?;
        let parent = rustix::io::fcntl_dupfd_cloexec(&root.fd, 3)
            .map_err(|e| native_error(&ctx, e, PlatformPhase::Staged, true))?;
        Ok(Self {
            parent,
            directory,
            name,
            entries: BTreeMap::new(),
            children: [(Vec::new(), BTreeSet::new())].into(),
            ctx,
            written: 0,
            read: 0,
            synced: false,
            profile,
        })
    }

    /// Reopen only the fixed two-file object stage of this original operation.
    /// An interrupted operation may have left fewer or shorter files. This
    /// validates native structure; the owner must still verify the exact
    /// expected marker and complete payload before syncing or publishing it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn recover_owned_payload(
        root: &Directory,
        ctx: PlatformContext,
        profile: &'static str,
    ) -> Result<Self, PlatformError> {
        live(&ctx, PlatformPhase::BeforeOpen)?;
        if !root.writable || ctx.max_entries < 2 {
            return Err(error(
                &ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        super::catalog::root_current(root, &ctx)?;
        let name = Self::owned_name(&ctx);
        let directory = directory_at(&root.fd, &name, &ctx)?;
        let held = fs::fstat(&directory)
            .map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?;
        let parent_stat =
            fs::fstat(&root.fd).map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?;
        if held.st_uid != rustix::process::geteuid().as_raw()
            || held.st_mode & 0o777 != 0o700
            || held.st_dev != parent_stat.st_dev
        {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let mut entries = BTreeMap::new();
        let mut children = BTreeSet::new();
        for component in [b"payload".as_slice(), b"marker.json".as_slice()] {
            let fd = match fs::openat(
                &directory,
                OsStr::from_bytes(component),
                OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            ) {
                // The operation stopped before it created this one.
                Err(rustix::io::Errno::NOENT) => continue,
                other => other.map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?,
            };
            let stat =
                fs::fstat(&fd).map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?;
            if stat.st_mode & 0o170000 != 0o100000
                || stat.st_mode & 0o777 != 0o600
                || stat.st_nlink != 1
                || stat.st_uid != held.st_uid
                || stat.st_dev != held.st_dev
                || stat.st_size < 0
            {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Opened,
                    false,
                ));
            }
            children.insert(component.to_vec());
            entries.insert(
                vec![component.to_vec()],
                Entry::File {
                    file: fd.into(),
                    length: stat.st_size as u64,
                    executable: false,
                    synced: None,
                    verified: None,
                },
            );
        }
        let stage = Self {
            parent: rustix::io::fcntl_dupfd_cloexec(&root.fd, 3)
                .map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?,
            directory,
            name,
            entries,
            children: [(Vec::new(), children)].into(),
            ctx,
            written: 0,
            read: 0,
            synced: false,
            profile: Some(profile),
        };
        stage.check_tree(false)?;
        Ok(stage)
    }

    pub fn registered_length(&self, relative: &RelativePath) -> Result<u64, PlatformError> {
        match self.entries.get(&key(relative, &self.ctx)?) {
            Some(Entry::File { length, .. }) => Ok(*length),
            _ => Err(error(
                &self.ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::Staged,
                false,
            )),
        }
    }

    fn directory_for(&self, key: &[Vec<u8>]) -> Result<&OwnedFd, PlatformError> {
        if key.is_empty() {
            return Ok(&self.directory);
        }
        match self.entries.get(key) {
            Some(Entry::Directory(fd)) => Ok(fd),
            _ => Err(error(
                &self.ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::Staged,
                false,
            )),
        }
    }

    pub fn create_entry(&mut self, entry: StageEntry) -> Result<(), PlatformError> {
        live(&self.ctx, PlatformPhase::Staged)?;
        let key = key(&entry.relative, &self.ctx)?;
        if self.entries.len() as u64 >= self.ctx.max_entries {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Staged,
                false,
            ));
        }
        if self.entries.contains_key(&key) {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::AlreadyExists,
                PlatformPhase::Staged,
                false,
            ));
        }
        let parent = self.directory_for(&key[..key.len() - 1])?;
        let name = OsStr::from_bytes(key.last().expect("validated path"));
        let value = match entry.kind {
            StageKind::Directory => {
                if entry.private_executable {
                    return Err(error(
                        &self.ctx,
                        PlatformErrorCode::InvalidPath,
                        PlatformPhase::Staged,
                        false,
                    ));
                }
                fs::mkdirat(parent, name, Mode::RWXU)
                    .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Staged, false))?;
                Entry::Directory(directory_at(parent, name, &self.ctx).map_err(|mut e| {
                    e.may_have_mutated = true;
                    e
                })?)
            }
            StageKind::RegularFile => {
                let mode = if entry.private_executable {
                    Mode::RWXU
                } else {
                    Mode::RUSR | Mode::WUSR
                };
                let fd = fs::openat(
                    parent,
                    name,
                    OFlags::RDWR
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    mode,
                )
                .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Staged, false))?;
                Entry::File {
                    file: fd.into(),
                    length: 0,
                    executable: entry.private_executable,
                    synced: None,
                    verified: None,
                }
            }
        };
        self.synced = false;
        self.children
            .entry(key[..key.len() - 1].to_vec())
            .or_default()
            .insert(key.last().unwrap().clone());
        if matches!(value, Entry::Directory(_)) {
            self.children.insert(key.clone(), BTreeSet::new());
        }
        self.entries.insert(key, value);
        Ok(())
    }

    pub fn append(
        &mut self,
        relative: &RelativePath,
        offset: u64,
        bytes: &[u8],
    ) -> Result<u64, PlatformError> {
        live(&self.ctx, PlatformPhase::Staged)?;
        let key = key(relative, &self.ctx)?;
        let Some(Entry::File {
            file,
            length,
            synced,
            verified,
            ..
        }) = self.entries.get_mut(&key)
        else {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::Staged,
                false,
            ));
        };
        if offset != *length {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        if self
            .written
            .checked_add(bytes.len() as u64)
            .is_none_or(|n| n > self.ctx.max_write_bytes)
        {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Staged,
                false,
            ));
        }
        self.synced = false;
        *synced = None;
        *verified = None;
        let mut accepted = 0;
        while accepted < bytes.len() {
            live(&self.ctx, PlatformPhase::Staged).map_err(|mut e| {
                e.may_have_mutated = accepted > 0;
                e
            })?;
            let count = file
                .write_at(&bytes[accepted..], *length)
                .map_err(|e| io_error(&self.ctx, e, PlatformPhase::Staged, true))?;
            if count == 0 {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::Io,
                    PlatformPhase::Staged,
                    true,
                ));
            }
            *length += count as u64;
            self.written += count as u64;
            accepted += count;
        }
        Ok(accepted as u64)
    }

    pub fn read_registered(
        &mut self,
        relative: &RelativePath,
        range: NativeReadRange,
    ) -> Result<NativeChunk, PlatformError> {
        live(&self.ctx, PlatformPhase::Staged)?;
        let key = key(relative, &self.ctx)?;
        let Some(Entry::File { file, length, .. }) = self.entries.get(&key) else {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::Staged,
                false,
            ));
        };
        let remaining = self.ctx.max_read_bytes.saturating_sub(self.read);
        if range.max_bytes == 0
            || (remaining == 0 && range.offset < *length)
            || range.offset > *length
        {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Staged,
                false,
            ));
        }
        let before = observation(file, &self.ctx)?;
        if before.byte_length != *length {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        let count = range
            .max_bytes
            .min(remaining)
            .min(length.saturating_sub(range.offset))
            .min(1024 * 1024);
        let mut bytes = vec![0; count as usize];
        let read = file
            .read_at(&mut bytes, range.offset)
            .map_err(|e| io_error(&self.ctx, e, PlatformPhase::Staged, false))?;
        self.read += read as u64;
        bytes.truncate(read);
        if before.change != observation(file, &self.ctx)?.change {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        Ok(NativeChunk {
            offset: range.offset,
            end: range.offset.saturating_add(read as u64) >= *length,
            bytes,
        })
    }

    pub fn digest_registered(
        &mut self,
        relative: &RelativePath,
    ) -> Result<Sha256Bytes, PlatformError> {
        let registered = key(relative, &self.ctx)?;
        let before = match self.entries.get(&registered) {
            Some(Entry::File { file, .. }) => observation(file, &self.ctx)?.change,
            _ => {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::InvalidPath,
                    PlatformPhase::Staged,
                    false,
                ));
            }
        };
        let mut digest = Sha256::new();
        let mut offset = 0;
        loop {
            let chunk = self.read_registered(
                relative,
                NativeReadRange {
                    offset,
                    max_bytes: 65536,
                },
            )?;
            offset += chunk.bytes.len() as u64;
            digest.update(&chunk.bytes);
            if chunk.end {
                let after = match self.entries.get(&registered) {
                    Some(Entry::File { file, .. }) => observation(file, &self.ctx)?.change,
                    _ => {
                        return Err(error(
                            &self.ctx,
                            PlatformErrorCode::IdentityChanged,
                            PlatformPhase::Staged,
                            false,
                        ));
                    }
                };
                if before != after {
                    return Err(error(
                        &self.ctx,
                        PlatformErrorCode::IdentityChanged,
                        PlatformPhase::Staged,
                        false,
                    ));
                }
                if let Some(Entry::File { verified, .. }) = self.entries.get_mut(&registered) {
                    *verified = Some(after);
                }
                return Ok(digest.finalize().into());
            }
            if chunk.bytes.is_empty() {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::Corrupt,
                    PlatformPhase::Staged,
                    false,
                ));
            }
        }
    }

    fn check_tree(&self, require_synced: bool) -> Result<(), PlatformError> {
        live(&self.ctx, PlatformPhase::Staged)?;
        let root = fs::fstat(&self.directory)
            .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Staged, false))?;
        if root.st_mode & 0o777 != 0o700 {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        let mut visited = 0u64;
        for (parent, expected) in &self.children {
            let fd = self.directory_for(parent)?;
            let mut found = BTreeSet::new();
            for entry in fs::Dir::read_from(fd)
                .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Staged, false))?
            {
                live(&self.ctx, PlatformPhase::Staged)?;
                let entry =
                    entry.map_err(|e| native_error(&self.ctx, e, PlatformPhase::Staged, false))?;
                let name = entry.file_name().to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                visited += 1;
                if visited > self.ctx.max_entries {
                    return Err(error(
                        &self.ctx,
                        PlatformErrorCode::BudgetExceeded,
                        PlatformPhase::Staged,
                        false,
                    ));
                }
                if !expected.contains(name) {
                    return Err(error(
                        &self.ctx,
                        PlatformErrorCode::IdentityChanged,
                        PlatformPhase::Staged,
                        false,
                    ));
                }
                let mut path = parent.clone();
                path.push(name.to_vec());
                let named = fs::statat(fd, entry.file_name(), fs::AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Staged, false))?;
                match self.entries.get(&path) {
                    Some(Entry::Directory(held)) => {
                        let held = fs::fstat(held).map_err(|e| {
                            native_error(&self.ctx, e, PlatformPhase::Staged, false)
                        })?;
                        if held.st_dev != named.st_dev
                            || held.st_ino != named.st_ino
                            || named.st_mode & 0o170000 != 0o040000
                            || named.st_mode & 0o777 != 0o700
                        {
                            return Err(error(
                                &self.ctx,
                                PlatformErrorCode::IdentityChanged,
                                PlatformPhase::Staged,
                                false,
                            ));
                        }
                    }
                    Some(Entry::File {
                        file,
                        length,
                        executable,
                        synced,
                        verified,
                    }) => {
                        let held = observation(file, &self.ctx)?;
                        let same = match held.identity.key {
                            NativeObjectKey::Posix { device, inode, .. } => {
                                device == stat_device(&named) && inode == named.st_ino
                            }
                            _ => false,
                        };
                        if !same
                            || held.byte_length != *length
                            || named.st_nlink != 1
                            || named.st_mode & 0o170000 != 0o100000
                            || named.st_mode & 0o777 != if *executable { 0o700 } else { 0o600 }
                            || (require_synced && synced.as_ref() != Some(&held.change))
                            || verified
                                .as_ref()
                                .is_some_and(|change| change != &held.change)
                        {
                            return Err(error(
                                &self.ctx,
                                PlatformErrorCode::IdentityChanged,
                                PlatformPhase::Staged,
                                false,
                            ));
                        }
                    }
                    None => {
                        return Err(error(
                            &self.ctx,
                            PlatformErrorCode::IdentityChanged,
                            PlatformPhase::Staged,
                            false,
                        ));
                    }
                }
                found.insert(name.to_vec());
            }
            if &found != expected {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Staged,
                    false,
                ));
            }
        }
        Ok(())
    }

    pub fn sync(&mut self) -> Result<NativeDurability, PlatformError> {
        live(&self.ctx, PlatformPhase::Staged)?;
        self.check_tree(false)?;
        for entry in self.entries.values_mut() {
            if let Entry::File { file, synced, .. } = entry {
                sync_file(file).map_err(|e| io_error(&self.ctx, e, PlatformPhase::Staged, true))?;
                *synced = Some(observation(file, &self.ctx)?.change);
            }
        }
        // Reverse lexical path order visits descendants before their parents.
        for entry in self.entries.values().rev() {
            if let Entry::Directory(fd) = entry {
                fs::fsync(fd)
                    .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Staged, true))?;
            }
        }
        fs::fsync(&self.directory)
            .and_then(|_| fs::fsync(&self.parent))
            .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Staged, true))?;
        self.check_tree(true)?;
        self.synced = true;
        Ok(match self.profile {
            Some(id) => NativeDurability::Confirmed {
                profile_id: id.as_bytes().to_vec(),
            },
            None => NativeDurability::Unknown {
                profile_id: b"unix-openat-unverified".to_vec(),
                phase: PlatformPhase::Synced,
            },
        })
    }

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
        let reject = |error| FsMutation::Rejected { error };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if self.profile.is_some()
            && let Err(e) = super::catalog::root_current(root, &self.ctx)
        {
            return reject(e);
        }
        if !root.writable {
            return reject(error(
                &self.ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        if !self.synced {
            return reject(error(
                &self.ctx,
                PlatformErrorCode::Io,
                PlatformPhase::Staged,
                false,
            ));
        }
        if let Err(e) = self.check_tree(true) {
            return reject(e);
        }
        let (parent, name) = match parent_at(&root.fd, &relative, &self.ctx) {
            Ok(v) => v,
            Err(e) => return reject(e),
        };
        let held = match fs::fstat(&self.directory) {
            Ok(v) => v,
            Err(e) => return reject(native_error(&self.ctx, e, PlatformPhase::Staged, false)),
        };
        let metadata: File = match rustix::io::fcntl_dupfd_cloexec(&self.directory, 3) {
            Ok(v) => v.into(),
            Err(e) => return reject(native_error(&self.ctx, e, PlatformPhase::Staged, false)),
        };
        let birthtime_ns = metadata
            .metadata()
            .ok()
            .and_then(|m| m.created().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| u64::try_from(d.as_nanos()).ok());
        if self.profile.is_some() && birthtime_ns.is_none() {
            return reject(error(
                &self.ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Staged,
                false,
            ));
        }
        let named = match fs::statat(&self.parent, &self.name, fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(v) => v,
            Err(e) => return reject(native_error(&self.ctx, e, PlatformPhase::Staged, false)),
        };
        if held.st_dev != named.st_dev
            || held.st_ino != named.st_ino
            || named.st_mode & 0o170000 != 0o040000
        {
            return reject(error(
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
            if e == rustix::io::Errno::INTR || e == rustix::io::Errno::IO {
                return FsMutation::Unknown {
                    operation_id: self.ctx.operation_id,
                    phase: PlatformPhase::NameChanged,
                };
            }
            return reject(native_error(&self.ctx, e, PlatformPhase::Staged, false));
        }
        let published = fs::statat(&parent, &name, fs::AtFlags::SYMLINK_NOFOLLOW);
        if !published.is_ok_and(|stat| stat.st_dev == held.st_dev && stat.st_ino == held.st_ino) {
            return FsMutation::Unknown {
                operation_id: self.ctx.operation_id,
                phase: PlatformPhase::NameChanged,
            };
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if self.profile.is_some() && super::catalog::root_current(root, &self.ctx).is_err() {
            return FsMutation::Unknown {
                operation_id: self.ctx.operation_id,
                phase: PlatformPhase::NameChanged,
            };
        }
        let synced = fs::fsync(&parent).and_then(|_| fs::fsync(&self.parent));
        let durability = match (self.profile, synced) {
            (Some(id), Ok(())) => NativeDurability::Confirmed {
                profile_id: id.as_bytes().to_vec(),
            },
            _ => NativeDurability::Unknown {
                profile_id: self
                    .profile
                    .unwrap_or("unix-openat-unverified")
                    .as_bytes()
                    .to_vec(),
                phase: PlatformPhase::NameChanged,
            },
        };
        FsMutation::Applied {
            value: PublishedEntry {
                relative,
                identity: Identity {
                    key: NativeObjectKey::Posix {
                        device: stat_device(&held),
                        inode: held.st_ino,
                        birthtime_ns,
                    },
                },
                kind: StageKind::Directory,
            },
            durability,
        }
    }
}
