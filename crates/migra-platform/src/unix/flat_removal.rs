//! Checked flat private trees only. The store owns catalog tombstones, marker /
//! generation verification and authorization. No glob, recursive cleanup or
//! deletion of a newly substituted directory is part of this primitive.
use super::catalog::{ResourceWriterGuard, root_current};
use super::*;
use std::{collections::BTreeSet, sync::Arc};

pub struct RemovalEntry {
    pub name: NativePath,
    pub max_bytes: u64,
}
pub enum RemovalAdmission {
    Present(RemovalPlan),
    Missing(MissingTree),
}
pub struct MissingTree {
    durability: NativeDurability,
    _guard: ResourceWriterGuard,
}
impl MissingTree {
    pub fn durability(&self) -> &NativeDurability {
        &self.durability
    }
}
pub struct RemovalCompletion {
    outcome: FsMutation<()>,
    _guard: ResourceWriterGuard,
}
impl RemovalCompletion {
    pub fn outcome(&self) -> &FsMutation<()> {
        &self.outcome
    }
}
pub struct RemovalPlan {
    root: Arc<Directory>,
    directory: Directory,
    name: OsString,
    entries: Vec<(Vec<u8>, Option<OpenFile>)>,
    profile: &'static str,
    ctx: PlatformContext,
    guard: ResourceWriterGuard,
}
fn context(ctx: &PlatformContext) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(ctx.operation_id.0.clone()),
        deadline_monotonic_ns: ctx.deadline_monotonic_ns,
        max_read_bytes: ctx.max_read_bytes,
        max_write_bytes: ctx.max_write_bytes,
        max_entries: ctx.max_entries,
        max_processes: 0,
    }
}
fn segment(value: NativePath, ctx: &PlatformContext) -> Result<Vec<u8>, PlatformError> {
    let relative = RelativePath {
        segments: vec![value],
    };
    paths::validate_relative(&relative, paths::Encoding::Unix).map_err(|_| {
        error(
            ctx,
            PlatformErrorCode::InvalidPath,
            PlatformPhase::BeforeOpen,
            false,
        )
    })?;
    match relative.segments.into_iter().next() {
        Some(NativePath::Unix { bytes }) => Ok(bytes),
        _ => Err(error(
            ctx,
            PlatformErrorCode::InvalidPath,
            PlatformPhase::BeforeOpen,
            false,
        )),
    }
}
fn children(
    directory: &Directory,
    ctx: &PlatformContext,
) -> Result<BTreeSet<Vec<u8>>, PlatformError> {
    let mut names = BTreeSet::new();
    for item in fs::Dir::read_from(&directory.fd)
        .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?
    {
        live(ctx, PlatformPhase::Opened)?;
        let item = item.map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
        let name = item.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if names.len() as u64 >= ctx.max_entries {
            return Err(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Opened,
                false,
            ));
        }
        names.insert(name.to_vec());
    }
    Ok(names)
}
fn private_stat(
    stat: &fs::Stat,
    directory: bool,
    ctx: &PlatformContext,
) -> Result<(), PlatformError> {
    let kind = if directory { 0o040000 } else { 0o100000 };
    if stat.st_mode & 0o170000 != kind
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_mode & 0o077 != 0
        || (!directory && stat.st_nlink != 1)
    {
        return Err(error(
            ctx,
            PlatformErrorCode::PermissionDenied,
            PlatformPhase::Opened,
            false,
        ));
    }
    Ok(())
}
impl RemovalPlan {
    pub(super) fn prepare(
        root: Arc<Directory>,
        profile: &'static str,
        relative: RelativePath,
        files: Vec<RemovalEntry>,
        guard: ResourceWriterGuard,
        ctx: PlatformContext,
    ) -> Result<RemovalAdmission, PlatformError> {
        live(&ctx, PlatformPhase::BeforeOpen)?;
        root_current(&root, &ctx)?;
        if !root.writable {
            return Err(error(
                &ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        if relative.segments.len() != 1 || files.is_empty() {
            return Err(error(
                &ctx,
                PlatformErrorCode::InvalidPath,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        if files.len() as u64 > ctx.max_entries {
            return Err(error(
                &ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let name = segment(
            relative.segments.into_iter().next().expect("one component"),
            &ctx,
        )?;
        let mut declarations = Vec::new();
        let mut unique = BTreeSet::new();
        for file in files {
            let key = segment(file.name, &ctx)?;
            if !unique.insert(key.clone()) {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::InvalidPath,
                    PlatformPhase::BeforeOpen,
                    false,
                ));
            }
            declarations.push((key, file.max_bytes));
        }
        let relative = RelativePath {
            segments: vec![NativePath::Unix {
                bytes: name.clone(),
            }],
        };
        let directory = match root.open_directory(relative, &ctx) {
            Ok(directory) => directory,
            Err(issue) if issue.code == PlatformErrorCode::Missing => {
                root.sync_metadata(&ctx)?;
                root_current(&root, &ctx)?;
                return Ok(RemovalAdmission::Missing(MissingTree {
                    durability: NativeDurability::Confirmed {
                        profile_id: profile.as_bytes().to_vec(),
                    },
                    _guard: guard,
                }));
            }
            Err(issue) => return Err(issue),
        };
        private_stat(
            &fs::fstat(&directory.fd)
                .map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?,
            true,
            &ctx,
        )?;
        let found = children(&directory, &ctx)?;
        if !found.is_subset(&unique) {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let mut entries = Vec::new();
        for (key, max_bytes) in declarations {
            let file = if found.contains(&key) {
                let file = directory.read(ReadOpen {
                    relative: RelativePath {
                        segments: vec![NativePath::Unix { bytes: key.clone() }],
                    },
                    expected_identity: None,
                    max_bytes,
                    ctx: context(&ctx),
                })?;
                private_stat(
                    &fs::fstat(&file.file)
                        .map_err(|e| native_error(&ctx, e, PlatformPhase::Opened, false))?,
                    false,
                    &ctx,
                )?;
                Some(file)
            } else {
                None
            };
            entries.push((key, file));
        }
        let plan = Self {
            root,
            directory,
            name: OsStr::from_bytes(&name).to_os_string(),
            entries,
            profile,
            ctx,
            guard,
        };
        plan.recheck()?;
        Ok(RemovalAdmission::Present(plan))
    }
    pub fn file(&self, name: &[u8]) -> Option<&OpenFile> {
        self.entries
            .iter()
            .find(|(key, _)| key == name)
            .and_then(|(_, file)| file.as_ref())
    }
    fn recheck(&self) -> Result<(), PlatformError> {
        live(&self.ctx, PlatformPhase::Opened)?;
        root_current(&self.root, &self.ctx)?;
        let held = fs::fstat(&self.directory.fd)
            .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Opened, false))?;
        let named = fs::statat(&self.root.fd, &self.name, fs::AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Opened, false))?;
        private_stat(&named, true, &self.ctx)?;
        if held.st_dev != named.st_dev || held.st_ino != named.st_ino {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let expected: BTreeSet<_> = self
            .entries
            .iter()
            .filter(|(_, file)| file.is_some())
            .map(|(name, _)| name.clone())
            .collect();
        if children(&self.directory, &self.ctx)? != expected {
            return Err(error(
                &self.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        for (name, file) in &self.entries {
            if let Some(file) = file {
                let observed = file.observe()?;
                let named = fs::statat(
                    &self.directory.fd,
                    OsStr::from_bytes(name),
                    fs::AtFlags::SYMLINK_NOFOLLOW,
                )
                .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Opened, false))?;
                private_stat(&named, false, &self.ctx)?;
                let held = fs::fstat(&file.file)
                    .map_err(|e| native_error(&self.ctx, e, PlatformPhase::Opened, false))?;
                if observed.change != file.initial
                    || held.st_dev != named.st_dev
                    || held.st_ino != named.st_ino
                {
                    return Err(error(
                        &self.ctx,
                        PlatformErrorCode::IdentityChanged,
                        PlatformPhase::Opened,
                        false,
                    ));
                }
            }
        }
        Ok(())
    }
    pub fn remove(self) -> RemovalCompletion {
        let mut attempted = false;
        let result = (|| {
            self.recheck()?;
            for (name, file) in &self.entries {
                if file.is_none() {
                    continue;
                }
                live(&self.ctx, PlatformPhase::NameChanged)?;
                attempted = true;
                fs::unlinkat(
                    &self.directory.fd,
                    OsStr::from_bytes(name),
                    fs::AtFlags::empty(),
                )
                .map_err(|e| native_error(&self.ctx, e, PlatformPhase::NameChanged, true))?;
            }
            fs::fsync(&self.directory.fd)
                .map_err(|e| native_error(&self.ctx, e, PlatformPhase::NameChanged, attempted))?;
            let held = fs::fstat(&self.directory.fd)
                .map_err(|e| native_error(&self.ctx, e, PlatformPhase::NameChanged, attempted))?;
            let named = fs::statat(&self.root.fd, &self.name, fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| native_error(&self.ctx, e, PlatformPhase::NameChanged, attempted))?;
            if held.st_dev != named.st_dev || held.st_ino != named.st_ino {
                return Err(error(
                    &self.ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::NameChanged,
                    attempted,
                ));
            }
            live(&self.ctx, PlatformPhase::NameChanged)?;
            attempted = true;
            fs::unlinkat(&self.root.fd, &self.name, fs::AtFlags::REMOVEDIR)
                .map_err(|e| native_error(&self.ctx, e, PlatformPhase::NameChanged, true))?;
            self.root.sync_metadata(&self.ctx)?;
            root_current(&self.root, &self.ctx)?;
            Ok(NativeDurability::Confirmed {
                profile_id: self.profile.as_bytes().to_vec(),
            })
        })();
        let outcome = match result {
            Ok(durability) => FsMutation::Applied {
                value: (),
                durability,
            },
            Err(_) if attempted => FsMutation::Unknown {
                operation_id: NativeOperationId(self.ctx.operation_id.0.clone()),
                phase: PlatformPhase::NameChanged,
            },
            Err(issue) => FsMutation::Rejected { error: issue },
        };
        RemovalCompletion {
            outcome,
            _guard: self.guard,
        }
    }
}
