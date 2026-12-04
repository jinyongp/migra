//! Exact flat-tree removal beneath an admitted private storage root.
use super::*;
use migra_platform_sys::windows as native;
use std::{
    collections::{BTreeMap, BTreeSet},
    os::windows::ffi::{OsStrExt, OsStringExt},
    sync::Arc,
};

pub struct RemovalEntry {
    pub name: NativePath,
    pub max_bytes: u64,
}

pub enum RemovalAdmission {
    Missing(MissingTree),
    Present(RemovalPlan),
}

pub struct MissingTree {
    durability: NativeDurability,
    _guard: ResourceGuard,
}

impl MissingTree {
    pub fn durability(&self) -> &NativeDurability {
        &self.durability
    }
}

pub struct RemovalCompletion {
    outcome: FsMutation<()>,
    _guard: ResourceGuard,
}

impl RemovalCompletion {
    pub fn outcome(&self) -> &FsMutation<()> {
        &self.outcome
    }
}

pub struct RemovalPlan {
    root: Arc<catalog::ManagedDirectory>,
    directory: File,
    directory_key: NativeObjectKey,
    path: PathBuf,
    name: Vec<u16>,
    files: BTreeMap<Vec<u16>, OpenFile>,
    guard: ResourceGuard,
    ctx: PlatformContext,
}

impl catalog::ManagedDirectory {
    pub fn prepare_flat_removal(
        self: &Arc<Self>,
        relative: RelativePath,
        files: Vec<RemovalEntry>,
        guard: ResourceGuard,
        guard_key: &str,
        ctx: PlatformContext,
    ) -> Result<RemovalAdmission, PlatformError> {
        let phase = PlatformPhase::BeforeOpen;
        let owner = self.observe_owner(&ctx)?;
        if !owner.writable_handle || guard.root_key != owner.directory || guard.subject != guard_key
        {
            return Err(failure(&ctx, phase, PlatformErrorCode::PermissionDenied));
        }
        if files.is_empty() || files.len() as u64 > ctx.max_entries {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        paths::validate_relative(&relative, paths::Encoding::Windows)
            .map_err(|_| failure(&ctx, phase, PlatformErrorCode::InvalidPath))?;
        let [NativePath::Windows { utf16: name }] = relative.segments.as_slice() else {
            return Err(failure(&ctx, phase, PlatformErrorCode::InvalidPath));
        };
        let io = |cause| io_failure(&ctx, phase, cause);
        let directory = match native::open_writable_directory(&self.root.handle, name) {
            Ok(directory) => directory,
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RemovalAdmission::Missing(MissingTree {
                    durability: self.sync_metadata(&ctx)?,
                    _guard: guard,
                }));
            }
            Err(cause) => return Err(io(cause)),
        };
        attribute_check(&directory).map_err(io)?;
        native::private_owner(&directory, true).map_err(io)?;
        let directory_key = identity(&directory, &ctx)?;
        let path = self.root.path.join(std::ffi::OsString::from_wide(name));
        let mut allowed = BTreeSet::new();
        let mut existing = BTreeMap::new();
        for entry in files {
            let relative = RelativePath {
                segments: vec![entry.name],
            };
            paths::validate_relative(&relative, paths::Encoding::Windows)
                .map_err(|_| failure(&ctx, phase, PlatformErrorCode::InvalidPath))?;
            let [NativePath::Windows { utf16: name }] = relative.segments.as_slice() else {
                return Err(failure(&ctx, phase, PlatformErrorCode::InvalidPath));
            };
            if !allowed.insert(name.clone()) {
                return Err(failure(&ctx, phase, PlatformErrorCode::InvalidPath));
            }
            let handle = match native::open_relative(&directory, name, false) {
                Ok(handle) => handle,
                Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => continue,
                Err(cause) => return Err(io(cause)),
            };
            let initial = file_state(&handle, &ctx)?;
            if initial.length > entry.max_bytes.min(ctx.max_read_bytes) {
                return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
            }
            let file = OpenFile {
                handle,
                initial,
                consumed: Cell::new(0),
                ctx: PlatformContext {
                    max_read_bytes: entry.max_bytes.min(ctx.max_read_bytes),
                    ..catalog::copy_context(&ctx)
                },
            };
            private_owner(&file)?;
            existing.insert(name.clone(), file);
        }
        check_names(&path, existing.keys().map(Vec::as_slice), &ctx)?;
        Ok(RemovalAdmission::Present(RemovalPlan {
            root: Arc::clone(self),
            directory,
            directory_key,
            path,
            name: name.clone(),
            files: existing,
            ctx,
            guard,
        }))
    }
}

impl RemovalPlan {
    pub fn file(&self, name: &[u8]) -> Option<&OpenFile> {
        let name = std::str::from_utf8(name).ok()?;
        self.files.get(&name.encode_utf16().collect::<Vec<_>>())
    }

    pub fn remove(self) -> RemovalCompletion {
        let Self {
            root,
            directory,
            directory_key,
            path,
            name,
            files,
            ctx,
            guard,
        } = self;
        let phase = PlatformPhase::NameChanged;
        let io = |cause| io_failure(&ctx, phase, cause);
        let mut mutated = false;
        let result = (|| {
            root.observe_owner(&ctx)?;
            let parent = native::open_for_removal(&root.root.handle, &name, true).map_err(io)?;
            attribute_check(&parent).map_err(io)?;
            native::private_owner(&parent, true).map_err(io)?;
            if identity(&parent, &ctx)? != directory_key {
                return Err(failure(&ctx, phase, PlatformErrorCode::IdentityChanged));
            }
            check_names(&path, files.keys().map(Vec::as_slice), &ctx)?;
            let mut removals = Vec::with_capacity(files.len());
            for (name, file) in files {
                let original = file.observe()?.change;
                drop(file);
                let handle = native::open_for_removal(&directory, &name, false).map_err(io)?;
                if file_state(&handle, &ctx)? != original
                    || native::file_links(&handle).map_err(io)? != 1
                {
                    return Err(failure(&ctx, phase, PlatformErrorCode::IdentityChanged));
                }
                native::private_owner(&handle, false).map_err(io)?;
                removals.push(handle);
            }
            for file in removals {
                live(&ctx, phase)?;
                native::delete_on_close(&file).map_err(io)?;
                mutated = true;
                drop(file);
            }
            check_names(&path, std::iter::empty(), &ctx)?;
            native::delete_on_close(&parent).map_err(io)?;
            mutated = true;
            drop((parent, directory));
            match native::open_metadata(&root.root.handle, &name, true) {
                Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
                    root.sync_metadata(&ctx)
                }
                Err(cause) => Err(io(cause)),
                Ok(_) => Err(failure(&ctx, phase, PlatformErrorCode::IdentityChanged)),
            }
        })();
        let outcome = match result {
            Ok(durability) => FsMutation::Applied {
                value: (),
                durability,
            },
            Err(_) if mutated => FsMutation::Unknown {
                operation_id: ctx.operation_id,
                phase,
            },
            Err(error) => FsMutation::Rejected { error },
        };
        RemovalCompletion {
            outcome,
            _guard: guard,
        }
    }
}

fn check_names<'a>(
    path: &Path,
    names: impl IntoIterator<Item = &'a [u16]>,
    ctx: &PlatformContext,
) -> Result<(), PlatformError> {
    let phase = PlatformPhase::Opened;
    let io = |cause| io_failure(ctx, phase, cause);
    let mut expected: BTreeSet<_> = names.into_iter().collect();
    for entry in std::fs::read_dir(path).map_err(io)? {
        live(ctx, phase)?;
        let name: Vec<_> = entry.map_err(io)?.file_name().encode_wide().collect();
        if !expected.remove(name.as_slice()) {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
    }
    if !expected.is_empty() {
        return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
    }
    Ok(())
}
