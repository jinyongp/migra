//! Native catalog composition. Only host-registered opened roots resolve
//! locators. Repository-controlled strings never create new root authority.
use super::*;
#[cfg(test)]
mod tests;
#[cfg(unix)]
use migra_platform::unix::catalog::{CatalogDirectory, CatalogFile};
#[cfg(windows)]
use migra_platform::windows::catalog::{CatalogDirectory, CatalogFile};
use migra_platform::{
    FsMutation, NativeDurability, NativeOperationId, PlatformContext, PlatformError,
    PlatformErrorCode, startup::monotonic_ns,
};
use std::sync::Arc;

pub struct SqliteCatalog {
    roots: BTreeMap<OpaqueId, Arc<CatalogDirectory>>,
}

pub struct RecordedCreation {
    pub view: CatalogViewKind,
    pub operation: OpaqueId,
    /// Nothing was committed after the creation.
    pub unused: bool,
}

fn native_context(ctx: &CatalogContext) -> Result<PlatformContext, CatalogError> {
    Budget::new(ctx)?;
    let remaining = ctx
        .deadline
        .as_ref()
        .map(|deadline| deadline.0.saturating_duration_since(Instant::now()));
    let deadline_monotonic_ns = remaining
        .map(|d| monotonic_ns().saturating_add(u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)));
    Ok(PlatformContext {
        operation_id: NativeOperationId(ctx.operation_id.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns,
        max_read_bytes: ctx.budget.limits["catalog.bytes"],
        max_write_bytes: ctx.budget.limits["catalog.bytes"],
        max_entries: ctx.budget.limits["catalog.operations"],
        max_processes: 0,
    })
}

/// How long to pause before trying again what another command holds.
const PAUSE: Duration = Duration::from_millis(20);

/// Pauses if the call has time left for another attempt.
fn pause(ctx: &CatalogContext) -> bool {
    let left = (ctx.deadline.as_ref()).is_some_and(|end| Instant::now() + PAUSE < end.0);
    if left {
        std::thread::sleep(PAUSE);
    }
    left
}

/// A command holds a catalog alone only while it creates that catalog, so this
/// waits for it until the deadline of the call.
fn waiting<T>(
    ctx: &CatalogContext,
    mut attempt: impl FnMut() -> Result<T, PlatformError>,
) -> Result<T, PlatformError> {
    loop {
        match attempt() {
            Err(error) if error.code == PlatformErrorCode::Busy && pause(ctx) => {}
            result => return result,
        }
    }
}

/// Opens a catalog whose creation this command may have to finish. A stopped
/// command can leave one that is not ready. Then this command has it alone, so
/// the others wait and find it ready.
fn published(
    root: &Arc<CatalogDirectory>,
    name: &str,
    native: &PlatformContext,
    ctx: &CatalogContext,
) -> Result<CatalogFile, PlatformError> {
    loop {
        let file = waiting(ctx, || root.open_existing(name, false, native))?;
        // What cannot be read is reported by the caller, which reads it again.
        let ready = connect(&file, false, ctx)
            .and_then(|connection| meta::<bool>(&connection, "ready"))
            .unwrap_or(true);
        if ready {
            return Ok(file);
        }
        drop(file);
        match root.open_alone(name, native) {
            Err(error) if error.code == PlatformErrorCode::Busy && pause(ctx) => {}
            result => return result,
        }
    }
}

fn platform_error(error: PlatformError) -> CatalogError {
    use PlatformErrorCode as P;
    let code = match error.code {
        P::InvalidPath => CatalogErrorCode::Invalid,
        P::Missing => CatalogErrorCode::Missing,
        P::PermissionDenied => CatalogErrorCode::Inaccessible,
        P::AlreadyExists => CatalogErrorCode::Conflict,
        P::IdentityChanged => CatalogErrorCode::IdentityChanged,
        P::Unsupported => CatalogErrorCode::UnsupportedProfile,
        P::Busy => CatalogErrorCode::Busy,
        P::Deadline | P::BudgetExceeded => CatalogErrorCode::BudgetExceeded,
        P::Corrupt => CatalogErrorCode::Corrupt,
        P::Io => CatalogErrorCode::StorageUnavailable,
        P::Internal => CatalogErrorCode::Internal,
    };
    failure(
        code,
        CatalogPhase::Recovery,
        "The registered native catalog root could not satisfy this operation.",
    )
}

struct NativeGuard(CatalogFile);
impl AccessGuard for NativeGuard {
    fn recheck(&self, ctx: &CatalogContext) -> Result<(), CatalogError> {
        self.0
            .recheck(&native_context(ctx)?)
            .map_err(platform_error)
    }
}

fn connect(
    file: &CatalogFile,
    read_only: bool,
    ctx: &CatalogContext,
) -> Result<Connection, CatalogError> {
    let native = native_context(ctx)?;
    file.recheck(&native).map_err(platform_error)?;
    let mut flags = rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
        | rusqlite::OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW
        | rusqlite::OpenFlags::SQLITE_OPEN_EXRESCODE;
    flags |= if read_only {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    // Never use CREATE, URI, immutable=1 or OPEN_EXCLUSIVE here.
    let connection = Connection::open_with_flags(file.sqlite_path(), flags)
        .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
    wait_for_writers(&connection, ctx)?;
    if !read_only {
        keep_wal_files(&connection)?;
    }
    #[cfg(target_os = "macos")]
    if !read_only {
        connection
            .pragma_update(None, "fullfsync", true)
            .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
    }
    if connection
        .is_readonly(rusqlite::MAIN_DB)
        .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?
        != read_only
    {
        return Err(failure(
            CatalogErrorCode::Inaccessible,
            CatalogPhase::BeforeTransaction,
            "The SQLite connection access mode does not match the requested mode.",
        ));
    }
    file.recheck(&native).map_err(platform_error)?;
    #[cfg(unix)]
    {
        let mut moved = 0;
        connection
            .file_control(
                rusqlite::DEFAULT_NAME,
                rusqlite::FileControl::HasMoved(&mut moved),
            )
            .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
        if moved != 0 {
            return Err(failure(
                CatalogErrorCode::IdentityChanged,
                CatalogPhase::Recovery,
                "The native catalog identity changed during opening.",
            ));
        }
    }
    Ok(connection)
}

fn creation_meaning(open: &CatalogOpenRequest) -> Result<Digest, CatalogError> {
    let bytes = encode(&(&open.location, &open.view, &open.profile))?;
    codec::domain_digest("migra/catalog-create/v1", &bytes).map_err(|_| {
        failure(
            CatalogErrorCode::Invalid,
            CatalogPhase::BeforeTransaction,
            "The catalog creation meaning is invalid.",
        )
    })
}

impl SqliteCatalog {
    pub fn new(
        roots: impl IntoIterator<Item = (OpaqueId, CatalogDirectory)>,
    ) -> Result<Self, CatalogError> {
        Self::from_shared_roots(roots.into_iter().map(|(id, root)| (id, Arc::new(root))))
    }

    /// Share the actual host-admitted root owner; paths are not reopened and
    /// aliases cannot register repository-controlled filesystem locations.
    pub fn from_shared_roots(
        roots: impl IntoIterator<Item = (OpaqueId, Arc<CatalogDirectory>)>,
    ) -> Result<Self, CatalogError> {
        let mut registered = BTreeMap::new();
        for (id, root) in roots {
            if id.0.is_empty()
                || id.0.len() > 4096
                || id.0.chars().any(char::is_control)
                || registered.insert(id, root).is_some()
            {
                return Err(failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::BeforeTransaction,
                    "Native catalog locators must be unique valid host identities.",
                ));
            }
        }
        Ok(Self { roots: registered })
    }

    fn root(&self, request: &CatalogOpenRequest) -> Result<&Arc<CatalogDirectory>, CatalogError> {
        let root = self
            .roots
            .get(&request.location.root_locator)
            .ok_or_else(|| {
                failure(
                    CatalogErrorCode::Inaccessible,
                    CatalogPhase::BeforeTransaction,
                    "The native catalog root is not registered with this host.",
                )
            })?;
        if request.profile.fs_profile.0 != root.profile_id() {
            return Err(failure(
                CatalogErrorCode::UnsupportedProfile,
                CatalogPhase::BeforeTransaction,
                "The requested filesystem profile does not match the opened native root.",
            ));
        }
        Ok(root)
    }

    fn open(
        &self,
        request: CatalogOpenRequest,
        read_only: bool,
    ) -> Result<SqliteView, CatalogError> {
        let native = native_context(&request.ctx)?;
        let root = self.root(&request)?;
        let file = waiting(&request.ctx, || {
            root.open_existing(&request.location.relative_name, read_only, &native)
        })
        .map_err(platform_error)?;
        let connection = connect(&file, read_only, &request.ctx)?;
        let result = SqliteView::attach(
            connection,
            request.view,
            request.profile,
            !read_only,
            Box::new(NativeGuard(file)),
        )?;
        result.usable(&request.ctx)?;
        Ok(result)
    }

    /// What the catalog at `location` recorded when it was created, if there is
    /// one. Its creation can still be unfinished.
    pub fn recorded_creation(
        &self,
        location: &CatalogLocation,
        ctx: &CatalogContext,
    ) -> Result<Option<RecordedCreation>, CatalogError> {
        let native = native_context(ctx)?;
        let root = self.roots.get(&location.root_locator).ok_or_else(|| {
            failure(
                CatalogErrorCode::Inaccessible,
                CatalogPhase::BeforeTransaction,
                "The native catalog root is not registered with this host.",
            )
        })?;
        let open = |read_only| {
            waiting(ctx, || {
                root.open_existing(&location.relative_name, read_only, &native)
            })
        };
        let (file, read_only) = match open(true) {
            Ok(file) => (file, true),
            Err(error) if error.code == PlatformErrorCode::Missing => return Ok(None),
            // A creation that stopped early left no files for a reader.
            Err(error) if error.code == PlatformErrorCode::Unsupported => {
                (open(false).map_err(|_| platform_error(error))?, false)
            }
            Err(error) => return Err(platform_error(error)),
        };
        let connection = connect(&file, read_only, ctx)?;
        let application: i64 = connection
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
        if application != APPLICATION_ID {
            return Ok(None);
        }
        Ok(Some(RecordedCreation {
            view: meta(&connection, "view")?,
            operation: OpaqueId(meta(&connection, "creation_id")?),
            unused: meta::<u64>(&connection, "generation")? <= 1,
        }))
    }

    /// Resume creation of an already published catalog. A missing file
    /// does not grant permission to create a new database during recovery.
    pub fn resume_published_creation(
        &self,
        request: CatalogOpenRequest,
    ) -> CatalogCommitOutcome<SqliteView> {
        let opened = (|| {
            let meaning = creation_meaning(&request)?;
            let native = native_context(&request.ctx)?;
            let root = self.root(&request)?;
            let name = &request.location.relative_name;
            let file = published(root, name, &native, &request.ctx).map_err(platform_error)?;
            Ok((file, meaning))
        })();
        match opened {
            Ok((file, meaning)) => self.finish_creation(file, request, meaning),
            Err(error) => CatalogCommitOutcome::Rejected { error },
        }
    }

    fn finish_creation(
        &self,
        mut file: CatalogFile,
        mut request: CatalogOpenRequest,
        mut meaning: Digest,
    ) -> CatalogCommitOutcome<SqliteView> {
        let operation = OpaqueId(request.ctx.operation_id.as_str().into());
        let unknown = || CatalogCommitOutcome::Unknown {
            operation_id: operation.clone(),
            reconcile_key: operation.0.clone(),
        };
        let result = (|| {
            let mut connection = connect(&file, false, &request.ctx)?;
            configure(&connection, &request.profile)?;
            let creation: String = meta(&connection, "creation_id")?;
            let original_digest: Digest = meta(&connection, "creation_digest")?;
            let original_view: CatalogViewKind = meta(&connection, "view")?;
            let original_profile: CatalogProfile = meta(&connection, "profile")?;
            if request.profile != original_profile
                && matches!(request.view, CatalogViewKind::Runtime { .. })
                && open_profile(&connection, &request.profile, &original_profile, true)?
            {
                request.profile = original_profile.clone();
                meaning = creation_meaning(&request)?;
            }
            if creation != operation.0
                || meaning != original_digest
                || original_view != request.view
                || original_profile != request.profile
            {
                return Ok(CatalogCommitOutcome::Rejected {
                    error: failure(
                        CatalogErrorCode::Conflict,
                        CatalogPhase::BeforeTransaction,
                        "This catalog was created by a different original request or meaning.",
                    ),
                });
            }
            let ready: bool = meta(&connection, "ready")?;
            let mut created_now = false;
            if !ready {
                let application: i64 = connection
                    .query_row("PRAGMA application_id", [], |r| r.get(0))
                    .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
                let format: i64 = connection
                    .query_row("PRAGMA user_version", [], |r| r.get(0))
                    .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
                if application != APPLICATION_ID || format != FORMAT {
                    return Err(failure(
                        CatalogErrorCode::Corrupt,
                        CatalogPhase::Recovery,
                        "The original catalog creation stage has an incompatible format.",
                    ));
                }
                let wal: String = connection
                    .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
                    .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
                if wal != "wal" {
                    return Err(failure(
                        CatalogErrorCode::UnsupportedProfile,
                        CatalogPhase::Recovery,
                        "The original catalog could not enter the required WAL mode.",
                    ));
                }
                let budget = Budget::new(&request.ctx)?;
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
                let incarnation: String = meta(&tx, "incarnation")?;
                let key = CatalogKey::Operation {
                    id: operation.clone(),
                };
                if !meta::<bool>(&tx, "ready")? {
                    created_now = true;
                    let counter: u64 = meta(&tx, "generation")?;
                    if counter != 0 || rows::get(&tx, &key, &request.view, &budget)?.is_some() {
                        return Err(failure(
                            CatalogErrorCode::Corrupt,
                            CatalogPhase::Recovery,
                            "The unfinished catalog creation has unexpected committed state.",
                        ));
                    }
                    let generation = Revision(format!("catalog:{incarnation}:1"));
                    let commit = CatalogCommit {
                        observed: Vec::new(),
                        store_result: None,
                        generation: generation.clone(),
                        changed: vec![],
                        result_ref: None,
                    };
                    rows::set(
                        &tx,
                        &CatalogRecord {
                            key,
                            revision: Revision(format!("{}:journal", generation.0)),
                            body: CatalogBody::Operation {
                                value: CatalogOperationObservation::Committed {
                                    commit: Box::new(commit),
                                    payload_digest: meaning.clone(),
                                },
                            },
                        },
                        &request.view,
                        &budget,
                    )?;
                    write_meta(&tx, "generation", &1u64)?;
                    write_meta(&tx, "ready", &true)?;
                }
                budget.live()?;
                tx.commit()
                    .map_err(|e| sql_error(e, CatalogPhase::CommitRequested))?;
            }
            let native = native_context(&request.ctx)?;
            file.sync_namespace(&native).map_err(platform_error)?;
            waiting(&request.ctx, || file.share(&native)).map_err(platform_error)?;
            let view = SqliteView::attach(
                connection,
                request.view,
                request.profile,
                true,
                Box::new(NativeGuard(file)),
            )?;
            let record = view.lookup_operation(request.ctx.operation_id.clone(), request.ctx)?;
            let CatalogOperationObservation::Committed {
                commit,
                payload_digest,
            } = record
            else {
                return Err(failure(
                    CatalogErrorCode::Corrupt,
                    CatalogPhase::Recovery,
                    "The catalog creation journal is unavailable.",
                ));
            };
            if payload_digest != meaning {
                return Err(failure(
                    CatalogErrorCode::Conflict,
                    CatalogPhase::Recovery,
                    "The original catalog creation meaning changed.",
                ));
            }
            Ok(if created_now {
                CatalogCommitOutcome::Committed {
                    value: view,
                    revision: commit.generation,
                }
            } else {
                CatalogCommitOutcome::Unchanged {
                    value: view,
                    revision: commit.generation,
                }
            })
        })();
        match result {
            Ok(value) => value,
            Err(_error) => {
                #[cfg(test)]
                eprintln!("native creation could not be confirmed: {_error:?}");
                unknown()
            }
        }
    }
}

impl CatalogOpen for SqliteCatalog {
    type View = SqliteView;
    fn open_existing_read_only(
        &self,
        request: CatalogOpenRequest,
    ) -> Result<Self::View, CatalogError> {
        self.open(request, true)
    }
    fn open_existing_read_write(
        &self,
        request: CatalogOpenRequest,
    ) -> Result<Self::View, CatalogError> {
        self.open(request, false)
    }

    fn create_new(&self, request: CatalogCreateRequest) -> CatalogCommitOutcome<Self::View> {
        let CatalogCreateRequest {
            open,
            operation_id,
            expected: _,
        } = request;
        let operation = OpaqueId(open.ctx.operation_id.as_str().into());
        let unknown = || CatalogCommitOutcome::Unknown {
            operation_id: operation.clone(),
            reconcile_key: operation.0.clone(),
        };
        if operation_id != open.ctx.operation_id {
            return CatalogCommitOutcome::Rejected {
                error: failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::BeforeTransaction,
                    "Catalog creation must retain its original operation identity.",
                ),
            };
        }
        let native = match native_context(&open.ctx) {
            Ok(v) => v,
            Err(error) => return CatalogCommitOutcome::Rejected { error },
        };
        let root = match self.root(&open) {
            Ok(v) => v,
            Err(error) => return CatalogCommitOutcome::Rejected { error },
        };
        let meaning = match creation_meaning(&open) {
            Ok(v) => v,
            Err(error) => return CatalogCommitOutcome::Rejected { error },
        };
        match published(root, &open.location.relative_name, &native, &open.ctx) {
            Ok(file) => return self.finish_creation(file, open, meaning),
            Err(error) if error.code == PlatformErrorCode::Missing => {}
            Err(error) if error.code == PlatformErrorCode::Busy => return unknown(),
            Err(error) => {
                return CatalogCommitOutcome::Rejected {
                    error: platform_error(error),
                };
            }
        }
        let stage = waiting(&open.ctx, || {
            root.stage(&open.location.relative_name, &native)
        });
        let stage = match stage {
            Ok(v) => v,
            Err(error)
                if error.may_have_mutated
                    || matches!(
                        error.code,
                        PlatformErrorCode::Busy | PlatformErrorCode::AlreadyExists
                    ) =>
            {
                return unknown();
            }
            Err(error) => {
                return CatalogCommitOutcome::Rejected {
                    error: platform_error(error),
                };
            }
        };
        let staged = (|| {
            #[cfg(windows)]
            stage.recheck(&native).map_err(platform_error)?;
            let mut connection = Connection::open_with_flags(
                stage.sqlite_path(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW
                    | rusqlite::OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
            )
            .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
            #[cfg(windows)]
            stage.recheck(&native).map_err(platform_error)?;
            #[cfg(target_os = "macos")]
            connection
                .pragma_update(None, "fullfsync", true)
                .map_err(|e| sql_error(e, CatalogPhase::BeforeTransaction))?;
            SqliteView::initialize(
                &mut connection,
                &open.view,
                &open.profile,
                &operation.0,
                &meaning,
            )?;
            // Only the closed main file is published. The stage's WAL and SHM
            // must be checkpointed and removed first; no cross-name WAL move.
            let mut persistent_wal = 0;
            connection
                .file_control(
                    rusqlite::DEFAULT_NAME,
                    rusqlite::FileControl::PersistWal(&mut persistent_wal),
                )
                .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
            let mode: String = connection
                .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
                .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
            if mode != "delete" {
                return Err(failure(
                    CatalogErrorCode::UnsupportedProfile,
                    CatalogPhase::Recovery,
                    "The catalog creation stage could not be settled.",
                ));
            }
            connection
                .close()
                .map_err(|(_, e)| sql_error(e, CatalogPhase::Recovery))?;
            Ok(())
        })();
        if let Err(error) = staged {
            return CatalogCommitOutcome::Rejected { error };
        }
        match stage.publish(&open.location.relative_name, &native) {
            FsMutation::Applied {
                value,
                durability: NativeDurability::Confirmed { .. },
            } => self.finish_creation(value, open, meaning),
            FsMutation::Rejected { error } if error.code == PlatformErrorCode::AlreadyExists => {
                match published(root, &open.location.relative_name, &native, &open.ctx) {
                    Ok(file) => self.finish_creation(file, open, meaning),
                    Err(_) => unknown(),
                }
            }
            FsMutation::Rejected { error } => CatalogCommitOutcome::Rejected {
                error: platform_error(error),
            },
            _ => unknown(),
        }
    }
}
