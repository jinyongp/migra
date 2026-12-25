//! Native root registration for explicit local composition. Path selection is
//! routing; current native handles and owner observations establish identity.
use migra_contracts::{OpaqueId, codec, commands::CodecErrorCode, raw_core};
use migra_core::{HostId, SourceRootId};
use migra_platform::{
    NativeObjectKey, NativePath, PlatformContext, PlatformError, RootMode, RootOpen,
    local::{
        Directory,
        catalog::{ManagedDirectory, OwnerObservation},
        source::SourceDirectory,
    },
};
use std::sync::Arc;

pub enum LocalRootMode {
    /// Existing native owners with no write/create capability.
    ReadOnly,
    /// Existing roots only. A missing or invalid root never triggers creation.
    Existing,
    /// Explicit initialization may create the private state leaf. Parents must
    /// already exist; no recursive creation or permission repair is attempted.
    Initialize,
}
pub enum LocalRootStage {
    SourceOpen,
    SourceAdmission,
    StateOpen,
    StateAdmission,
    StateOwner,
    Identity,
}
pub enum LocalRootCause {
    Native(PlatformError),
    Protocol(codec::CodecFailure),
}
pub struct LocalRootFailure {
    pub stage: LocalRootStage,
    pub original: LocalRootCause,
    /// Conservative effect context across stages: a later observation error
    /// must not erase the earlier explicitly permitted creation attempt.
    pub state_creation_attempted: bool,
}
pub struct RegisteredLocalRoots {
    source: Arc<SourceDirectory>,
    state: Arc<ManagedDirectory>,
    host_id: HostId,
    source_id: SourceRootId,
}
#[cfg(unix)]
fn host_identity(owner: &OwnerObservation) -> Result<HostId, codec::CodecFailure> {
    let NativeObjectKey::Posix {
        device,
        inode,
        birthtime_ns: Some(birthtime),
    } = owner.directory
    else {
        return Err(CodecErrorCode::InvalidValue.into());
    };
    let identity = migra_contracts::initialization_journal::local_host_id(
        owner.effective_uid,
        device,
        inode,
        birthtime,
    )
    .map_err(|cause| codec::CodecFailure::from(cause.code))?;
    raw_core::identity(&identity)
}

#[cfg(windows)]
fn host_identity(owner: &OwnerObservation) -> Result<HostId, codec::CodecFailure> {
    let NativeObjectKey::Windows {
        volume_serial,
        file_id,
    } = owner.directory
    else {
        return Err(CodecErrorCode::InvalidValue.into());
    };
    let identity = migra_contracts::initialization_journal::windows_local_host_id(
        &owner.owner_sid,
        volume_serial,
        file_id,
        owner.creation_time,
    )
    .map_err(|cause| codec::CodecFailure::from(cause.code))?;
    raw_core::identity(&identity)
}
fn source_identity(root: &SourceDirectory) -> Result<SourceRootId, codec::CodecFailure> {
    let digest = root.root_identity();
    raw_core::identity(&OpaqueId(format!(
        "local-source:{}",
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )))
}
fn context(original: &PlatformContext) -> PlatformContext {
    PlatformContext {
        operation_id: migra_platform::NativeOperationId(original.operation_id.0.clone()),
        deadline_monotonic_ns: original.deadline_monotonic_ns,
        max_read_bytes: original.max_read_bytes,
        max_write_bytes: original.max_write_bytes,
        max_entries: original.max_entries,
        max_processes: original.max_processes,
    }
}
impl RegisteredLocalRoots {
    pub fn open(
        source_path: NativePath,
        state_path: NativePath,
        mode: LocalRootMode,
        ctx: &PlatformContext,
    ) -> Result<Self, LocalRootFailure> {
        let fail = |stage, error, attempted| LocalRootFailure {
            stage,
            original: LocalRootCause::Native(error),
            state_creation_attempted: attempted,
        };
        // Admit the source before any state creation. No source directory or
        // source file is created by registration.
        let source = Directory::open(RootOpen {
            path: source_path,
            mode: if matches!(mode, LocalRootMode::ReadOnly) {
                RootMode::ExistingReadOnly
            } else {
                RootMode::ExistingReadWrite
            },
            ctx: context(ctx),
        })
        .map_err(|error| fail(LocalRootStage::SourceOpen, error, false))?;
        let source = SourceDirectory::admit(source, ctx)
            .map_err(|error| fail(LocalRootStage::SourceAdmission, error, false))?;
        let source_id = source_identity(&source).map_err(|error| LocalRootFailure {
            stage: LocalRootStage::Identity,
            original: LocalRootCause::Protocol(error),
            state_creation_attempted: false,
        })?;
        let attempted = matches!(mode, LocalRootMode::Initialize);
        let state = Directory::open(RootOpen {
            path: state_path,
            mode: if attempted {
                RootMode::CreatePrivateIfAbsent
            } else if matches!(mode, LocalRootMode::ReadOnly) {
                RootMode::ExistingReadOnly
            } else {
                RootMode::ExistingReadWrite
            },
            ctx: context(ctx),
        })
        .map_err(|error| fail(LocalRootStage::StateOpen, error, attempted))?;
        let state = ManagedDirectory::admit(state, ctx)
            .map_err(|error| fail(LocalRootStage::StateAdmission, error, attempted))?;
        let owner = state
            .observe_owner(ctx)
            .map_err(|error| fail(LocalRootStage::StateOwner, error, attempted))?;
        let host_id = host_identity(&owner).map_err(|error| LocalRootFailure {
            stage: LocalRootStage::Identity,
            original: LocalRootCause::Protocol(error),
            state_creation_attempted: attempted,
        })?;
        Ok(Self {
            source: Arc::new(source),
            state: Arc::new(state),
            host_id,
            source_id,
        })
    }
    /// The same folders under the identity that the state got when it was
    /// created. Moving or restoring the state changes its native identity.
    pub fn with_host_id(self, host_id: HostId) -> Self {
        Self { host_id, ..self }
    }
    pub fn source(&self) -> &Arc<SourceDirectory> {
        &self.source
    }
    pub fn state(&self) -> &Arc<ManagedDirectory> {
        &self.state
    }
    pub fn host_id(&self) -> &HostId {
        &self.host_id
    }
    pub fn source_id(&self) -> &SourceRootId {
        &self.source_id
    }
    /// Local worktree context identity over the registered source incarnation;
    /// branch names and repository strings are not identity or authority.
    pub fn worktree_id(&self) -> migra_core::WorktreeId {
        let id = migra_contracts::initialization_journal::local_worktree_id(&OpaqueId(
            self.source_id.as_str().into(),
        ))
        .expect("registered native identity is a bounded JSON scalar");
        raw_core::identity(&id).expect("fixed identity encoding")
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    fn owner() -> OwnerObservation {
        OwnerObservation {
            effective_uid: 1000,
            effective_gid: 1000,
            directory: NativeObjectKey::Posix {
                device: 1,
                inode: 2,
                birthtime_ns: Some(3),
            },
            writable_handle: true,
            owner_permissions: 0o700,
            filesystem_profile: "observed-local",
        }
    }
    #[test]
    fn host_identity_uses_current_owner_and_native_incarnation_not_profile_or_session() {
        let original = host_identity(&owner()).unwrap();
        let mut changed = owner();
        changed.filesystem_profile = "another-current-profile";
        assert_eq!(host_identity(&changed).unwrap(), original);
        changed.effective_uid += 1;
        assert_ne!(host_identity(&changed).unwrap(), original);
        let mut changed = owner();
        changed.directory = NativeObjectKey::Posix {
            device: 1,
            inode: 2,
            birthtime_ns: Some(4),
        };
        assert_ne!(host_identity(&changed).unwrap(), original);
        changed.directory = NativeObjectKey::Posix {
            device: 1,
            inode: 2,
            birthtime_ns: None,
        };
        assert!(host_identity(&changed).is_err());
    }
}
