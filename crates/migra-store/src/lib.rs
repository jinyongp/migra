//! Storage composition and providers. Native bytes do not become authoritative
//! artifacts until their catalog/pin transaction is confirmed.
#![forbid(unsafe_code)]

#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows),
    feature = "sqlite"
))]
pub mod native_catalog;

pub mod admission;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod artifacts;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod blobs;
mod borrows;
mod bridge;
pub mod catalog;
pub mod closure;
pub mod coordinator;
pub mod diagnostics;
pub mod errors;
pub mod initialization;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod management;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod objects;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod outputs;
pub mod pins;
pub mod projects;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod prune;
pub mod retention;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod snapshots;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod source_writes;

use migra_app::foundation::{CallContext, PortError, PortFuture};
use migra_app::storage::{
    ArchivePort, ArtifactStorePort, ExplicitOutputPort, ProjectStorePort, PrunePort,
    RuntimePinPort, SourceRootId, SourceSnapshotPort, SourceWritePort,
};
use migra_contracts::storage::{CatalogLocation, CatalogProfile};
use migra_core::{ArtifactRef, ProjectId};

/// Implementors must provide every app-owned storage capability. No blanket
/// implementation asserts that a backend satisfies native conformance.
pub trait StorePorts:
    SourceSnapshotPort
    + SourceWritePort
    + ExplicitOutputPort
    + ArtifactStorePort
    + ProjectStorePort
    + ArchivePort
    + RuntimePinPort
    + PrunePort
{
}

pub struct StoreOpenRequest {
    pub project_id: ProjectId,
    pub project_catalog: CatalogLocation,
    pub runtime_catalog: CatalogLocation,
    pub project_profile: CatalogProfile,
    pub runtime_profile: CatalogProfile,
    pub source_root: Option<SourceRootId>,
    pub authority: ArtifactRef,
    pub mode: StoreOpenMode,
    pub ctx: CallContext,
}

pub enum StoreOpenMode {
    ExistingReadOnly,
    ExistingReadWrite,
}

/// Opens existing, compatible state. Initial project creation belongs to the
/// explicit app ProjectInitPort; opening never creates or upgrades a catalog.
pub trait StoreProviderFactory: Send + Sync {
    type Provider: StorePorts;
    fn open_existing(
        &self,
        request: StoreOpenRequest,
    ) -> PortFuture<'_, Result<Self::Provider, PortError>>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderConformanceStatus {
    NotRun,
    Failed,
    VerifiedExactProfile,
}

pub struct StorageProviderEvidence {
    pub project_profile: CatalogProfile,
    pub runtime_profile: CatalogProfile,
    pub native_fs_profile: ArtifactRef,
    pub conformance: ProviderConformanceStatus,
    pub evidence: Vec<ArtifactRef>,
}

/// Required composition boundary; declarations do not instantiate these owners.
pub trait StoreComposition {
    type Catalog: migra_catalog::CatalogOpen;
    type Platform: migra_platform::PlatformTypes;
    type Factory: StoreProviderFactory;
}
