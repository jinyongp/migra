//! Invocation-owned diagnostic publication. Preserve typed native causes and
//! actual request facts; a provider must not invent public context or evidence.
use crate::errors::ObjectValidationError;
use crate::errors::SourceValidationError;
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::storage::{CatalogError, ResourceSubject};
use migra_core::{OperationId, Phase};
use migra_platform::PlatformError;

mod publisher;
pub use publisher::{
    PublishedStoreDiagnostics, StoreDiagnosticOrigin, StorePublicationFailure,
    StorePublicationReason, UnpublishedStoreDiagnostics,
};

pub enum StoreFailureSource {
    Native(PlatformError),
    Catalog(CatalogError),
    Validation(ObjectValidationError),
    SourceValidation(SourceValidationError),
}
#[derive(Clone, Copy)]
pub enum StoreDiagnosticScope {
    DescriptorAdmission,
    UploadInput,
    FixedBytes,
    Publication,
    Catalog,
    SnapshotCapture,
    SnapshotRead,
    ExplicitOutput,
    SourceWrite,
}
pub struct StoreDiagnosticRequest {
    pub source: StoreFailureSource,
    pub scope: StoreDiagnosticScope,
    pub phase: Phase,
    pub operation_id: Option<OperationId>,
    pub subject: Option<ResourceSubject>,
    pub call: CallContext,
}
pub trait StoreDiagnostics: Send + Sync {
    /// Invocation-owned publication is synchronous and must not call back into
    /// storage, catalogs, targets or filesystem providers to fill missing facts.
    fn issue(&self, request: StoreDiagnosticRequest) -> PortError;
    /// Return the complete already-published wire diagnostic for this exact
    /// invocation/error. Generic core diagnostics cannot reconstruct omitted
    /// public context or grant permission to invent it during persistence.
    fn export(
        &self,
        error: &PortError,
        call: &CallContext,
    ) -> Result<migra_contracts::foundation::PortErrorDto, PortError>;
}
