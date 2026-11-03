//! Invocation-owned diagnostic publication. Preserve typed native causes and
//! actual request facts; a provider must not invent public context or evidence.
use crate::errors::ObjectValidationError;
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::storage::{CatalogError, ResourceSubject};
use migra_core::{OperationId, Phase};
use migra_platform::PlatformError;

pub enum StoreFailureSource {
    Native(PlatformError),
    Catalog(CatalogError),
    Validation(ObjectValidationError),
}
#[derive(Clone, Copy)]
pub enum StoreDiagnosticScope {
    DescriptorAdmission,
    UploadInput,
    FixedBytes,
    Publication,
    Catalog,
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
    fn issue(&self, request: StoreDiagnosticRequest) -> PortError;
}
