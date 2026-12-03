//! Explicit project catalog creation under the selected original mapping. This
//! creates only local migration metadata, never a migration target database.
use super::files::{InitialFilesAdmissionFailure, authorize};
use super::{
    InitializationJournal, InitializationReservationObservation, reservation::restore_mapping,
};
use crate::{bridge, catalog};
/// Stable original creator address, without a creation or current-scope grant.
pub fn creation_operation(parent: &migra_core::OperationId) -> migra_core::OperationId {
    bridge::child(parent, "initial-project-catalog")
}
use migra_app::{
    execution::AuthorizationPort, foundation::UseCaseContext, management::InitMapping,
};
use migra_catalog::{Absent, CatalogCreateRequest, CatalogOpen, CatalogOpenRequest, CatalogView};
use migra_contracts::{
    OpaqueId,
    storage::{CatalogCommitOutcome, CatalogLocation, CatalogProfile, CatalogViewKind},
};
use migra_core::{OperationId, ProjectId};

/// Host setup has already registered/admitted the location and selected its
/// exact engine/schema/filesystem profile. Repository paths do not register it.
pub struct InitialCatalogRegistration {
    pub project_id: ProjectId,
    pub location: CatalogLocation,
    pub profile: CatalogProfile,
}
pub struct InitialCatalogPublication<V> {
    pub operation_id: OperationId,
    pub location: CatalogLocation,
    pub profile: CatalogProfile,
    pub original: CatalogCommitOutcome<V>,
}
pub struct InitialCatalog<'a, C, V, E> {
    pub journal: &'a InitializationJournal<V, E>,
    pub catalog: &'a C,
    pub authorization: &'a dyn AuthorizationPort,
    pub registration: &'a InitialCatalogRegistration,
}
fn same_mapping(a: &InitMapping, b: &InitMapping) -> bool {
    a.request_id == b.request_id
        && a.intent_digest == b.intent_digest
        && a.operation_id == b.operation_id
        && a.project_id == b.project_id
        && a.source_root == b.source_root
        && a.host_authority == b.host_authority
        && a.template_profile == b.template_profile
        && a.revision == b.revision
}
impl<C: CatalogOpen, V: CatalogView + Send, E: crate::diagnostics::StoreDiagnostics>
    InitialCatalog<'_, C, V, E>
{
    pub async fn create(
        &self,
        context: &UseCaseContext,
        mapping: &InitMapping,
    ) -> Result<InitialCatalogPublication<C::View>, InitialFilesAdmissionFailure> {
        use InitialFilesAdmissionFailure as F;
        if mapping.project_id != self.registration.project_id {
            return Err(F::InvalidInput);
        }
        authorize(context, self.authorization, self.journal.scope()).await?;
        let observed = self.journal.observe(&context.call).map_err(F::Port)?;
        match observed {
            InitializationReservationObservation::Reserved {
                ref original,
                ref revision,
            } => {
                let actual = restore_mapping(original, revision).map_err(F::Protocol)?;
                if !same_mapping(&actual, mapping) {
                    return Err(F::MappingChanged(Box::new(observed)));
                }
            }
            original => return Err(F::MappingChanged(Box::new(original))),
        }
        authorize(context, self.authorization, self.journal.scope()).await?;
        let operation_id = creation_operation(&mapping.operation_id);
        let original = self.catalog.create_new(CatalogCreateRequest {
            open: CatalogOpenRequest {
                location: self.registration.location.clone(),
                view: CatalogViewKind::Project {
                    project_id: OpaqueId(mapping.project_id.as_str().into()),
                },
                profile: self.registration.profile.clone(),
                ctx: catalog::context(operation_id.clone(), &context.call),
            },
            operation_id: operation_id.clone(),
            expected: Absent,
        });
        // Keep the original native handle/outcome. Opening/upgrading an unrelated
        // existing catalog, retrying, closing it or publishing a receipt is not
        // a fallback for an uncertain/rejected creation.
        Ok(InitialCatalogPublication {
            operation_id,
            location: self.registration.location.clone(),
            profile: self.registration.profile.clone(),
            original,
        })
    }
}
