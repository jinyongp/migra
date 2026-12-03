//! Initial named references use the actual project writer and runtime retention
//! fence. All original source/catalog outcomes survive later failures.
use super::*;
use super::{
    adoption::InitialReceiptProtection,
    assets::{InitialAssetBatch, operation},
    project::{LocalSourceMaterialization, PreparedLocalProject},
    protection::{InitialLockFailure, InitialLockProtection},
    reservation::ReservedLocalInitialization,
};
use migra_app::{
    foundation::MutationOutcome,
    management::InitMapping,
    storage::{ProjectRecordBatch, ProjectRecordWrite},
};
use migra_authoring::initialization::PreparedInitialProject;
use migra_contracts::{
    self as w,
    commands::{CodecError, CodecLimits, ContractId},
    initialization_journal as rules,
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::*,
};
use migra_store::{
    catalog::CatalogSession,
    diagnostics::StoreDiagnostics,
    initialization::{
        InitializationReservationObservation, adoption::InitialAdoptionOutcome,
        files::InitialFilesPublication, project_catalog::InitialCatalogPublication,
        reservation::restore_mapping, result::InitialResultBinding,
    },
    native_catalog::NativeStoreCoordinator,
    projects::ProjectRecords,
};

pub enum InitialReferenceFailure {
    Host(InitializationHostFailure),
    Protection(InitialLockFailure),
    Port(PortError),
    Boundary(codec::JsonBoundaryError),
    Codec(CodecError),
    Scalar(codec::CodecFailure),
    Catalog(CatalogError),
    SelectionMismatch,
    CatalogNotConfirmed,
}
pub struct InitialReferenceStopped {
    pub source: LocalSourceMaterialization,
    pub original: InitialReferenceFailure,
}
pub struct InitialReferenceReport<E> {
    pub mapping: InitMapping,
    pub source: PreparedInitialProject,
    pub source_publication: InitialFilesPublication,
    pub catalog_creation: InitialCatalogPublication<()>,
    pub project: Arc<NativeStoreCoordinator<E>>,
    pub operation_id: OperationId,
    pub original: Option<MutationOutcome<ProjectBatchResult>>,
    pub failure: Option<InitialReferenceFailure>,
}
impl<S, P> LocalInitializationHost<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
{
    pub async fn commit_initial_references<E: StoreDiagnostics + 'static>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        source: LocalSourceMaterialization,
        batch: &InitialAssetBatch,
        binding: &InitialResultBinding,
        adoption: &InitialAdoptionOutcome,
        lock: &InitialLockProtection,
        receipt: &InitialReceiptProtection,
    ) -> Result<InitialReferenceReport<E>, Box<InitialReferenceStopped>> {
        use InitialReferenceFailure as F;
        let prepared = async {
            let context = self.authorize().await.map_err(F::Host)?;
            self.check_initial_lock(reserved, lock)
                .await
                .map_err(F::Protection)?;
            self.check_initial_lock(reserved, &receipt.inner)
                .await
                .map_err(F::Protection)?;
            let selected = binding.selected().ok_or(F::SelectionMismatch)?;
            let adopted = adoption.selected().ok_or(F::SelectionMismatch)?;
            if !batch.matches(source.project.mapping())
                || adopted.receipt != *selected.artifact()
                || adopted.lock_pin.0 != lock.id.as_str()
                || adopted.receipt_pin.0 != receipt.inner.id.as_str()
                || adopted.owner != lock.owner
                || adopted.owner != receipt.inner.owner
            {
                return Err(F::SelectionMismatch);
            }
            let original = reserved.journal().observe(&context.call).map_err(F::Port)?;
            let InitializationReservationObservation::Reserved { original, revision } = original
            else {
                return Err(F::SelectionMismatch);
            };
            if restore_mapping(&original, &revision).map_err(F::Scalar)?
                != *source.project.mapping()
            {
                return Err(F::SelectionMismatch);
            }
            let registry = BuiltinRegistry::load(|cause: codec::CodecFailure| CodecError {
                code: cause.code,
                diagnostics: vec![],
            })
            .map_err(F::Boundary)?;
            let protocol = ProtocolCodec::new(&registry);
            let operation = operation(
                &source.project.mapping().operation_id,
                selected.artifact(),
                "project-references",
            )
            .map_err(F::Scalar)?;
            let mut writes = Vec::new();
            for (name, reference, bytes) in [
                (
                    rules::LOCK_REFERENCE,
                    batch.lock(),
                    batch.bytes(batch.lock()).ok_or(F::SelectionMismatch)?,
                ),
                (
                    rules::CATALOG_REFERENCE,
                    batch.catalog(),
                    batch.bytes(batch.catalog()).ok_or(F::SelectionMismatch)?,
                ),
                (
                    rules::CREATION_REFERENCE,
                    selected.artifact(),
                    selected.bytes(),
                ),
            ] {
                let schema = registry
                    .contract(&ContractId {
                        kind: reference.kind.clone(),
                        revision: reference.format_revision,
                    })
                    .map_err(|cause| F::Scalar(cause.into()))?;
                let refs = protocol
                    .artifact_references(
                        reference,
                        bytes,
                        CodecLimits {
                            max_bytes: w::UInt64Decimal("1048576".into()),
                            max_depth: 64,
                            max_items: w::UInt64Decimal("65536".into()),
                        },
                    )
                    .map_err(F::Codec)?;
                writes.push(ProjectRecordWrite {
                    operation_id: operation.clone(),
                    project_id: source.project.mapping().project_id.clone(),
                    key: ProjectRecordKey::ArtifactNamedRef { name: name.into() },
                    schema: raw_core::schema(schema).map_err(F::Scalar)?,
                    payload: raw_core::artifact(reference).map_err(F::Scalar)?,
                    references: refs,
                    expected: migra_core::ExpectedRevision::Absent,
                    runtime_pin_ids: vec![lock.id.clone(), receipt.inner.id.clone()],
                    ctx: context.call.clone(),
                });
            }
            Ok((context, operation, writes))
        }
        .await;
        let (context, operation_id, writes) = match prepared {
            Ok(value) => value,
            Err(original) => return Err(Box::new(InitialReferenceStopped { source, original })),
        };
        let LocalSourceMaterialization {
            project,
            original: source_publication,
        } = source;
        let (mapping, source, bound, catalog) = project.into_parts();
        let InitialCatalogPublication {
            operation_id: creation_operation,
            location,
            profile,
            original,
        } = catalog;
        let (view, creation) = match original {
            CatalogCommitOutcome::Committed { value, revision } => (
                value,
                CatalogCommitOutcome::Committed {
                    value: (),
                    revision,
                },
            ),
            CatalogCommitOutcome::Unchanged { value, revision } => (
                value,
                CatalogCommitOutcome::Unchanged {
                    value: (),
                    revision,
                },
            ),
            original => {
                return Err(Box::new(InitialReferenceStopped {
                    source: LocalSourceMaterialization {
                        project: PreparedLocalProject::from_parts(
                            mapping,
                            source,
                            bound,
                            InitialCatalogPublication {
                                operation_id: creation_operation,
                                location,
                                profile,
                                original,
                            },
                        ),
                        original: source_publication,
                    },
                    original: F::CatalogNotConfirmed,
                }));
            }
        };
        let session = Arc::new(CatalogSession::new(
            view,
            CatalogViewKind::Project {
                project_id: OpaqueId(mapping.project_id.as_str().into()),
            },
        ));
        let project = Arc::new(reserved.coordinator().for_catalog(session));
        let mut report = InitialReferenceReport {
            mapping,
            source,
            source_publication,
            catalog_creation: InitialCatalogPublication {
                operation_id: creation_operation,
                location,
                profile,
                original: creation,
            },
            project: project.clone(),
            operation_id: operation_id.clone(),
            original: None,
            failure: None,
        };
        let records = match ProjectRecords::new(
            project,
            reserved.coordinator().clone(),
            report.mapping.project_id.clone(),
        ) {
            Ok(records) => records,
            Err(original) => {
                report.failure = Some(F::Catalog(original));
                return Ok(report);
            }
        };
        report.original = Some(records.compare_batch(ProjectRecordBatch {
            expected_generation: None,
            operation_id,
            project_id: report.mapping.project_id.clone(),
            writes,
            read_conditions: vec![],
            ctx: context.call,
        }));
        Ok(report)
    }
}
