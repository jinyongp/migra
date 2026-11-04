//! Prepare/publish the original receipt after native source completion. Final
//! project adoption/completion remains a separate current protected operation.
use super::*;
use super::{
    assets::{InitialAssetBatch, confirmed_publication, operation},
    project::LocalSourceMaterialization,
    reservation::ReservedLocalInitialization,
};
use migra_app::{
    management::publication::{RecordPublicationOutcome, RecordPublicationPlan},
    storage::ArtifactStorePort,
};
use migra_contracts::{
    self as w,
    commands::{ArtifactDocument, CodecError, CodecLimits},
    project_creation::ProjectCreationCodec,
    registry::BuiltinRegistry,
    storage::*,
};
use migra_store::{
    diagnostics::StoreDiagnostics,
    initialization::{
        result::{InitialResultBinding, InitialResultFailure, InitialResultObservation},
        sources::InitialSourcesObservation,
    },
};

pub enum InitialReceiptFailure {
    Host(InitializationHostFailure),
    Port(PortError),
    Result(InitialResultFailure),
    Boundary(codec::JsonBoundaryError),
    Codec(CodecError),
    Scalar(codec::CodecFailure),
    Clock(migra_host::clock::ClockFailure),
    SelectionMismatch,
    SourcesUnconfirmed(Box<InitialSourcesObservation>),
    ResultNotSelected,
}
pub struct InitialReceiptPublication {
    pub artifact: w::ArtifactRef,
    pub closure: StoredClosure,
    pub original: RecordPublicationOutcome,
}
impl InitialReceiptPublication {
    pub fn is_confirmed(&self) -> bool {
        confirmed_publication(&self.original, &self.artifact, &self.closure)
    }
}
impl<S, P> LocalInitializationHost<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
{
    pub async fn prepare_receipt<E: StoreDiagnostics>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        source: &LocalSourceMaterialization,
        batch: &InitialAssetBatch,
    ) -> Result<InitialResultBinding, InitialReceiptFailure> {
        use InitialReceiptFailure as F;
        let context = self.authorize().await.map_err(F::Host)?;
        if !batch.matches(source.project.mapping())
            || source.project.mapping().source_root != *self.roots.source_id()
        {
            return Err(F::SelectionMismatch);
        }
        // Restore the first timestamp before considering a fresh clock read.
        let timestamp = match reserved
            .journal()
            .observe_result(&context.call)
            .map_err(F::Result)?
        {
            InitialResultObservation::Bound { original, .. } => {
                let ArtifactDocument::ProjectCreation(value) = original.document() else {
                    return Err(F::SelectionMismatch);
                };
                Some(value.completed_at.clone())
            }
            InitialResultObservation::NotRecorded { .. } => None,
            original => return Ok(InitialResultBinding::Original(original)),
        };
        let observed = reserved
            .journal()
            .observe_sources(&context.call)
            .map_err(F::Port)?;
        let InitialSourcesObservation::Observed(ref original) = observed else {
            return Err(F::SourcesUnconfirmed(Box::new(observed)));
        };
        let Some(files) = original.completed_files() else {
            return Err(F::SourcesUnconfirmed(Box::new(observed)));
        };
        if original.recipe().reservation.operation_id.0
            != source.project.mapping().operation_id.as_str()
            || original.recipe().files != batch.files()
        {
            return Err(F::SelectionMismatch);
        }
        let completed_at = match timestamp {
            Some(timestamp) => timestamp,
            None => w::foundation::Timestamp(
                migra_host::clock::observe()
                    .map_err(F::Clock)?
                    .utc
                    .as_str()
                    .into(),
            ),
        };
        let receipt = ProjectCreationReceipt {
            kind: ProjectCreationReceiptKind::ProjectCreation,
            format_version: 1,
            reservation: original.recipe().reservation.clone(),
            reservation_revision: original.recipe().reservation_revision.clone(),
            bound_meaning_digest: original.recipe().bound_meaning_digest.clone(),
            catalog: batch.catalog().clone(),
            lock: batch.lock().clone(),
            files,
            execution_eligible: source.project.source().execution_eligible(),
            missing_pins: source
                .project
                .source()
                .missing_pins()
                .iter()
                .map(|name| name.as_str().into())
                .collect(),
            completed_at,
        };
        let registry = BuiltinRegistry::load(|cause: codec::CodecFailure| CodecError {
            code: cause.code,
            diagnostics: vec![],
        })
        .map_err(F::Boundary)?;
        let frozen = ProjectCreationCodec::new(&registry)
            .receipt(
                &receipt,
                CodecLimits {
                    max_bytes: w::UInt64Decimal("1048576".into()),
                    max_depth: 64,
                    max_items: w::UInt64Decimal("65536".into()),
                },
            )
            .map_err(F::Codec)?;
        reserved
            .journal()
            .bind_result(&context, &self.authorization, frozen)
            .await
            .map_err(F::Result)
    }
    pub async fn publish_receipt(
        &self,
        binding: &InitialResultBinding,
        batch: &InitialAssetBatch,
        artifacts: &dyn ArtifactStorePort,
    ) -> Result<InitialReceiptPublication, InitialReceiptFailure> {
        use InitialReceiptFailure as F;
        let context = self.authorize().await.map_err(F::Host)?;
        let frozen = binding.selected().ok_or(F::ResultNotSelected)?;
        let ArtifactDocument::ProjectCreation(receipt) = frozen.document() else {
            return Err(F::SelectionMismatch);
        };
        let revision = raw_core::revision(&receipt.reservation_revision).map_err(F::Scalar)?;
        let mapping = migra_store::initialization::reservation::restore_mapping(
            &receipt.reservation,
            &revision,
        )
        .map_err(F::Scalar)?;
        let parent = mapping.operation_id.clone();
        if !batch.matches(&mapping)
            || receipt.catalog != *batch.catalog()
            || receipt.lock != *batch.lock()
            || receipt.reservation.source_root.0 != self.roots.source_id().as_str()
        {
            return Err(F::SelectionMismatch);
        }
        if receipt.files.len() != batch.files().len()
            || receipt
                .files
                .iter()
                .zip(batch.files())
                .any(|(original, expected)| {
                    original.path != expected.path || original.blob != expected.content
                })
        {
            return Err(F::SelectionMismatch);
        }
        let mut blobs = batch.backing_blobs().to_vec();
        for blob in receipt
            .files
            .iter()
            .map(|file| file.blob.clone())
            .chain(std::iter::once(w::BlobRef {
                digest: codec::sha256(frozen.bytes()),
                byte_length: frozen.artifact().byte_length.clone(),
            }))
        {
            if !blobs.contains(&blob) {
                blobs.push(blob);
            }
        }
        let closure = w::storage_codec::seal_stored_closure(StoredClosure {
            root: frozen.artifact().clone(),
            artifacts: batch.artifacts().cloned().collect(),
            blobs,
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: codec::sha256(b""),
        })
        .map_err(F::Boundary)?;
        let original = RecordPublicationPlan {
            upload_operation: operation(&parent, frozen.artifact(), "creation-upload")
                .map_err(F::Scalar)?,
            publication_operation: operation(&parent, frozen.artifact(), "creation-publication")
                .map_err(F::Scalar)?,
            record: frozen,
            closure: closure.clone(),
        }
        .execute(artifacts, &context.call)
        .await;
        Ok(InitialReceiptPublication {
            artifact: frozen.artifact().clone(),
            closure,
            original,
        })
    }
}
