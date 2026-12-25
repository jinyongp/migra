//! Exact initial fixed assets and catalog descriptor publication. Completed
//! publication receipts do not substitute for current retention/adoption.
use super::*;
use super::{project::PreparedLocalProject, reservation::ReservedLocalInitialization};
use migra_app::{
    foundation::MutationOutcome,
    management::publication::{RecordPublicationOutcome, RecordPublicationPlan},
    storage::{ArtifactStorePort, StoreOperationObservation},
};
use migra_authoring::initialization::BuiltinProjectTemplate;
use migra_contracts::{
    self as w,
    commands::{CodecError, CodecLimits},
    project_creation::ProjectCreationCodec,
    protocol::{FrozenProtocolArtifact, ProtocolCodec},
    registry::BuiltinRegistry,
    storage::*,
};
use migra_store::{
    diagnostics::StoreDiagnostics,
    initialization::{
        InitializationFileRecipeObservation, InitializationReservationObservation,
        reservation::restore_mapping,
    },
};

pub enum InitialAssetFailure {
    Host(InitializationHostFailure),
    Port(PortError),
    Codec(CodecError),
    Boundary(codec::JsonBoundaryError),
    Scalar(codec::CodecFailure),
    Semantic(w::semantic_json::SemanticBridgeError),
    ReservationUnconfirmed(Box<InitializationReservationObservation>),
    RecipeUnconfirmed(Box<InitializationFileRecipeObservation>),
    SelectionMismatch,
    BudgetExceeded,
    PinnedBytesUnavailable { reference: migra_core::ArtifactRef },
    CatalogProfileUnavailable { selected: Box<CatalogProfile> },
}
pub enum InitialArtifactStoreFailure {
    ForeignReservation,
    Catalog(CatalogError),
}
struct Asset {
    record: FrozenProtocolArtifact,
    closure: StoredClosure,
    upload: OperationId,
    publication: OperationId,
    expected: migra_core::ExpectedRevision,
}
pub struct InitialAssetBatch {
    operation_id: OperationId,
    source_root: migra_core::SourceRootId,
    assets: Vec<Asset>,
    catalog: w::ArtifactRef,
    lock: w::ArtifactRef,
    files: Vec<SourceFileWrite>,
}
impl InitialAssetBatch {
    pub(super) fn bytes(&self, reference: &w::ArtifactRef) -> Option<&[u8]> {
        self.assets
            .iter()
            .find(|asset| asset.record.artifact() == reference)
            .map(|asset| asset.record.bytes())
    }
    pub(super) fn matches(&self, mapping: &migra_app::management::InitMapping) -> bool {
        self.operation_id == mapping.operation_id && self.source_root == mapping.source_root
    }
    pub(super) fn backing_blobs(&self) -> &[w::BlobRef] {
        self.assets
            .last()
            .map_or(&[], |asset| asset.closure.blobs.as_slice())
    }
    pub fn catalog(&self) -> &w::ArtifactRef {
        &self.catalog
    }
    pub fn lock(&self) -> &w::ArtifactRef {
        &self.lock
    }
    pub fn files(&self) -> &[SourceFileWrite] {
        &self.files
    }
    pub fn artifacts(&self) -> impl Iterator<Item = &w::ArtifactRef> {
        self.assets.iter().map(|asset| asset.record.artifact())
    }
}
pub struct InitialAssetStep {
    pub artifact: w::ArtifactRef,
    pub original: RecordPublicationOutcome,
}
pub enum InitialAssetStop {
    SelectionMismatch,
    Authorization(InitializationHostFailure),
    Publication,
}
pub struct InitialAssetReport {
    pub steps: Vec<InitialAssetStep>,
    pub stop: Option<InitialAssetStop>,
}
fn budget(call: &CallContext, key: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == key)
        .map_or(0, |(_, limit)| *limit)
}
pub(super) fn operation(
    parent: &OperationId,
    artifact: &w::ArtifactRef,
    phase: &str,
) -> Result<OperationId, codec::CodecFailure> {
    let id = w::initialization_journal::publication_operation(
        &OpaqueId(parent.as_str().into()),
        artifact,
        phase,
    )
    .map_err(|cause| codec::CodecFailure::from(cause.code))?;
    raw_core::identity(&id)
}
pub(super) fn confirmed_publication(
    outcome: &RecordPublicationOutcome,
    artifact: &w::ArtifactRef,
    closure: &StoredClosure,
) -> bool {
    let matches = |publication: &ArtifactPublication, revision: &migra_core::Revision| {
        publication.artifact == *artifact
            && publication.closure == *closure
            && publication.catalog_revision.0 == revision.as_str()
    };
    match outcome {
        RecordPublicationOutcome::Original(StoreOperationObservation::Committed {
            result: StoreOperationResult::ArtifactPublished { publication },
            revision,
        }) => matches(publication, revision),
        RecordPublicationOutcome::ArtifactSubmitted {
            original:
                MutationOutcome::Committed { value, revision }
                | MutationOutcome::Unchanged { value, revision },
            ..
        } => matches(value, revision),
        _ => false,
    }
}
fn confirmed(outcome: &RecordPublicationOutcome, asset: &Asset) -> bool {
    confirmed_publication(outcome, asset.record.artifact(), &asset.closure)
}
impl<S, P> LocalInitializationHost<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
{
    /// No IO or grant occurs while composing these actual storage ports.
    pub fn artifact_store<E, A>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        objects: Arc<migra_store::objects::ObjectBytes<E>>,
        admission: A,
    ) -> Result<Arc<dyn ArtifactStorePort>, InitialArtifactStoreFailure>
    where
        E: StoreDiagnostics + 'static,
        A: migra_store::admission::ArtifactAdmission + 'static,
    {
        if reserved.journal().scope() != &scope(&self.roots) {
            return Err(InitialArtifactStoreFailure::ForeignReservation);
        }
        let blobs = migra_store::blobs::LocalBlobs::new(reserved.coordinator().clone(), objects)
            .map_err(InitialArtifactStoreFailure::Catalog)?;
        Ok(Arc::new(migra_store::artifacts::LocalArtifacts::new(
            Arc::new(blobs),
            admission,
        )))
    }

    pub async fn prepare_assets<E: StoreDiagnostics>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        project: &PreparedLocalProject,
        template: &BuiltinProjectTemplate,
    ) -> Result<InitialAssetBatch, InitialAssetFailure> {
        use InitialAssetFailure as F;
        let context = self.authorize().await.map_err(F::Host)?;
        if project.mapping().source_root != *self.roots.source_id() {
            return Err(F::SelectionMismatch);
        }
        if project.mapping().template_profile != *template.profile() {
            return Err(F::PinnedBytesUnavailable {
                reference: project.mapping().template_profile.clone(),
            });
        }
        if project.mapping().host_authority != context.actor.policy {
            return Err(F::PinnedBytesUnavailable {
                reference: project.mapping().host_authority.clone(),
            });
        }
        if project.catalog().profile != *self.builtin_profile.profile() {
            return Err(F::CatalogProfileUnavailable {
                selected: Box::new(project.catalog().profile.clone()),
            });
        }
        let (original, original_revision) =
            match reserved.journal().observe(&context.call).map_err(F::Port)? {
                InitializationReservationObservation::Reserved { original, revision } => {
                    (original, revision)
                }
                original => return Err(F::ReservationUnconfirmed(Box::new(original))),
            };
        if restore_mapping(&original, &original_revision).map_err(F::Scalar)? != *project.mapping()
        {
            return Err(F::SelectionMismatch);
        }
        let files: Vec<_> = project
            .source()
            .files()
            .iter()
            .map(|file| SourceFileWrite {
                path: file.path.clone(),
                content: w::BlobRef {
                    digest: codec::sha256(&file.bytes),
                    byte_length: w::UInt64Decimal(file.bytes.len().to_string()),
                },
                expected: ExpectedRevision::Absent {},
            })
            .collect();
        match reserved
            .journal()
            .observe_files(&context.call)
            .map_err(F::Port)?
        {
            InitializationFileRecipeObservation::NotRecorded { .. } => {}
            InitializationFileRecipeObservation::Bound {
                original: recipe, ..
            } if recipe.reservation == *original
                && recipe.reservation_revision.0 == original_revision.as_str()
                && recipe.files == files => {}
            original => return Err(F::RecipeUnconfirmed(Box::new(original))),
        }
        let revision = match &project.catalog().original {
            CatalogCommitOutcome::Committed { revision, .. }
            | CatalogCommitOutcome::Unchanged { revision, .. } => revision.clone(),
            _ => return Err(F::SelectionMismatch),
        };
        let registry = BuiltinRegistry::load(|failure: codec::CodecFailure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .map_err(F::Boundary)?;
        let protocol = ProtocolCodec::new(&registry);
        let limits = CodecLimits {
            max_bytes: w::UInt64Decimal(
                budget(&context.call, "store.artifact_bytes")
                    .min(1_048_576)
                    .to_string(),
            ),
            max_depth: budget(&context.call, "store.document_depth").min(64) as u32,
            max_items: w::UInt64Decimal(
                budget(&context.call, "store.document_items")
                    .min(65_536)
                    .to_string(),
            ),
        };
        let mut records: Vec<FrozenProtocolArtifact> = Vec::new();
        let mut add =
            |reference: &w::ArtifactRef, bytes: &[u8]| -> Result<(), InitialAssetFailure> {
                let frozen = protocol
                    .freeze_artifact(reference, bytes, limits.clone())
                    .map_err(F::Codec)?;
                if let Some(original) = records
                    .iter()
                    .find(|original| original.artifact() == reference)
                {
                    if original.bytes() != bytes {
                        return Err(F::SelectionMismatch);
                    }
                    return Ok(());
                }
                if records.len() >= 64 {
                    return Err(F::BudgetExceeded);
                }
                records.push(frozen);
                Ok(())
            };
        for asset in template.fixed_bytes() {
            let reference =
                w::semantic_json::artifact_ref(&asset.reference).map_err(F::Semantic)?;
            add(&reference, &asset.bytes)?;
        }
        for asset in self.builtin_profile.assets() {
            add(asset.reference(), asset.bytes())?;
        }
        let authority =
            w::semantic_json::artifact_ref(&context.actor.policy).map_err(F::Semantic)?;
        add(&authority, self.source.policy_bytes())?;
        let lock = w::semantic_json::artifact_ref(project.source().lock_artifact())
            .map_err(F::Semantic)?;
        let lock_file = project
            .source()
            .files()
            .iter()
            .find(|file| {
                file.path
                    .segments
                    .iter()
                    .map(String::as_str)
                    .eq(["migra.lock.json"])
            })
            .ok_or(F::SelectionMismatch)?;
        add(&lock, &lock_file.bytes)?;
        let catalog = ProjectCreationCodec::new(&registry)
            .catalog(
                &ProjectCatalogDescriptor {
                    kind: ProjectCatalogDescriptorKind::ProjectCatalog,
                    format_version: 1,
                    project_id: OpaqueId(project.mapping().project_id.as_str().into()),
                    host_id: OpaqueId(self.roots.host_id().as_str().into()),
                    host_authority: authority,
                    location: project.catalog().location.clone(),
                    profile: project.catalog().profile.clone(),
                    schemas: self.builtin_profile.schemas().clone(),
                    creation_operation_id: OpaqueId(project.catalog().operation_id.as_str().into()),
                    creation_revision: revision,
                },
                limits.clone(),
            )
            .map_err(F::Codec)?;
        add(catalog.artifact(), catalog.bytes())?;
        let mut total = 0u64;
        let mut chunks = 0u64;
        for record in &records {
            total = total
                .checked_add((record.bytes().len() as u64).saturating_mul(2))
                .ok_or(F::BudgetExceeded)?;
            chunks = chunks
                .checked_add(record.bytes().len().div_ceil(65_536) as u64)
                .ok_or(F::BudgetExceeded)?;
        }
        if total > budget(&context.call, "store.write_bytes")
            || chunks > budget(&context.call, "store.chunks")
        {
            return Err(F::BudgetExceeded);
        }
        let mut assets = Vec::new();
        let mut artifacts = Vec::new();
        let mut blobs = Vec::new();
        for record in records {
            let blob = w::BlobRef {
                digest: codec::sha256(record.bytes()),
                byte_length: record.artifact().byte_length.clone(),
            };
            if !blobs.contains(&blob) {
                blobs.push(blob);
            }
            let closure = w::storage_codec::seal_stored_closure(StoredClosure {
                root: record.artifact().clone(),
                artifacts: artifacts.clone(),
                blobs: blobs.clone(),
                runtimes: vec![],
                protected_dependencies: vec![],
                digest: codec::sha256(b""),
            })
            .map_err(F::Boundary)?;
            // Another version of Migra may have stored the same bytes after
            // other assets. The receipt retains every asset by itself.
            let closure = reserved
                .coordinator()
                .stored_closure_or(closure, &context.call)
                .map_err(F::Port)?;
            let upload = operation(&project.mapping().operation_id, record.artifact(), "upload")
                .map_err(F::Scalar)?;
            let publication = operation(
                &project.mapping().operation_id,
                record.artifact(),
                "publication",
            )
            .map_err(F::Scalar)?;
            artifacts.push(record.artifact().clone());
            let expected = reserved
                .coordinator()
                .artifact_publication_expected(&closure, &context.call)
                .map_err(F::Port)?;
            assets.push(Asset {
                record,
                closure,
                upload,
                publication,
                expected,
            });
        }
        Ok(InitialAssetBatch {
            operation_id: project.mapping().operation_id.clone(),
            source_root: self.roots.source_id().clone(),
            assets,
            catalog: catalog.artifact().clone(),
            lock,
            files,
        })
    }
    pub async fn publish_assets(
        &self,
        batch: &InitialAssetBatch,
        artifacts: &dyn ArtifactStorePort,
    ) -> InitialAssetReport {
        let mut report = InitialAssetReport {
            steps: vec![],
            stop: None,
        };
        if batch.source_root != *self.roots.source_id() {
            report.stop = Some(InitialAssetStop::SelectionMismatch);
            return report;
        }
        for asset in &batch.assets {
            let context = match self.authorize().await {
                Ok(context) => context,
                Err(error) => {
                    report.stop = Some(InitialAssetStop::Authorization(error));
                    return report;
                }
            };
            let original = RecordPublicationPlan {
                upload_operation: asset.upload.clone(),
                publication_operation: asset.publication.clone(),
                record: &asset.record,
                closure: asset.closure.clone(),
            }
            .execute_expected(artifacts, &context.call, asset.expected.clone())
            .await;
            let ready = confirmed(&original, asset);
            report.steps.push(InitialAssetStep {
                artifact: asset.record.artifact().clone(),
                original,
            });
            if !ready {
                report.stop = Some(InitialAssetStop::Publication);
                return report;
            }
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_core::{ScalarSemantics, StandardScalars};
    fn asset() -> Asset {
        let registry = BuiltinRegistry::load(|cause: codec::CodecFailure| CodecError {
            code: cause.code,
            diagnostics: vec![],
        })
        .unwrap();
        let document = codec::canonical_json(
            "migra/data/1/jcs-rfc8785-v1",
            &serde_json::json!({"fixed":"actual bytes"}),
        )
        .unwrap();
        let reference = w::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: document.digest,
            byte_length: w::UInt64Decimal(document.bytes.len().to_string()),
        };
        let record = ProtocolCodec::new(&registry)
            .freeze_artifact(
                &reference,
                &document.bytes,
                CodecLimits {
                    max_bytes: w::UInt64Decimal("1048576".into()),
                    max_depth: 64,
                    max_items: w::UInt64Decimal("65536".into()),
                },
            )
            .unwrap();
        let closure = w::storage_codec::seal_stored_closure(StoredClosure {
            root: reference,
            artifacts: vec![],
            blobs: vec![w::BlobRef {
                digest: codec::sha256(&document.bytes),
                byte_length: record.artifact().byte_length.clone(),
            }],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: codec::sha256(b""),
        })
        .unwrap();
        Asset {
            record,
            closure,
            upload: StandardScalars.identity("original-upload".into()).unwrap(),
            publication: StandardScalars
                .identity("original-publication".into())
                .unwrap(),
            expected: migra_core::ExpectedRevision::Absent,
        }
    }
    fn published(asset: &Asset) -> ArtifactPublication {
        ArtifactPublication {
            artifact: asset.record.artifact().clone(),
            catalog_revision: w::Revision("native-original".into()),
            closure: asset.closure.clone(),
            publication_pin: None,
        }
    }
    fn observed(publication: ArtifactPublication) -> RecordPublicationOutcome {
        RecordPublicationOutcome::Original(StoreOperationObservation::Committed {
            result: StoreOperationResult::ArtifactPublished { publication },
            revision: StandardScalars.revision("native-original".into()).unwrap(),
        })
    }
    #[test]
    fn only_exact_original_publication_and_revision_can_advance_the_batch() {
        let asset = asset();
        assert!(confirmed(&observed(published(&asset)), &asset));
        let mut wrong = published(&asset);
        wrong.catalog_revision = w::Revision("different".into());
        assert!(!confirmed(&observed(wrong), &asset));
        let mut wrong = published(&asset);
        wrong.artifact.digest = codec::sha256(b"different");
        assert!(!confirmed(&observed(wrong), &asset));
        let mut wrong = published(&asset);
        wrong.closure.blobs.clear();
        assert!(!confirmed(&observed(wrong), &asset));
        let uncertain = RecordPublicationOutcome::Original(StoreOperationObservation::Unknown {
            operation_id: asset.publication.clone(),
            evidence_refs: vec![],
            partial: Some(StoreOperationResult::ArtifactPublished {
                publication: published(&asset),
            }),
        });
        assert!(!confirmed(&uncertain, &asset));
    }
    #[test]
    fn original_asset_operations_bind_parent_full_reference_and_phase() {
        let asset = asset();
        let parent = StandardScalars.identity("original-init".into()).unwrap();
        let upload = operation(&parent, asset.record.artifact(), "upload").unwrap();
        assert_eq!(
            upload,
            operation(&parent, asset.record.artifact(), "upload").unwrap()
        );
        assert_ne!(
            upload,
            operation(&parent, asset.record.artifact(), "publication").unwrap()
        );
        assert_ne!(
            upload,
            operation(
                &StandardScalars.identity("another-init".into()).unwrap(),
                asset.record.artifact(),
                "upload"
            )
            .unwrap()
        );
        let mut other = asset.record.artifact().clone();
        other.kind = "migra.schema".into();
        assert_ne!(upload, operation(&parent, &other, "upload").unwrap());
    }
}
