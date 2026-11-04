//! Native project catalog claim precedes absent-only source publication. Every
//! later failure preserves the already submitted catalog and source outcomes.
use super::reservation::ReservedLocalInitialization;
use super::*;
use migra_app::{foundation::MutationOutcome, management::InitMapping};
use migra_authoring::initialization::{
    BuiltinProjectTemplate, InitialProjectFailure, PreparedInitialProject,
};
use migra_catalog::sqlite::{SqliteView, native::SqliteCatalog};
use migra_contracts::{
    initialization_journal as rules,
    storage::{CatalogCommitOutcome, ExpectedRevision, SourceFileWrite},
};
use migra_core::Digest;
use migra_store::{
    blobs::LocalBlobs,
    diagnostics::StoreDiagnostics,
    initialization::{
        InitializationReservationObservation, InitializationReservationOutcome,
        files::{InitialFiles, InitialFilesAdmissionFailure, InitialFilesPublication},
        project_catalog::{InitialCatalog, InitialCatalogPublication, InitialCatalogRegistration},
        reservation::restore_mapping,
    },
    objects::ObjectBytes,
};

pub enum LocalProjectFailure {
    ReservationNotConfirmed,
    Host(InitializationHostFailure),
    TemplateMismatch,
    Template(InitialProjectFailure),
    Scalar(codec::CodecFailure),
    Boundary(codec::JsonBoundaryError),
    Catalog(migra_contracts::storage::CatalogError),
    Admission(InitialFilesAdmissionFailure),
    CatalogNotConfirmed,
    LockProtection(super::protection::InitialLockFailure),
}
pub struct PreparedLocalProject {
    mapping: InitMapping,
    source: PreparedInitialProject,
    bound_meaning: Digest,
    catalog: InitialCatalogPublication<SqliteView>,
}
impl PreparedLocalProject {
    pub(super) fn into_parts(
        self,
    ) -> (
        InitMapping,
        PreparedInitialProject,
        Digest,
        InitialCatalogPublication<SqliteView>,
    ) {
        (self.mapping, self.source, self.bound_meaning, self.catalog)
    }
    pub(super) fn from_parts(
        mapping: InitMapping,
        source: PreparedInitialProject,
        bound_meaning: Digest,
        catalog: InitialCatalogPublication<SqliteView>,
    ) -> Self {
        Self {
            mapping,
            source,
            bound_meaning,
            catalog,
        }
    }
    pub fn mapping(&self) -> &InitMapping {
        &self.mapping
    }
    pub fn source(&self) -> &PreparedInitialProject {
        &self.source
    }
    pub fn catalog(&self) -> &InitialCatalogPublication<SqliteView> {
        &self.catalog
    }
}
pub struct LocalSourceMaterialization {
    pub project: PreparedLocalProject,
    pub original: InitialFilesPublication,
}
pub struct LocalSourceStopped {
    pub project: PreparedLocalProject,
    pub original: LocalProjectFailure,
}
impl<S, P> LocalInitializationHost<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
{
    pub async fn prepare_project<E: StoreDiagnostics>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        template: &BuiltinProjectTemplate,
        registered_store_alias: &str,
    ) -> Result<PreparedLocalProject, LocalProjectFailure> {
        use LocalProjectFailure as F;
        let (original, revision) = match reserved.original() {
            InitializationReservationOutcome::Submitted(
                MutationOutcome::Committed { value, revision }
                | MutationOutcome::Unchanged { value, revision },
            ) => (value, revision),
            InitializationReservationOutcome::Original(
                InitializationReservationObservation::Reserved { original, revision },
            ) => (original, revision),
            _ => return Err(F::ReservationNotConfirmed),
        };
        let mapping = restore_mapping(original, revision).map_err(F::Scalar)?;
        if mapping.template_profile != *template.profile() {
            return Err(F::TemplateMismatch);
        }
        let context = self.authorize().await.map_err(F::Host)?;
        let source = template
            .prepare(
                &mapping.project_id,
                registered_store_alias,
                original.name.as_deref(),
            )
            .map_err(F::Template)?;
        let recipe: Vec<_> = source
            .files()
            .iter()
            .map(|file| SourceFileWrite {
                path: file.path.clone(),
                content: migra_contracts::BlobRef {
                    digest: codec::sha256(&file.bytes),
                    byte_length: migra_contracts::UInt64Decimal(file.bytes.len().to_string()),
                },
                expected: ExpectedRevision::Absent {},
            })
            .collect();
        let meaning = rules::files_meaning(
            original,
            &migra_contracts::Revision(revision.as_str().into()),
            &recipe,
        )
        .map_err(F::Boundary)?;
        let bound_meaning =
            raw_core::digest(&meaning.digest, rules::FILES_DOMAIN).map_err(F::Scalar)?;
        // Hash the opaque ID rather than interpreting its bytes as a filename.
        // The common private catalog namespace claims an explicitly requested
        // ProjectId before source effects in any worktree.
        let filename = codec::canonical_json(
            "migra/local-project-catalog/1/jcs-rfc8785-v1",
            &serde_json::json!({"project_id": mapping.project_id.as_str()}),
        )
        .map_err(F::Boundary)?;
        let registration = InitialCatalogRegistration {
            project_id: mapping.project_id.clone(),
            location: CatalogLocation {
                root_locator: OpaqueId("local-state".into()),
                relative_name: format!("project-{}.sqlite", &filename.digest.0[7..]),
            },
            profile: self.runtime.profile().clone(),
        };
        let catalog = SqliteCatalog::from_shared_roots([(
            OpaqueId("local-state".into()),
            self.roots.state().clone(),
        )])
        .map_err(F::Catalog)?;
        let catalog = InitialCatalog {
            journal: reserved.journal(),
            catalog: &catalog,
            authorization: &self.authorization,
            registration: &registration,
        }
        .create(&context, &mapping)
        .await
        .map_err(F::Admission)?;
        Ok(PreparedLocalProject {
            mapping,
            source,
            bound_meaning,
            catalog,
        })
    }

    pub async fn materialize_sources<E: StoreDiagnostics + 'static>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        project: PreparedLocalProject,
        protection: &super::protection::InitialLockProtection,
        objects: Arc<ObjectBytes<E>>,
    ) -> Result<LocalSourceMaterialization, Box<LocalSourceStopped>> {
        use LocalProjectFailure as F;
        if !matches!(
            &project.catalog.original,
            CatalogCommitOutcome::Committed { .. } | CatalogCommitOutcome::Unchanged { .. }
        ) {
            return Err(Box::new(LocalSourceStopped {
                project,
                original: F::CatalogNotConfirmed,
            }));
        }
        let expected_lock =
            match migra_contracts::semantic_json::artifact_ref(project.source.lock_artifact()) {
                Ok(lock) => lock,
                Err(_) => {
                    return Err(Box::new(LocalSourceStopped {
                        project,
                        original: F::LockProtection(
                            super::protection::InitialLockFailure::SelectionMismatch,
                        ),
                    }));
                }
            };
        if protection.owner
            != (migra_contracts::storage::PinOwner::ProjectLock {
                project_id: OpaqueId(project.mapping.project_id.as_str().into()),
                worktree_id: OpaqueId(self.roots.worktree_id().as_str().into()),
                lock_digest: expected_lock.digest.clone(),
            })
            || protection.subject
                != (migra_contracts::storage::ResourceSubject::Artifact {
                    artifact: expected_lock,
                })
        {
            return Err(Box::new(LocalSourceStopped {
                project,
                original: F::LockProtection(
                    super::protection::InitialLockFailure::SelectionMismatch,
                ),
            }));
        }
        if let Err(original) = self.check_initial_lock(reserved, protection).await {
            return Err(Box::new(LocalSourceStopped {
                project,
                original: F::LockProtection(original),
            }));
        }
        let context = match self.authorize().await {
            Ok(context) => context,
            Err(error) => {
                return Err(Box::new(LocalSourceStopped {
                    project,
                    original: F::Host(error),
                }));
            }
        };
        let blobs = match LocalBlobs::new(reserved.coordinator().clone(), objects) {
            Ok(blobs) => Arc::new(blobs),
            Err(error) => {
                return Err(Box::new(LocalSourceStopped {
                    project,
                    original: F::Catalog(error),
                }));
            }
        };
        let writer = match InitialFiles::new(
            blobs,
            OpaqueId(self.roots.source_id().as_str().into()),
            self.roots.source().clone(),
        ) {
            Ok(writer) => writer,
            Err(error) => {
                return Err(Box::new(LocalSourceStopped {
                    project,
                    original: F::Catalog(error),
                }));
            }
        };
        let files = project
            .source
            .files()
            .iter()
            .map(|file| migra_app::management::InitialSourceFile {
                path: file.path.clone(),
                content: file.content.clone(),
                bytes: file.bytes.clone(),
            })
            .collect();
        match writer
            .publish(
                &context,
                &self.authorization,
                &project.mapping,
                &project.bound_meaning,
                files,
            )
            .await
        {
            Ok(original) => Ok(LocalSourceMaterialization { project, original }),
            Err(error) => Err(Box::new(LocalSourceStopped {
                project,
                original: F::Admission(error),
            })),
        }
    }
}
