//! Initial absent-file materialization after authoritative reservation. Original
//! child operations and all native outcomes are retained; no rollback or retry.
use super::*;
use crate::{blobs::LocalBlobs, bridge, outputs::LocalOutputs};
use migra_app::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationRecheck, DeniedVerdict,
        PermitVerdict,
    },
    foundation::UseCaseContext,
    management::{
        InitMapping, InitialSourceFile,
        publication::{BlobMaterialization, unfinished},
    },
    storage::{Absent, ExplicitOutputPort, ExplicitOutputRequest, UploadBegin, UploadChunk},
};
use migra_core::{
    AuthorizationAction, AuthorizationScope, AuthorizationSnapshot, ManagementAction,
};
use migra_platform::local::source::SourceDirectory;

pub enum InitialFilesAdmissionFailure {
    Port(PortError),
    Protocol(w::codec::CodecFailure),
    InvalidInput,
    BudgetExceeded,
    Deadline,
    MappingChanged(Box<InitializationReservationObservation>),
    AuthorizationDenied {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: Box<DeniedVerdict>,
    },
    InvalidAuthorization {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: Box<PermitVerdict>,
    },
}
pub enum InitialFilesStop {
    Bound,
    Deadline {
        operation_id: c::OperationId,
    },
    Authorization {
        operation_id: c::OperationId,
        original: Box<InitialFilesAdmissionFailure>,
    },
    BlobLookup {
        operation_id: c::OperationId,
        error: PortError,
    },
    BlobUnavailable {
        operation_id: c::OperationId,
    },
    BlobBegin {
        operation_id: c::OperationId,
        error: PortError,
    },
    BlobAppend {
        operation_id: c::OperationId,
        error: PortError,
    },
    BlobProgress {
        operation_id: c::OperationId,
        observed: u64,
    },
    Source,
}
pub struct InitialBlobPublication {
    pub operation_id: c::OperationId,
    pub path: SourcePath,
    pub content: w::BlobRef,
    pub original: BlobMaterialization,
}
pub struct InitialFilePublication {
    pub operation_id: c::OperationId,
    pub path: SourcePath,
    pub content: w::BlobRef,
    pub original: MutationOutcome<ExplicitOutputReport>,
}
pub struct InitialFilesPublication {
    pub operation_id: c::OperationId,
    pub bound_operation_id: c::OperationId,
    pub bound: CatalogCommitOutcome<CatalogCommit>,
    pub blobs: Vec<InitialBlobPublication>,
    pub files: Vec<InitialFilePublication>,
    pub stop: Option<InitialFilesStop>,
}
pub struct InitialFiles<V, E: StoreDiagnostics> {
    journal: InitializationJournal<V, E>,
    blobs: Arc<LocalBlobs<V, E>>,
    outputs: LocalOutputs<V, E>,
    root: c::OutputRootId,
}
fn limit(call: &CallContext, key: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == key)
        .map(|(_, value)| *value)
        .unwrap_or(0)
}
fn live(call: &CallContext) -> bool {
    call.deadline
        .is_none_or(|deadline| deadline > std::time::Instant::now())
}
fn confirmed(value: &BlobPublish, expected: &w::BlobRef) -> bool {
    value.blob == *expected
        && matches!(&value.durability,DurableCommitEvidence::Confirmed{evidence_refs,..} if !evidence_refs.is_empty())
}
pub(crate) async fn authorize(
    context: &UseCaseContext,
    authorization: &dyn AuthorizationPort,
    scope: &AuthorizationScope,
) -> Result<(), InitialFilesAdmissionFailure> {
    use InitialFilesAdmissionFailure as F;
    if !live(&context.call) {
        return Err(F::Deadline);
    }
    let scope = scope.clone();
    let actions = vec![
        AuthorizationAction::Read,
        AuthorizationAction::Management {
            operation: ManagementAction::CreateProject,
        },
    ];
    match authorization
        .revalidate(AuthorizationRecheck {
            ctx: &context.call,
            handle: &context.auth,
            scope: scope.clone(),
            actions: actions.clone(),
        })
        .await
        .map_err(F::Port)?
    {
        AuthorizationDecision::Denied { snapshot, verdict } => Err(F::AuthorizationDenied {
            snapshot,
            verdict: Box::new(verdict),
        }),
        AuthorizationDecision::Allowed {
            snapshot, verdict, ..
        } => {
            if snapshot.scope != scope
                || snapshot.actions != actions
                || snapshot.actor != context.actor
                || verdict.scope != scope
                || verdict.actions != actions
            {
                Err(F::InvalidAuthorization { snapshot, verdict })
            } else if !live(&context.call) {
                Err(F::Deadline)
            } else {
                Ok(())
            }
        }
    }
}
impl<V: CatalogView + Send + 'static, E: StoreDiagnostics + 'static> InitialFiles<V, E> {
    /// Trusted host composition registers this actual source directory under
    /// source_root. A repository locator does not create a registration.
    pub fn new(
        blobs: Arc<LocalBlobs<V, E>>,
        source_root: w::OpaqueId,
        directory: Arc<SourceDirectory>,
    ) -> Result<Self, CatalogError> {
        let journal =
            InitializationJournal::new(Arc::clone(&blobs.coordinator), source_root.clone())?;
        let root = StandardScalars.identity(source_root.0).map_err(|_| {
            catalog::failure(
                CatalogErrorCode::Invalid,
                "The initialization source root is invalid.",
            )
        })?;
        let outputs = LocalOutputs::new(Arc::clone(&blobs), [(root.clone(), directory)])?;
        Ok(Self {
            journal,
            blobs,
            outputs,
            root,
        })
    }
    pub async fn publish(
        &self,
        context: &UseCaseContext,
        authorization: &dyn AuthorizationPort,
        mapping: &InitMapping,
        bound_meaning: &c::Digest,
        files: Vec<InitialSourceFile>,
    ) -> Result<InitialFilesPublication, InitialFilesAdmissionFailure> {
        use InitialFilesAdmissionFailure as F;
        if !live(&context.call) {
            return Err(F::Deadline);
        }
        authorize(context, authorization, self.journal.scope()).await?;
        if !live(&context.call) {
            return Err(F::Deadline);
        }
        let observed = self.journal.observe(&context.call).map_err(F::Port)?;
        let reservation = match observed {
            InitializationReservationObservation::Reserved { original, revision }
                if revision == mapping.revision
                    && original.request_id.0 == mapping.request_id.as_str()
                    && original.operation_id.0 == mapping.operation_id.as_str()
                    && original.project_id.0 == mapping.project_id.as_str()
                    && original.source_root.0 == mapping.source_root.as_str()
                    && original.intent_digest == bridge::digest(&mapping.intent_digest)
                    && mapping.intent_digest.domain().as_str() == rules::INTENT_DOMAIN
                    && original.host_authority == bridge::artifact(&mapping.host_authority)
                    && original.template_profile == bridge::artifact(&mapping.template_profile) =>
            {
                original
            }
            original => return Err(F::MappingChanged(Box::new(original))),
        };
        if files.is_empty()
            || files.len() > 32
            || files.len() as u64 > limit(&context.call, "source.entries")
        {
            return Err(F::BudgetExceeded);
        }
        let mut total = 0u64;
        let mut chunks = 0u64;
        let mut recipe = Vec::new();
        for file in &files {
            if file.path.segments.len() as u64 > limit(&context.call, "source.path_segments") {
                return Err(F::BudgetExceeded);
            }
            total = total
                .checked_add(file.bytes.len() as u64)
                .ok_or(F::BudgetExceeded)?;
            chunks = chunks
                .checked_add(file.bytes.len().div_ceil(65_536) as u64)
                .ok_or(F::BudgetExceeded)?;
            if total
                > limit(&context.call, "source.write_bytes")
                    .min(limit(&context.call, "store.write_bytes"))
                    .min(16 * 1024 * 1024)
                || chunks > limit(&context.call, "store.chunks")
            {
                return Err(F::BudgetExceeded);
            }
            let expected = w::BlobRef {
                digest: w::codec::sha256(&file.bytes),
                byte_length: w::UInt64Decimal(file.bytes.len().to_string()),
            };
            if w::raw_core::blob(&expected).map_err(|_| F::InvalidInput)? != file.content {
                return Err(F::InvalidInput);
            }
            recipe.push(SourceFileWrite {
                path: file.path.clone(),
                content: expected,
                expected: ExpectedRevision::Absent {},
            });
        }
        let meaning = rules::files_meaning(
            &reservation,
            &w::Revision(mapping.revision.as_str().into()),
            &recipe,
        )
        .map_err(|_| F::InvalidInput)?;
        if bound_meaning.domain().as_str() != rules::FILES_DOMAIN
            || bridge::digest(bound_meaning) != meaning.digest
        {
            return Err(F::InvalidInput);
        }
        if !live(&context.call) {
            return Err(F::Deadline);
        }
        // Bind all bytes/paths before any upload or source file effect. This
        // original no-row transaction uses the existing durable native journal.
        authorize(context, authorization, self.journal.scope()).await?;
        let bound_operation_id = bridge::child(&mapping.operation_id, "initial-files-bound");
        let result = StoreOperationResult::RequestReserved {
            request: Box::new(StorageRequestDocument::ProjectInitializationFiles {
                recipe: ProjectInitializationFileRecipe {
                    reservation: *reservation,
                    reservation_revision: w::Revision(mapping.revision.as_str().into()),
                    bound_meaning_digest: meaning.digest.clone(),
                    files: recipe.clone(),
                },
            }),
        };
        let bound = self.journal.runtime.catalog.execute(
            bound_operation_id.clone(),
            CatalogChanges {
                request_digest: Some(meaning.digest),
                // Supersession and source binding fence each other under the
                // same runtime writer. A stale owner cannot publish sources.
                checks: vec![CatalogReadCondition {
                    key: CatalogKey::Operation {
                        id: w::OpaqueId(
                            bridge::child(&mapping.operation_id, "initialization-superseded")
                                .as_str()
                                .into(),
                        ),
                    },
                    expected: ExpectedRevision::Absent {},
                }],
                store_result: Some(CatalogResultTemplate::Fixed {
                    result: Box::new(result.clone()),
                }),
                ..Default::default()
            },
            &context.call,
        );
        let proceed = matches!(
            &bound,
            CatalogCommitOutcome::Committed { value,.. } | CatalogCommitOutcome::Unchanged { value,.. } if value.store_result.as_deref()==Some(&result)
        );
        let mut report = InitialFilesPublication {
            operation_id: mapping.operation_id.clone(),
            bound_operation_id,
            bound,
            blobs: vec![],
            files: vec![],
            stop: None,
        };
        if !proceed {
            report.stop = Some(InitialFilesStop::Bound);
            return Ok(report);
        }
        for (file, expected) in files.into_iter().zip(recipe) {
            let path = w::codec::canonical_json(
                "migra/project-init-file/1/jcs-rfc8785-v1",
                &serde_json::json!(file.path),
            )
            .expect("admitted source path");
            let operation = bridge::child(
                &mapping.operation_id,
                &format!("initial-bytes:{}", path.digest.0),
            );
            if let Err(original) = authorize(context, authorization, self.journal.scope()).await {
                report.stop = Some(InitialFilesStop::Authorization {
                    operation_id: operation,
                    original: Box::new(original),
                });
                break;
            }
            let observed = match self
                .blobs
                .coordinator
                .resolve(operation.clone(), &context.call)
            {
                Ok(observed) => observed,
                Err(error) => {
                    report.stop = Some(InitialFilesStop::BlobLookup {
                        operation_id: operation,
                        error,
                    });
                    break;
                }
            };
            let blob = match observed {
                migra_app::storage::StoreOperationObservation::Committed { ref result, .. } if matches!(result,StoreOperationResult::BlobPublished{publication} if confirmed(publication,&expected.content)) => {
                    BlobMaterialization::Observed(observed)
                }
                ref observed if unfinished(observed) => {
                    let mut upload = match self
                        .blobs
                        .begin_blob(UploadBegin {
                            operation_id: operation.clone(),
                            expected: file.content,
                            ctx: context.call.clone(),
                        })
                        .await
                    {
                        Ok(upload) => upload,
                        Err(error) => {
                            report.stop = Some(InitialFilesStop::BlobBegin {
                                operation_id: operation,
                                error,
                            });
                            break;
                        }
                    };
                    let mut offset = upload.progress().accepted_length;
                    if offset > file.bytes.len() as u64 {
                        report.stop = Some(InitialFilesStop::BlobProgress {
                            operation_id: operation,
                            observed: offset,
                        });
                        break;
                    }
                    while offset < file.bytes.len() as u64 {
                        if !live(&context.call) {
                            report.stop = Some(InitialFilesStop::Deadline {
                                operation_id: operation.clone(),
                            });
                            break;
                        }
                        let end = file.bytes.len().min(offset as usize + 65_536);
                        match upload
                            .append(UploadChunk {
                                offset,
                                bytes: file.bytes[offset as usize..end].to_vec(),
                            })
                            .await
                        {
                            Ok(progress)
                                if progress.accepted_length >= end as u64
                                    && progress.accepted_length <= file.bytes.len() as u64 =>
                            {
                                offset = progress.accepted_length
                            }
                            Ok(progress) => {
                                report.stop = Some(InitialFilesStop::BlobProgress {
                                    operation_id: operation.clone(),
                                    observed: progress.accepted_length,
                                });
                                break;
                            }
                            Err(error) => {
                                report.stop = Some(InitialFilesStop::BlobAppend {
                                    operation_id: operation.clone(),
                                    error,
                                });
                                break;
                            }
                        }
                    }
                    if report.stop.is_some() {
                        break;
                    }
                    BlobMaterialization::Finished(upload.finish().await)
                }
                observed => BlobMaterialization::Observed(observed),
            };
            let ready = match &blob {
                BlobMaterialization::Observed(
                    migra_app::storage::StoreOperationObservation::Committed {
                        result: StoreOperationResult::BlobPublished { publication },
                        ..
                    },
                ) => confirmed(publication, &expected.content),
                BlobMaterialization::Finished(
                    MutationOutcome::Committed { value, .. }
                    | MutationOutcome::Unchanged { value, .. },
                ) => confirmed(value, &expected.content),
                _ => false,
            };
            report.blobs.push(InitialBlobPublication {
                operation_id: operation.clone(),
                path: file.path.clone(),
                content: expected.content.clone(),
                original: blob,
            });
            if !ready {
                report.stop = Some(InitialFilesStop::BlobUnavailable {
                    operation_id: operation,
                });
                break;
            }
            let output_operation =
                super::sources::source_operation(&mapping.operation_id, &file.path)
                    .expect("admitted source path");
            if let Err(original) = authorize(context, authorization, self.journal.scope()).await {
                report.stop = Some(InitialFilesStop::Authorization {
                    operation_id: output_operation,
                    original: Box::new(original),
                });
                break;
            }
            let output = self
                .outputs
                .write_absent(ExplicitOutputRequest {
                    operation_id: output_operation.clone(),
                    root_locator: self.root.clone(),
                    path: file.path,
                    content: w::raw_core::blob(&expected.content).expect("admitted raw blob"),
                    expected: Absent::Required,
                    ctx: context.call.clone(),
                })
                .await;
            let ready = matches!(&output,MutationOutcome::Committed{value,..}|MutationOutcome::Unchanged{value,..} if value.path==expected.path && value.content==expected.content);
            report.files.push(InitialFilePublication {
                operation_id: output_operation,
                path: expected.path,
                content: expected.content,
                original: output,
            });
            if !ready {
                report.stop = Some(InitialFilesStop::Source);
                break;
            }
        }
        Ok(report)
    }
}
