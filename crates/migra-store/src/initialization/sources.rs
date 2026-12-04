//! Restore original source-publication receipts without opening current source
//! files or invoking a template. Current files may legitimately differ later.
use super::*;
use migra_app::storage::StoreOperationObservation;

pub struct InitialSourceObservation {
    pub operation_id: c::OperationId,
    pub expected: SourceFileWrite,
    pub original: StoreOperationObservation,
}
pub struct ObservedInitialSources {
    recipe: Box<ProjectInitializationFileRecipe>,
    binding_revision: c::Revision,
    files: Vec<InitialSourceObservation>,
}
pub enum InitialSourcesObservation {
    Unbound(InitializationFileRecipeObservation),
    Observed(ObservedInitialSources),
}
impl ObservedInitialSources {
    pub fn recipe(&self) -> &ProjectInitializationFileRecipe {
        &self.recipe
    }
    pub fn binding_revision(&self) -> &c::Revision {
        &self.binding_revision
    }
    pub fn files(&self) -> &[InitialSourceObservation] {
        &self.files
    }
    /// Original confirmed receipts only. This says nothing about current file
    /// contents, catalog creation, live retention or full initialization.
    pub fn completed_files(&self) -> Option<Vec<ProjectCreatedFile>> {
        self.files
            .iter()
            .map(|file| match &file.original {
                StoreOperationObservation::Committed {
                    result: StoreOperationResult::ExplicitOutputWritten { report },
                    ..
                } => Some(ProjectCreatedFile {
                    path: report.path.clone(),
                    blob: report.content.clone(),
                    source_revision: report.publication_revision.clone(),
                }),
                _ => None,
            })
            .collect()
    }
}

pub(crate) fn source_operation(
    root: &c::OperationId,
    path: &SourcePath,
) -> Result<c::OperationId, w::codec::CodecFailure> {
    let path = w::codec::canonical_json(
        "migra/project-init-file/1/jcs-rfc8785-v1",
        &serde_json::json!(path),
    )
    .map_err(|cause| w::codec::CodecFailure::from(cause.code))?;
    Ok(crate::bridge::child(
        root,
        &format!("initial-source:{}", path.digest.0),
    ))
}

fn valid_original(expected: &SourceFileWrite, original: &StoreOperationObservation) -> bool {
    match original {
        StoreOperationObservation::Committed {
            result: StoreOperationResult::ExplicitOutputWritten { report },
            ..
        } => {
            report.path == expected.path
                && report.content == expected.content
                && report.publication_revision.0.len() <= 4096
                && w::raw_core::revision(&report.publication_revision).is_ok()
        }
        StoreOperationObservation::Committed { .. } => false,
        // An uncertain partial result remains uncertain, even if it resembles
        // the requested successful receipt.
        _ => true,
    }
}

impl<V: CatalogView + Send, E: StoreDiagnostics> InitializationJournal<V, E> {
    /// Low-level observation under the trusted host registration. The public
    /// initializer must establish current authorization before calling this.
    /// Each result retains its original operation identity and uncertainty.
    pub fn observe_sources(
        &self,
        call: &CallContext,
    ) -> Result<InitialSourcesObservation, PortError> {
        let (recipe, binding_revision) = match self.observe_files(call)? {
            InitializationFileRecipeObservation::Bound { original, revision } => {
                (original, revision)
            }
            original => return Ok(InitialSourcesObservation::Unbound(original)),
        };
        let root = w::raw_core::identity(&recipe.reservation.operation_id)
            .map_err(|_| self.corrupt(call, &self.slot))?;
        let mut files = Vec::with_capacity(recipe.files.len());
        for expected in &recipe.files {
            let operation_id = source_operation(&root, &expected.path)
                .map_err(|_| self.corrupt(call, &self.slot))?;
            let original = self.runtime.resolve(operation_id.clone(), call)?;
            if !valid_original(expected, &original) {
                return Err(self.corrupt(call, &operation_id));
            }
            files.push(InitialSourceObservation {
                operation_id,
                expected: expected.clone(),
                original,
            });
        }
        Ok(InitialSourcesObservation::Observed(
            ObservedInitialSources {
                recipe,
                binding_revision,
                files,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use w::{Revision, UInt64Decimal, codec};
    fn expected() -> SourceFileWrite {
        SourceFileWrite {
            path: SourcePath {
                segments: vec!["migra.toml".into()],
            },
            content: w::BlobRef {
                digest: codec::sha256(b"original"),
                byte_length: UInt64Decimal("8".into()),
            },
            expected: ExpectedRevision::Absent {},
        }
    }
    fn confirmed(report: ExplicitOutputReport) -> StoreOperationObservation {
        StoreOperationObservation::Committed {
            result: StoreOperationResult::ExplicitOutputWritten { report },
            revision: StandardScalars.revision("original-commit".into()).unwrap(),
        }
    }
    fn report(expected: &SourceFileWrite) -> ExplicitOutputReport {
        ExplicitOutputReport {
            path: expected.path.clone(),
            content: expected.content.clone(),
            publication_revision: Revision("original-source-revision".into()),
            evidence: vec![],
        }
    }
    #[test]
    fn exact_original_receipt_rejects_changed_path_bytes_or_invalid_revision() {
        let expected = expected();
        assert!(valid_original(&expected, &confirmed(report(&expected))));
        let mut changed = report(&expected);
        changed.path.segments[0] = "other.toml".into();
        assert!(!valid_original(&expected, &confirmed(changed)));
        let mut changed = report(&expected);
        changed.content.digest = codec::sha256(b"later");
        assert!(!valid_original(&expected, &confirmed(changed)));
        let mut changed = report(&expected);
        changed.publication_revision = Revision(String::new());
        assert!(!valid_original(&expected, &confirmed(changed)));
    }
    #[test]
    fn original_child_is_bound_to_operation_and_exact_path() {
        let root = StandardScalars
            .identity("selected-original".into())
            .unwrap();
        let expected = expected();
        let digest = codec::canonical_json(
            "migra/project-init-file/1/jcs-rfc8785-v1",
            &serde_json::json!(expected.path),
        )
        .unwrap()
        .digest;
        assert_eq!(
            source_operation(&root, &expected.path).unwrap(),
            crate::bridge::child(&root, &format!("initial-source:{}", digest.0))
        );
        assert_ne!(
            source_operation(&root, &expected.path).unwrap(),
            source_operation(
                &StandardScalars.identity("different".into()).unwrap(),
                &expected.path
            )
            .unwrap()
        );
    }
}
