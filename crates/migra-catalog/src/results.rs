//! Bind caller intent to the final rows/revisions of the committing transaction.
use migra_contracts::storage::*;

fn invalid() -> CatalogError {
    CatalogError {
        code: CatalogErrorCode::Invalid,
        message: "The requested storage result does not match this transaction's final records."
            .into(),
        record_key: None,
        observed_revision: None,
        phase: CatalogPhase::TransactionOpen,
        retry: CatalogRetry::Never,
    }
}
fn row<'a>(commit: &'a CatalogCommit, key: &CatalogKey) -> Result<&'a CatalogRecord, CatalogError> {
    commit
        .observed
        .iter()
        .chain(&commit.changed)
        .find(|row| row.key == *key)
        .ok_or_else(invalid)
}
fn project(commit: &CatalogCommit, key: ProjectRecordKey) -> Result<ProjectRecord, CatalogError> {
    let record = row(commit, &CatalogKey::Project { key: key.clone() })?;
    let CatalogBody::Content {
        schema,
        payload,
        references,
    } = &record.body
    else {
        return Err(invalid());
    };
    Ok(ProjectRecord {
        key,
        schema: schema.clone(),
        payload: payload.clone(),
        references: references.clone(),
        revision: record.revision.clone(),
    })
}
fn available(
    commit: &CatalogCommit,
    subject: ResourceSubject,
) -> Result<&ResourceRecord, CatalogError> {
    let record = row(
        commit,
        &CatalogKey::Resource {
            subject: subject.clone(),
        },
    )?;
    match &record.body {
        CatalogBody::Resource { value }
            if value.subject == subject
                && value.revision == record.revision
                && matches!(value.state, ResourceState::Available {}) =>
        {
            Ok(value)
        }
        _ => Err(invalid()),
    }
}
fn publication_pin(
    commit: &CatalogCommit,
    id: migra_contracts::OpaqueId,
    subject: ResourceSubject,
) -> Result<PinRecord, CatalogError> {
    let record = row(commit, &CatalogKey::Pin { id: id.clone() })?;
    match &record.body {
        CatalogBody::Pin { value }
            if value.id == id
                && value.subject == subject
                && value.revision == record.revision
                && matches!(value.owner, PinOwner::Publication { .. })
                && matches!(value.state, PinState::Active { .. }) =>
        {
            Ok(value.clone())
        }
        _ => Err(invalid()),
    }
}
pub fn bind(
    template: CatalogResultTemplate,
    commit: &CatalogCommit,
) -> Result<StoreOperationResult, CatalogError> {
    Ok(match template {
        CatalogResultTemplate::SourceCaptured {
            mut snapshot,
            publication_pin: id,
        } => {
            let subject = ResourceSubject::Artifact {
                artifact: snapshot.manifest.clone(),
            };
            available(commit, subject.clone())?;
            snapshot.publication_pin = Some(publication_pin(commit, id, subject)?);
            StoreOperationResult::SourceCaptured {
                snapshot: *snapshot,
            }
        }
        CatalogResultTemplate::BlobPublished {
            blob,
            durability,
            publication_pin: pin_id,
        } => {
            let record = available(commit, ResourceSubject::Blob { blob: blob.clone() })?;
            let DurableCommitEvidence::Confirmed { evidence_refs, .. } = &durability else {
                return Err(invalid());
            };
            if evidence_refs.is_empty() || evidence_refs != &record.materialization_evidence {
                return Err(invalid());
            }
            StoreOperationResult::BlobPublished {
                publication: BlobPublish {
                    publication_pin: Some(publication_pin(
                        commit,
                        pin_id,
                        ResourceSubject::Blob { blob: blob.clone() },
                    )?),
                    blob,
                    publication_revision: commit.generation.clone(),
                    durability,
                },
            }
        }
        CatalogResultTemplate::ArtifactPublished {
            artifact,
            closure,
            publication_pin: pin_id,
        } => {
            if artifact != closure.root {
                return Err(invalid());
            }
            available(
                commit,
                ResourceSubject::Artifact {
                    artifact: artifact.clone(),
                },
            )?;
            StoreOperationResult::ArtifactPublished {
                publication: ArtifactPublication {
                    publication_pin: Some(publication_pin(
                        commit,
                        pin_id,
                        ResourceSubject::Artifact {
                            artifact: artifact.clone(),
                        },
                    )?),
                    artifact,
                    catalog_revision: commit.generation.clone(),
                    closure,
                },
            }
        }
        CatalogResultTemplate::ProjectWritten { key } => StoreOperationResult::ProjectWritten {
            record: project(commit, key)?,
        },
        CatalogResultTemplate::ProjectBatchWritten { keys } => {
            let mut seen = Vec::new();
            for key in &keys {
                if seen.contains(key) {
                    return Err(invalid());
                }
                seen.push(key.clone());
            }
            let records = keys
                .into_iter()
                .map(|key| project(commit, key))
                .collect::<Result<Vec<_>, _>>()?;
            StoreOperationResult::ProjectBatchWritten {
                batch: ProjectBatchResult {
                    records,
                    revision: commit.generation.clone(),
                },
            }
        }
        CatalogResultTemplate::PinChanged { id } => {
            let record = row(commit, &CatalogKey::Pin { id: id.clone() })?;
            let CatalogBody::Pin { value } = &record.body else {
                return Err(invalid());
            };
            if value.id != id || value.revision != record.revision {
                return Err(invalid());
            }
            StoreOperationResult::PinChanged { pin: value.clone() }
        }
        CatalogResultTemplate::PruneApplied { prune_id, items } => {
            StoreOperationResult::PruneApplied {
                result: PruneResult {
                    prune_id,
                    items,
                    catalog_revision: commit.generation.clone(),
                },
            }
        }
        CatalogResultTemplate::Fixed { result } => match *result {
            value @ (StoreOperationResult::RequestReserved { .. }
            | StoreOperationResult::SourceWritten { .. }
            | StoreOperationResult::ExplicitOutputWritten { .. }
            | StoreOperationResult::ArchiveFetched { .. }
            | StoreOperationResult::StagingAborted { .. }) => value,
            _ => return Err(invalid()),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{OpaqueId, Revision};
    #[test]
    fn fixed_results_cannot_supply_a_fabricated_catalog_revision() {
        let commit = CatalogCommit {
            generation: Revision("actual-generation".into()),
            changed: vec![],
            observed: vec![],
            result_ref: None,
            store_result: None,
        };
        let result = StoreOperationResult::ProjectBatchWritten {
            batch: ProjectBatchResult {
                records: vec![],
                revision: Revision("fabricated-generation".into()),
            },
        };
        assert_eq!(
            bind(
                CatalogResultTemplate::Fixed {
                    result: Box::new(result)
                },
                &commit
            )
            .unwrap_err()
            .code,
            CatalogErrorCode::Invalid
        );
        match bind(
            CatalogResultTemplate::ProjectBatchWritten { keys: vec![] },
            &commit,
        )
        .unwrap()
        {
            StoreOperationResult::ProjectBatchWritten { batch } => {
                assert_eq!(batch.revision, commit.generation)
            }
            _ => panic!("wrong projection"),
        }
    }
    #[test]
    fn missing_final_record_cannot_be_claimed_as_a_successful_pin_change() {
        let commit = CatalogCommit {
            generation: Revision("actual".into()),
            changed: vec![],
            observed: vec![],
            result_ref: None,
            store_result: None,
        };
        assert_eq!(
            bind(
                CatalogResultTemplate::PinChanged {
                    id: OpaqueId("missing".into())
                },
                &commit
            )
            .unwrap_err()
            .code,
            CatalogErrorCode::Invalid
        );
    }
}
