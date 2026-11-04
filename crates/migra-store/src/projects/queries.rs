use super::*;
use migra_app::storage::{
    ArtifactReadRequest, ArtifactStorePort, ProjectNameRead, ProjectRecordScan, ReadRange,
};
use migra_catalog::CatalogScanRequest;
use migra_contracts::{codec, commands::CodecLimits};
use migra_core::{ScalarSemantics, StandardScalars};

fn limit(call: &CallContext, key: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == key)
        .map(|(_, value)| *value)
        .unwrap_or(0)
}
fn content(row: CatalogRecord) -> Option<ProjectRecord> {
    match (row.key, row.body) {
        (
            CatalogKey::Project { key },
            CatalogBody::Content {
                schema,
                payload,
                references,
            },
        ) => Some(ProjectRecord {
            key,
            schema,
            payload,
            references,
            revision: row.revision,
        }),
        _ => None,
    }
}
impl<P: CatalogView + Send, R: CatalogView + Send, E: StoreDiagnostics> ProjectRecords<P, R, E> {
    pub(super) async fn artifact_value<S: ArtifactStorePort>(
        &self,
        reference: &wire::ArtifactRef,
        artifacts: &S,
        call: &CallContext,
    ) -> Result<serde_json::Value, PortError> {
        let invalid = || {
            self.project.invalid(
                CatalogErrorCode::Corrupt,
                "The stored project index is invalid.",
                None,
                call,
            )
        };
        if reference.format_revision != 1
            || reference.digest.0.len() != 71
            || !reference.digest.0.starts_with("sha256:")
            || !reference.digest.0[7..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(invalid());
        }
        let length = reference
            .byte_length
            .0
            .parse::<u64>()
            .map_err(|_| invalid())?;
        if length > limit(call, "store.artifact_bytes").min(limit(call, "store.read_bytes")) {
            return Err(invalid());
        }
        let domain = format!(
            "migra/{}/1/jcs-rfc8785-v1",
            reference.kind.strip_prefix("migra.").ok_or_else(invalid)?
        );
        let artifact = core::ArtifactRef {
            kind: StandardScalars
                .name(reference.kind.clone())
                .map_err(|_| invalid())?,
            format_revision: StandardScalars.positive_int(1).expect("fixed format"),
            digest: bridge::fixed_digest(&reference.digest, &domain),
            byte_length: length,
        };
        let mut reader = artifacts
            .open_artifact(ArtifactReadRequest {
                artifact,
                ctx: call.clone(),
            })
            .await?;
        let mut bytes = Vec::new();
        while (bytes.len() as u64) < length {
            let part = reader
                .read(ReadRange {
                    offset: bytes.len() as u64,
                    max_bytes: (length - bytes.len() as u64).min(65536),
                })
                .await?;
            if part.offset != bytes.len() as u64
                || part.bytes.is_empty()
                || part.bytes.len() as u64 > length - bytes.len() as u64
            {
                return Err(invalid());
            }
            bytes.extend(part.bytes);
        }
        reader.close().await?;
        let value = codec::parse_json(
            &bytes,
            &CodecLimits {
                max_bytes: wire::UInt64Decimal(length.to_string()),
                max_depth: limit(call, "store.document_depth")
                    .try_into()
                    .unwrap_or(u32::MAX),
                max_items: wire::UInt64Decimal(limit(call, "store.document_items").to_string()),
            },
        )
        .map_err(|_| invalid())?;
        let canonical = codec::canonical_json(&domain, &value).map_err(|_| invalid())?;
        if canonical.bytes != bytes || canonical.digest != reference.digest {
            return Err(invalid());
        }
        Ok(value)
    }
    pub async fn read_by_name<S: ArtifactStorePort>(
        &self,
        request: ProjectNameRead,
        artifacts: &S,
    ) -> Result<ProjectNameLookup, PortError> {
        self.scope(&request.project_id, &request.ctx)?;
        let (key, kind) = match &request.selector {
            ProjectUniqueSelector::EnvironmentName { name } => (
                ProjectRecordKey::EnvironmentName { name: name.clone() },
                "migra.environment_name",
            ),
            ProjectUniqueSelector::TargetName { name } => (
                ProjectRecordKey::TargetName { name: name.clone() },
                "migra.target_name",
            ),
            ProjectUniqueSelector::BindingName {
                environment_id,
                resource,
            } => (
                ProjectRecordKey::BindingName {
                    environment_id: environment_id.clone(),
                    resource: resource.clone(),
                },
                "migra.binding_name",
            ),
            ProjectUniqueSelector::ContextForWorktree { worktree_id } => (
                ProjectRecordKey::ContextForWorktree {
                    worktree_id: worktree_id.clone(),
                },
                "migra.worktree_context",
            ),
        };
        let snapshot = self
            .project
            .catalog
            .read(
                vec![CatalogKey::Project { key: key.clone() }],
                None,
                catalog::context(catalog::read_identity(&request.ctx), &request.ctx),
            )
            .map_err(|error| self.project.error(error, None, &request.ctx))?;
        let invalid = || {
            self.project.invalid(
                CatalogErrorCode::Corrupt,
                "The project name index does not match its indexed record.",
                None,
                &request.ctx,
            )
        };
        if snapshot.records.is_empty() {
            return Ok(ProjectNameLookup::Absent {
                generation: snapshot.generation,
            });
        }
        if snapshot.records.len() != 1 {
            return Err(invalid());
        }
        let index =
            content(snapshot.records.into_iter().next().expect("one index")).ok_or_else(invalid)?;
        if index.key != key || index.payload.kind != kind {
            return Err(invalid());
        }
        let value = self
            .artifact_value(&index.payload, artifacts, &request.ctx)
            .await?;
        storage_codec::validate_name_index(&value, &index.payload.kind).map_err(|_| invalid())?;
        let (target, state) = match request.selector {
            ProjectUniqueSelector::EnvironmentName { name } => {
                let record: EnvironmentNameIndexRecord =
                    serde_json::from_value(value).map_err(|_| invalid())?;
                if record.name != name {
                    return Err(invalid());
                }
                (
                    ProjectRecordKey::Environment {
                        id: record.environment_id,
                    },
                    record.state,
                )
            }
            ProjectUniqueSelector::TargetName { name } => {
                let record: TargetNameIndexRecord =
                    serde_json::from_value(value).map_err(|_| invalid())?;
                if record.name != name {
                    return Err(invalid());
                }
                (
                    ProjectRecordKey::Target {
                        id: record.target_id,
                    },
                    record.state,
                )
            }
            ProjectUniqueSelector::BindingName {
                environment_id,
                resource,
            } => {
                let record: BindingNameIndexRecord =
                    serde_json::from_value(value).map_err(|_| invalid())?;
                if record.environment_id != environment_id || record.resource != resource {
                    return Err(invalid());
                }
                (
                    ProjectRecordKey::Binding {
                        id: record.binding_id,
                    },
                    record.state,
                )
            }
            ProjectUniqueSelector::ContextForWorktree { worktree_id } => {
                let record: ContextForWorktreeIndexRecord =
                    serde_json::from_value(value).map_err(|_| invalid())?;
                if record.worktree_id != worktree_id {
                    return Err(invalid());
                }
                (
                    ProjectRecordKey::Context {
                        id: record.context_id,
                    },
                    record.state,
                )
            }
        };
        // A second generation-bound read detects changes while immutable index
        // bytes were read; mixed-generation name resolution never succeeds.
        let selected = self
            .project
            .catalog
            .read(
                vec![CatalogKey::Project {
                    key: target.clone(),
                }],
                Some(snapshot.generation.clone()),
                catalog::context(catalog::read_identity(&request.ctx), &request.ctx),
            )
            .map_err(|error| self.project.error(error, None, &request.ctx))?;
        if matches!(state, UniqueIndexState::Released { .. }) {
            return Ok(ProjectNameLookup::Available {
                index,
                generation: selected.generation,
            });
        }
        if selected.records.len() != 1 {
            return Err(invalid());
        }
        let record = content(
            selected
                .records
                .into_iter()
                .next()
                .expect("one bound record"),
        )
        .ok_or_else(invalid)?;
        if record.key != target {
            return Err(invalid());
        }
        Ok(ProjectNameLookup::Bound {
            index,
            record: Box::new(record),
            generation: selected.generation,
        })
    }
    pub fn scan(&self, request: ProjectRecordScan) -> Result<ProjectRecordPage, PortError> {
        self.scope(&request.project_id, &request.ctx)?;
        if request.page_size == 0
            || u64::from(request.page_size) > limit(&request.ctx, "store.entries")
        {
            return Err(self.invalid(
                None,
                &request.ctx,
                "A scan page must fit its positive declared entry budget.",
            ));
        }
        let mut normalized_filter = request.filter.clone();
        normalized_filter.ids.sort();
        if normalized_filter
            .ids
            .windows(2)
            .any(|pair| pair[0] == pair[1])
            || normalized_filter.ids.len() as u64 > limit(&request.ctx, "store.entries")
        {
            return Err(self.invalid(
                None,
                &request.ctx,
                "Scan IDs must be unique and fit the declared entry budget.",
            ));
        }
        let filter = codec::canonical_json("migra/project-scan-filter/1/jcs-rfc8785-v1", &serde_json::json!({"project":self.project_id.as_str(),"filter":normalized_filter,"page_size":request.page_size})).map_err(|_| self.invalid(None, &request.ctx, "Invalid project scan filter."))?.digest;
        let cursor = if let Some(cursor) = request.cursor {
            let value = codec::parse_json(
                cursor.as_str().as_bytes(),
                &CodecLimits {
                    max_bytes: wire::UInt64Decimal(
                        limit(&request.ctx, "store.artifact_bytes").to_string(),
                    ),
                    max_depth: 8,
                    max_items: wire::UInt64Decimal("64".into()),
                },
            )
            .map_err(|_| self.invalid(None, &request.ctx, "Invalid project scan cursor."))?;
            if value["filter"] != serde_json::json!(filter)
                || value.as_object().is_none_or(|object| object.len() != 2)
            {
                return Err(self.invalid(
                    None,
                    &request.ctx,
                    "The cursor belongs to another scan filter.",
                ));
            }
            Some(
                value["cursor"]
                    .as_str()
                    .ok_or_else(|| {
                        self.invalid(None, &request.ctx, "Invalid project scan cursor.")
                    })?
                    .to_owned(),
            )
        } else {
            None
        };
        let namespace: CatalogNamespace = serde_json::from_value(
            serde_json::to_value(request.filter.namespace).expect("fixed namespace"),
        )
        .expect("matching project namespace");
        let page = self
            .project
            .catalog
            .scan(CatalogScanRequest {
                namespace,
                limit: request.page_size,
                cursor,
                ctx: catalog::context(catalog::read_identity(&request.ctx), &request.ctx),
            })
            .map_err(|error| self.project.error(error, None, &request.ctx))?;
        let mut items = Vec::new();
        for row in page.records {
            let record = content(row).ok_or_else(|| {
                self.project.invalid(
                    CatalogErrorCode::Corrupt,
                    "A project scan returned another record family.",
                    None,
                    &request.ctx,
                )
            })?;
            if request
                .filter
                .kind
                .as_ref()
                .is_some_and(|kind| kind != &record.payload.kind)
            {
                continue;
            }
            if !request.filter.ids.is_empty() {
                let id = storage_codec::project_record_filter_identity(&record.key);
                if !request.filter.ids.contains(&id) {
                    continue;
                }
            }
            items.push(record);
        }
        let next_cursor = page.next_cursor.map(|cursor| {
            wire::OpaqueId(serde_json::json!({"filter":filter,"cursor":cursor}).to_string())
        });
        Ok(ProjectRecordPage {
            items,
            generation: page.generation,
            next_cursor,
            coverage: bridge::artifact(&self.project.authority),
        })
    }
}
