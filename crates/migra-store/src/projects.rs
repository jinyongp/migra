//! Project records commit in one catalog transaction while their runtime
//! retention rows remain fenced in a separate, already opened runtime catalog.
mod admission;
mod provider;
mod queries;
mod requests;
use crate::{
    bridge,
    catalog::{self, CatalogChanges},
    coordinator::StoreCoordinator,
    diagnostics::StoreDiagnostics,
};
use migra_app::{
    foundation::*,
    storage::{ProjectRecordBatch, ProjectRecordRead, ProjectRecordWrite},
};
use migra_catalog::CatalogView;
use migra_contracts::{self as wire, storage::*, storage_codec};
use migra_core as core;
pub use provider::{LocalProjects, ProjectPortAccess};
use std::{collections::HashSet, sync::Arc};

pub struct ProjectRecords<P, R, E> {
    project: Arc<StoreCoordinator<P, E>>,
    runtime: Arc<StoreCoordinator<R, E>>,
    project_id: core::ProjectId,
}
fn resource_key(subject: &ResourceSubject) -> Vec<u8> {
    storage_codec::resource_identity(subject)
        .expect("typed resource identity")
        .bytes
}
impl<P: CatalogView + Send, R: CatalogView + Send, E: StoreDiagnostics> ProjectRecords<P, R, E> {
    pub fn new(
        project: Arc<StoreCoordinator<P, E>>,
        runtime: Arc<StoreCoordinator<R, E>>,
        project_id: core::ProjectId,
    ) -> Result<Self, CatalogError> {
        if !matches!(project.catalog.scope(), CatalogViewKind::Project { project_id: id } if id.0 == project_id.as_str())
            || !matches!(runtime.catalog.scope(), CatalogViewKind::Runtime { .. })
        {
            return Err(catalog::failure(
                CatalogErrorCode::Invalid,
                "Project storage requires matching project and runtime catalog views.",
            ));
        }
        Ok(Self {
            project,
            runtime,
            project_id,
        })
    }
    fn invalid(
        &self,
        operation: Option<core::OperationId>,
        call: &CallContext,
        message: &str,
    ) -> PortError {
        self.project
            .invalid(CatalogErrorCode::Invalid, message, operation, call)
    }
    fn scope(&self, project: &core::ProjectId, call: &CallContext) -> Result<(), PortError> {
        if project == &self.project_id {
            Ok(())
        } else {
            Err(self.invalid(
                None,
                call,
                "The request does not belong to this opened project.",
            ))
        }
    }
    pub fn read(&self, request: ProjectRecordRead) -> Result<Option<ProjectRecord>, PortError> {
        self.scope(&request.project_id, &request.ctx)?;
        self.project
            .read(
                CatalogKey::Project {
                    key: request.key.clone(),
                },
                &request.ctx,
            )?
            .map(|row| match row.body {
                CatalogBody::Content {
                    schema,
                    payload,
                    references,
                } => Ok(ProjectRecord {
                    key: request.key,
                    schema,
                    payload,
                    references,
                    revision: row.revision,
                }),
                _ => Err(self.project.invalid(
                    CatalogErrorCode::Corrupt,
                    "The project record has the wrong body.",
                    None,
                    &request.ctx,
                )),
            })
            .transpose()
    }
    fn retention(
        &self,
        writes: &[ProjectRecordWrite],
        call: &CallContext,
    ) -> Result<Vec<CatalogReadCondition>, PortError> {
        let cap = call
            .budget
            .limits
            .iter()
            .find(|(name, _)| name.as_str() == "store.entries")
            .map(|(_, value)| *value)
            .unwrap_or(0)
            .min(4096) as usize;
        let mut checks = Vec::new();
        for write in writes {
            if write.runtime_pin_ids.len() > cap {
                return Err(self.invalid(
                    Some(write.operation_id.clone()),
                    call,
                    "The runtime pin count exceeds the declared entry budget.",
                ));
            }
            let mut covered = HashSet::new();
            let mut pending = Vec::new();
            let mut pins = HashSet::new();
            for id in &write.runtime_pin_ids {
                if checks.len() >= cap {
                    return Err(self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "The complete retention traversal exceeds the declared entry budget.",
                    ));
                }
                if !pins.insert(id.as_str()) {
                    return Err(self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "Runtime pin IDs must be unique.",
                    ));
                }
                let key = CatalogKey::Pin {
                    id: wire::OpaqueId(id.as_str().into()),
                };
                let row = self.runtime.read(key.clone(), call)?.ok_or_else(|| {
                    self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "A required runtime pin is missing.",
                    )
                })?;
                let CatalogBody::Pin { value } = row.body else {
                    return Err(self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "A runtime pin has the wrong body.",
                    ));
                };
                if value.revision != row.revision
                    || !matches!(value.state, PinState::Active { .. } | PinState::Held { .. })
                    || !matches!(&value.owner, PinOwner::ProjectLock { project_id, .. } if project_id.0 == self.project_id.as_str())
                {
                    return Err(self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "Project references require active retention owned by this project.",
                    ));
                }
                checks.push(CatalogReadCondition {
                    key,
                    expected: ExpectedRevision::Exact {
                        revision: row.revision,
                    },
                });
                pending.push(value.subject);
            }
            while let Some(subject) = pending.pop() {
                if !covered.insert(resource_key(&subject)) {
                    continue;
                }
                if covered.len() > cap {
                    return Err(self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "The retention closure exceeds the declared entry budget.",
                    ));
                }
                let key = CatalogKey::Resource {
                    subject: subject.clone(),
                };
                if checks.len() >= cap {
                    return Err(self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "The complete retention traversal exceeds the declared entry budget.",
                    ));
                }
                let row = self.runtime.read(key.clone(), call)?;
                // This host may not have the CLI version that a run used.
                if subject.installed() && !row.as_ref().is_some_and(|row| row.available()) {
                    continue;
                }
                let row = row.ok_or_else(|| {
                    self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "A retained resource is missing.",
                    )
                })?;
                let CatalogBody::Resource { value } = row.body else {
                    return Err(self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "A retained resource has the wrong body.",
                    ));
                };
                if value.subject != subject
                    || value.revision != row.revision
                    || !matches!(value.state, ResourceState::Available {})
                {
                    return Err(self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "A retained resource is unavailable.",
                    ));
                }
                checks.push(CatalogReadCondition {
                    key,
                    expected: ExpectedRevision::Exact {
                        revision: row.revision,
                    },
                });
                if pending.len().saturating_add(value.closure_members.len()) > cap {
                    return Err(self.invalid(
                        Some(write.operation_id.clone()),
                        call,
                        "The retention traversal exceeds the declared entry budget.",
                    ));
                }
                pending.extend(value.closure_members);
            }
            let payload = ResourceSubject::Artifact {
                artifact: bridge::artifact(&write.payload),
            };
            if std::iter::once(&payload)
                .chain(&write.references)
                .any(|subject| !covered.contains(&resource_key(subject)))
            {
                return Err(self.invalid(Some(write.operation_id.clone()), call, "Every project payload and reference must be covered by its project retention pins."));
            }
        }
        Ok(checks)
    }
    fn changes(
        &self,
        operation: &core::OperationId,
        writes: &[ProjectRecordWrite],
        conditions: Vec<ProjectReadCondition>,
        call: &CallContext,
    ) -> Result<CatalogChanges, PortError> {
        admission::validate(operation, &self.project_id, writes, &conditions, call)
            .map_err(|message| self.invalid(Some(operation.clone()), call, message))?;
        let mut changes = CatalogChanges {
            checks: conditions
                .into_iter()
                .map(|condition| CatalogReadCondition {
                    key: CatalogKey::Project { key: condition.key },
                    expected: condition.expected,
                })
                .collect(),
            ..Default::default()
        };
        let mut keys = HashSet::new();
        let mut pins = Vec::new();
        let cap = call
            .budget
            .limits
            .iter()
            .find(|(name, _)| name.as_str() == "store.entries")
            .map(|(_, value)| *value)
            .unwrap_or(0)
            .min(4096) as usize;
        if writes.len() > cap || changes.checks.len() > cap {
            return Err(self.invalid(
                Some(operation.clone()),
                call,
                "The project batch exceeds the declared entry budget.",
            ));
        }
        for write in writes {
            self.scope(&write.project_id, call)?;
            let key = CatalogKey::Project {
                key: write.key.clone(),
            };
            let identity = serde_json::to_vec(&key).expect("typed key");
            if !keys.insert(identity) {
                return Err(self.invalid(
                    Some(operation.clone()),
                    call,
                    "An atomic project batch cannot write the same key twice.",
                ));
            }
            let mut references = write.references.clone();
            let mut seen = HashSet::new();
            if references
                .iter()
                .any(|subject| !seen.insert(resource_key(subject)))
            {
                return Err(self.invalid(
                    Some(operation.clone()),
                    call,
                    "Project references must be unique.",
                ));
            }
            references.sort_by_key(resource_key);
            changes.puts.push(CatalogPut {
                key,
                expected: bridge::expected(write.expected.clone()),
                body: CatalogBody::Content {
                    schema: wire::SchemaRef {
                        id: write.schema.id.as_str().into(),
                        revision: write.schema.revision.get(),
                        digest: bridge::digest(&write.schema.digest),
                    },
                    payload: bridge::artifact(&write.payload),
                    references,
                },
            });
            let mut ids = write
                .runtime_pin_ids
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>();
            ids.sort_unstable();
            pins.push(serde_json::json!({"key":write.key,"pins":ids}));
        }
        changes.request_digest = Some(
            wire::codec::canonical_json(
                "migra/project-retention-request/1/jcs-rfc8785-v1",
                &serde_json::json!(pins),
            )
            .map_err(|_| {
                self.invalid(
                    Some(operation.clone()),
                    call,
                    "The project request cannot be encoded.",
                )
            })?
            .digest,
        );
        Ok(changes)
    }
    pub fn compare_put(&self, request: ProjectRecordWrite) -> MutationOutcome<ProjectRecord> {
        let operation = request.operation_id.clone();
        let call = request.ctx.clone();
        let key = request.key.clone();
        let writes = vec![request];
        let mut changes = match self.changes(&operation, &writes, vec![], &call) {
            Ok(value) => value,
            Err(error) => return MutationOutcome::Rejected { error },
        };
        changes.store_result = Some(CatalogResultTemplate::ProjectWritten { key });
        self.commit(operation, changes, &writes, &call, |result| match result {
            StoreOperationResult::ProjectWritten { record } => Some(record),
            _ => None,
        })
    }
    pub fn compare_batch(
        &self,
        request: ProjectRecordBatch,
    ) -> MutationOutcome<ProjectBatchResult> {
        if let Err(error) = self.scope(&request.project_id, &request.ctx) {
            return MutationOutcome::Rejected { error };
        }
        let mut changes = match self.changes(
            &request.operation_id,
            &request.writes,
            request.read_conditions,
            &request.ctx,
        ) {
            Ok(value) => value,
            Err(error) => return MutationOutcome::Rejected { error },
        };
        changes.expected_generation = request
            .expected_generation
            .map(|generation| wire::Revision(generation.as_str().into()));
        changes.store_result = Some(CatalogResultTemplate::ProjectBatchWritten {
            keys: request
                .writes
                .iter()
                .map(|write| write.key.clone())
                .collect(),
        });
        self.commit(
            request.operation_id,
            changes,
            &request.writes,
            &request.ctx,
            |result| match result {
                StoreOperationResult::ProjectBatchWritten { batch } => Some(batch),
                _ => None,
            },
        )
    }
    fn commit<T>(
        &self,
        operation: core::OperationId,
        changes: CatalogChanges,
        writes: &[ProjectRecordWrite],
        call: &CallContext,
        extract: impl FnOnce(StoreOperationResult) -> Option<T>,
    ) -> MutationOutcome<T> {
        // Journal replay precedes current pin validation. Released input pins do
        // not invalidate the original durable result of a completed request.
        let meaning = match self.project.catalog.meaning(&operation, &changes) {
            Ok(value) => value,
            Err(error) => {
                return MutationOutcome::Rejected {
                    error: self.project.error(error, Some(operation), call),
                };
            }
        };
        match self.project.lookup(operation.clone(), call) {
            Ok(CatalogOperationObservation::Committed { payload_digest, .. })
                if payload_digest == meaning =>
            {
                return self.project.run(operation, changes, call, extract);
            }
            Ok(CatalogOperationObservation::NotRecorded {}) => {}
            Ok(CatalogOperationObservation::Committed { .. }) => {
                return MutationOutcome::Rejected {
                    error: self.project.invalid(
                        CatalogErrorCode::Conflict,
                        "The operation ID belongs to a different project request.",
                        Some(operation),
                        call,
                    ),
                };
            }
            _ => return self.project.unknown(operation, &meaning),
        }
        let checks = match self.retention(writes, call) {
            Ok(value) => value,
            Err(error) => {
                return self.preflight_failure(operation, changes, call, extract, error, &meaning);
            }
        };
        let mut pending = Some((changes, extract));
        match self.runtime.catalog.with_fence(checks, call, || {
            let (changes, extract) = pending.take().expect("one dependent action");
            self.project.run(operation.clone(), changes, call, extract)
        }) {
            Ok((outcome, _release)) => outcome,
            Err(error) => {
                let error = self.runtime.error(error, Some(operation.clone()), call);
                let (changes, extract) = pending
                    .take()
                    .expect("fence failed before dependent action");
                self.preflight_failure(operation, changes, call, extract, error, &meaning)
            }
        }
    }
    fn preflight_failure<T>(
        &self,
        operation: core::OperationId,
        changes: CatalogChanges,
        call: &CallContext,
        extract: impl FnOnce(StoreOperationResult) -> Option<T>,
        error: PortError,
        meaning: &wire::Digest,
    ) -> MutationOutcome<T> {
        // Another process can finish this original request while we observe its
        // now-released input pins. A healthy journal result wins that race.
        match self.project.lookup(operation.clone(), call) {
            Ok(CatalogOperationObservation::Committed { .. }) => {
                self.project.run(operation, changes, call, extract)
            }
            Ok(CatalogOperationObservation::NotRecorded {}) => MutationOutcome::Rejected { error },
            _ => self.project.unknown(operation, meaning),
        }
    }
}
