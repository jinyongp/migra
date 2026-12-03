//! Immutable request documents use the existing RequestReceipt key and ordinary
//! retained artifact publication. No second journal-only request format exists.
use super::*;
use migra_app::storage::{ArtifactStorePort, StoreOperationObservation};
use migra_contracts::domain::{ProjectRequestRecord as Request, ProjectRequestState as State};
use std::io::Write;

pub(super) fn prepared_bytes(
    document: &Request,
    call: &CallContext,
) -> Option<wire::commands::CanonicalDocument> {
    let limit = |key: &str| {
        call.budget
            .limits
            .iter()
            .find(|(name, _)| name.as_str() == key)
            .map(|(_, value)| *value)
            .unwrap_or(0)
    };
    let maximum = limit("store.artifact_bytes").min(16 * 1024 * 1024) as usize;
    let mut budget = wire::raw_core::ValueBudget {
        nodes: limit("store.document_items").min(65536) as usize,
        max_depth: limit("store.document_depth").min(64) as usize,
        string_bytes: maximum,
    };
    if maximum == 0 || budget.nodes == 0 || budget.max_depth == 0 {
        return None;
    }
    if let wire::domain::ProjectRequestWorkflow::Plan { intent, selection } = &document.workflow {
        wire::raw_core::plan_intent(intent, &mut budget).ok()?;
        wire::raw_core::plan_selection(selection, &mut budget).ok()?;
    }
    struct Bounded {
        bytes: Vec<u8>,
        maximum: usize,
    }
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.maximum.saturating_sub(self.bytes.len()) {
                return Err(std::io::ErrorKind::OutOfMemory.into());
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut output = Bounded {
        bytes: vec![],
        maximum,
    };
    serde_json::to_writer(&mut output, document).ok()?;
    let value = wire::codec::parse_json(
        &output.bytes,
        &wire::commands::CodecLimits {
            max_bytes: wire::UInt64Decimal(maximum.to_string()),
            max_depth: limit("store.document_depth").min(64) as u32,
            max_items: wire::UInt64Decimal(limit("store.document_items").min(65536).to_string()),
        },
    )
    .ok()?;
    wire::codec::canonical_json("migra/project_request/1/jcs-rfc8785-v1", &value).ok()
}

fn prepared_matches(request: &ProjectRecordWrite, document: &Request) -> bool {
    let State::Prepared {
        operation_id,
        closure,
        ..
    } = &document.state
    else {
        return false;
    };
    matches!(&request.key, ProjectRecordKey::RequestReceipt { id } if id == &document.request_id)
        && operation_id.0 == request.operation_id.as_str()
        && request.payload.kind.as_str() == "migra.project_request"
        && request.payload.format_revision.get() == 1
        && request.payload.digest.domain().as_str() == "migra/project_request/1/jcs-rfc8785-v1"
        && request.schema.id.as_str() == "migra.project_request"
        && request.schema.revision.get() == 1
        && document.format_version == 1
        && request.references.contains(&ResourceSubject::Artifact {
            artifact: closure.clone(),
        })
        && matches!(request.expected, core::ExpectedRevision::Absent)
}
pub(super) fn same_meaning(original: &Request, requested: &Request) -> bool {
    original.request_id == requested.request_id
        && original.meaning_digest == requested.meaning_digest
        && original.workflow == requested.workflow
}
impl<P: CatalogView + Send, R: CatalogView + Send, E: StoreDiagnostics> ProjectRecords<P, R, E> {
    pub fn resolve_operation(
        &self,
        operation: core::OperationId,
        call: CallContext,
    ) -> Result<StoreOperationObservation, PortError> {
        self.project.resolve(operation, &call)
    }

    /// Returns the original document, including completed/unknown state. A
    /// missing record is distinct from unavailable, corrupt or unsupported data.
    pub async fn lookup_request_document<S: ArtifactStorePort>(
        &self,
        project: core::ProjectId,
        request: core::RequestId,
        artifacts: &S,
        call: CallContext,
    ) -> Result<Option<(Request, ProjectRecord)>, PortError> {
        let key = ProjectRecordKey::RequestReceipt {
            id: wire::OpaqueId(request.as_str().into()),
        };
        let Some(record) = self.read(ProjectRecordRead {
            project_id: project,
            key,
            ctx: call.clone(),
        })?
        else {
            return Ok(None);
        };
        let invalid = || {
            self.project.invalid(
                CatalogErrorCode::Corrupt,
                "The stored request receipt does not match its key or supported format.",
                None,
                &call,
            )
        };
        if record.schema.revision != 1 || record.schema.id != record.payload.kind {
            return Err(invalid());
        }
        let value = self
            .artifact_value(&record.payload, artifacts, &call)
            .await?;
        let document: Request = match record.payload.kind.as_str() {
            "migra.project_request" => serde_json::from_value(value).map_err(|_| invalid())?,
            "migra.plan_record" => {
                // Storage deletion reserves an existing, pinned plan record
                // through the same request key without advancing the runtime
                // generation that the issued deletion proposal guards.
                let plan: wire::cli::PlanRecord =
                    serde_json::from_value(value).map_err(|_| invalid())?;
                if plan.project_id.0 != self.project_id.as_str()
                    || !matches!(
                        plan.selection,
                        wire::cli::BoundSelectionView::Storage { .. }
                    )
                {
                    return Err(invalid());
                }
                let data = serde_json::json!({"command":"apply","project_id":plan.project_id,
                    "body":{"plan":{"type":"stored","plan_id":plan.id},"detach":false}});
                Request {
                    kind: wire::domain::ProjectRequestKind::MigraProjectRequest,
                    format_version: 1,
                    request_id: wire::OpaqueId(request.as_str().into()),
                    meaning_digest: wire::codec::canonical_json(
                        "migra/project_request_meaning/1/jcs-rfc8785-v1",
                        &data,
                    )
                    .map_err(|_| invalid())?
                    .digest,
                    workflow: wire::domain::ProjectRequestWorkflow::Management {
                        command_id: wire::domain::Name("apply_prune".into()),
                    },
                    state: State::Prepared {
                        operation_id: plan.id,
                        closure: plan.manifest,
                        compile_attempt: None,
                    },
                }
            }
            _ => return Err(invalid()),
        };
        if document.format_version != 1 || document.request_id.0 != request.as_str() {
            return Err(invalid());
        }
        Ok(Some((document, record)))
    }

    /// Caller first publishes the exact immutable prepared document and secures
    /// its project retention pins. This operation only claims the unique request
    /// key; it never starts writers, target inspection, execution or new work.
    pub async fn reserve_prepared<S: ArtifactStorePort>(
        &self,
        write: ProjectRecordWrite,
        document: Request,
        artifacts: &S,
    ) -> MutationOutcome<ProjectRecord> {
        let call = write.ctx.clone();
        let operation = write.operation_id.clone();
        if let Err(message) = admission::validate(
            &operation,
            &self.project_id,
            std::slice::from_ref(&write),
            &[],
            &call,
        ) {
            return MutationOutcome::Rejected {
                error: self.invalid(Some(operation), &call, message),
            };
        }
        if !prepared_matches(&write, &document) {
            return MutationOutcome::Rejected { error: self.invalid(Some(operation), &call,
                "Request reservation requires a matching prepared document, absent key and retained closure.") };
        }
        let bytes = match prepared_bytes(&document, &call) {
            Some(bytes) => bytes,
            None => {
                return MutationOutcome::Rejected {
                    error: self.invalid(
                        Some(operation),
                        &call,
                        "The prepared request cannot be encoded.",
                    ),
                };
            }
        };
        if bridge::digest(&write.payload.digest) != bytes.digest
            || write.payload.byte_length != bytes.bytes.len() as u64
        {
            return MutationOutcome::Rejected {
                error: self.invalid(
                    Some(operation),
                    &call,
                    "The prepared request payload does not match its immutable bytes.",
                ),
            };
        }
        let request_id: core::RequestId = match wire::raw_core::identity(&document.request_id) {
            Ok(id) => id,
            Err(_) => {
                return MutationOutcome::Rejected {
                    error: self.invalid(
                        Some(operation),
                        &call,
                        "The prepared request identity is invalid.",
                    ),
                };
            }
        };
        let project = write.project_id.clone();
        let existing = self
            .lookup_request_document(project.clone(), request_id.clone(), artifacts, call.clone())
            .await;
        match existing {
            Ok(Some((original, record))) => {
                return self.original_reservation(&document, original, record, &operation, &call);
            }
            Ok(None) => {}
            Err(error) => return MutationOutcome::Rejected { error },
        }
        match self.compare_put(write) {
            MutationOutcome::Rejected { error } if error.code == core::ErrorCode::Conflict => {
                // A confirmed rejected CAS may have lost to the same original
                // request. Observe that mapping instead of generating another.
                match self
                    .lookup_request_document(project, request_id, artifacts, call.clone())
                    .await
                {
                    Ok(Some((original, record))) => {
                        self.original_reservation(&document, original, record, &operation, &call)
                    }
                    Ok(None) => MutationOutcome::Rejected { error },
                    Err(error) => MutationOutcome::Rejected { error },
                }
            }
            outcome => outcome,
        }
    }
    fn original_reservation(
        &self,
        requested: &Request,
        original: Request,
        record: ProjectRecord,
        operation: &core::OperationId,
        call: &CallContext,
    ) -> MutationOutcome<ProjectRecord> {
        if !same_meaning(&original, requested) {
            return MutationOutcome::Rejected {
                error: self.project.invalid(
                    CatalogErrorCode::Conflict,
                    "The request ID belongs to a different meaning or workflow.",
                    Some(operation.clone()),
                    call,
                ),
            };
        }
        match wire::raw_core::revision(&record.revision) {
            Ok(revision) => MutationOutcome::Unchanged {
                value: record,
                revision,
            },
            Err(_) => MutationOutcome::Rejected {
                error: self.project.invalid(
                    CatalogErrorCode::Corrupt,
                    "The original request revision is invalid.",
                    Some(operation.clone()),
                    call,
                ),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_core::{ScalarSemantics, StandardScalars};
    fn document() -> Request {
        Request {
            kind: wire::domain::ProjectRequestKind::MigraProjectRequest,
            format_version: 1,
            request_id: wire::OpaqueId("request-original".into()),
            meaning_digest: wire::codec::sha256(b"meaning"),
            workflow: wire::domain::ProjectRequestWorkflow::Management {
                command_id: wire::domain::Name("env.create".into()),
            },
            state: State::Prepared {
                operation_id: wire::OpaqueId("operation-original".into()),
                closure: wire::ArtifactRef {
                    kind: "migra.data".into(),
                    format_revision: 1,
                    digest: wire::codec::sha256(b"closure"),
                    byte_length: wire::UInt64Decimal("7".into()),
                },
                compile_attempt: None,
            },
        }
    }
    fn call() -> CallContext {
        CallContext {
            correlation_id: StandardScalars.identity("invocation".into()).unwrap(),
            deadline: None,
            budget: core::ResourceBudget {
                limits: [
                    ("store.artifact_bytes", 4096),
                    ("store.document_items", 256),
                    ("store.document_depth", 16),
                ]
                .into_iter()
                .map(|(key, value)| (StandardScalars.name(key.into()).unwrap(), value))
                .collect(),
            },
        }
    }
    #[test]
    fn original_mapping_is_retained_but_meaning_and_workflow_cannot_be_reused() {
        let original = document();
        let mut requested = document();
        if let State::Prepared {
            operation_id,
            compile_attempt,
            ..
        } = &mut requested.state
        {
            *operation_id = wire::OpaqueId("new-mapping-must-not-replace-original".into());
            *compile_attempt = Some(wire::OpaqueId("new-attempt".into()));
        }
        assert!(same_meaning(&original, &requested));
        requested.meaning_digest = wire::codec::sha256(b"different");
        assert!(!same_meaning(&original, &requested));
        requested.meaning_digest = original.meaning_digest.clone();
        requested.workflow = wire::domain::ProjectRequestWorkflow::Management {
            command_id: wire::domain::Name("env.remove".into()),
        };
        assert!(!same_meaning(&original, &requested));
        requested = document();
        requested.request_id = wire::OpaqueId("other-request".into());
        assert!(!same_meaning(&original, &requested));
    }
    #[test]
    fn prepared_encoding_respects_each_explicit_budget_and_canonical_descriptor() {
        let document = document();
        let call = call();
        let encoded = prepared_bytes(&document, &call).unwrap();
        let roundtrip: Request = serde_json::from_slice(&encoded.bytes).unwrap();
        assert_eq!(roundtrip, document);
        for key in [
            "store.artifact_bytes",
            "store.document_items",
            "store.document_depth",
        ] {
            let mut limited = call.clone();
            limited
                .budget
                .limits
                .insert(StandardScalars.name(key.into()).unwrap(), 1);
            assert!(
                prepared_bytes(&document, &limited).is_none(),
                "unbounded {key}"
            );
            limited.budget.limits.clear();
            assert!(prepared_bytes(&document, &limited).is_none());
        }
    }
}
