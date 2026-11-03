//! App pin provider backed by the authoritative catalog transaction and journal.
use crate::{
    catalog::{self, CatalogChanges, CatalogSession},
    diagnostics::*,
};
use migra_app::{foundation::*, storage::*};
use migra_catalog::CatalogView;
use migra_contracts::{self as wire, storage::*};
use migra_core::{self as core, ScalarSemantics, StandardScalars};
use std::sync::Arc;

#[cfg(test)]
mod tests;

pub struct CatalogPins<V, E> {
    catalog: Arc<CatalogSession<V>>,
    diagnostics: Arc<E>,
    authority: core::ArtifactRef,
}
impl<V: CatalogView + Send, E: StoreDiagnostics> CatalogPins<V, E> {
    /// `authority` is the host-validated descriptor of this opened catalog.
    pub fn new(
        catalog: Arc<CatalogSession<V>>,
        diagnostics: Arc<E>,
        authority: core::ArtifactRef,
    ) -> Self {
        Self {
            catalog,
            diagnostics,
            authority,
        }
    }
    fn error(
        &self,
        error: CatalogError,
        operation_id: Option<core::OperationId>,
        call: CallContext,
    ) -> PortError {
        self.diagnostics.issue(StoreDiagnosticRequest {
            source: StoreFailureSource::Catalog(error),
            scope: StoreDiagnosticScope::Catalog,
            phase: if operation_id.is_some() {
                core::Phase::Materialization
            } else {
                core::Phase::Observation
            },
            operation_id,
            subject: None,
            call,
        })
    }
    fn mutate(
        &self,
        operation_id: core::OperationId,
        pin_id: wire::OpaqueId,
        command: PinCommand,
        call: CallContext,
    ) -> MutationOutcome<PinRecord> {
        let changes = CatalogChanges {
            pins: vec![command],
            ..Default::default()
        };
        let meaning = match self.catalog.meaning(&operation_id, &changes) {
            Ok(meaning) => meaning,
            Err(error) => {
                return MutationOutcome::Rejected {
                    error: self.error(error, Some(operation_id), call),
                };
            }
        };
        let outcome = self.catalog.execute(operation_id.clone(), changes, &call);
        let (commit, revision, unchanged) = match outcome {
            CatalogCommitOutcome::Committed { value, revision } => (value, revision, false),
            CatalogCommitOutcome::Unchanged { value, revision } => (value, revision, true),
            CatalogCommitOutcome::Rejected { error } => {
                return MutationOutcome::Rejected {
                    error: self.error(error, Some(operation_id), call),
                };
            }
            CatalogCommitOutcome::Unknown { .. } => return self.unknown(operation_id, &meaning),
        };
        let value = commit
            .observed
            .into_iter()
            .chain(commit.changed)
            .find_map(|row| match (row.key, row.body) {
                (CatalogKey::Pin { id }, CatalogBody::Pin { value })
                    if id == pin_id && value.id == pin_id && row.revision == value.revision =>
                {
                    Some(value)
                }
                _ => None,
            });
        // The transaction may have committed. Missing/invalid receipt data must
        // never be reported as a rejection or retried under a fresh identity.
        let (Some(value), Ok(revision)) = (value, StandardScalars.revision(revision.0)) else {
            return self.unknown(operation_id, &meaning);
        };
        if unchanged {
            MutationOutcome::Unchanged { value, revision }
        } else {
            MutationOutcome::Committed { value, revision }
        }
    }
    fn unknown(
        &self,
        operation_id: core::OperationId,
        meaning: &wire::Digest,
    ) -> MutationOutcome<PinRecord> {
        // Meaning was just produced by the fixed canonical SHA-256 backend.
        let mut bytes = [0; 32];
        for (index, pair) in meaning.0.as_bytes()[7..].chunks_exact(2).enumerate() {
            let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
            bytes[index] = digit(pair[0]) * 16 + digit(pair[1]);
        }
        let domain = StandardScalars
            .name("migra/catalog-mutation/1/jcs-rfc8785-v1".into())
            .expect("fixed digest domain");
        let meaning_digest = StandardScalars
            .digest(domain, core::DigestAlgorithm::Sha256, bytes)
            .expect("fixed SHA-256 digest");
        let request_id = StandardScalars
            .identity(operation_id.as_str().into())
            .expect("validated storage operation identity");
        MutationOutcome::Unknown {
            operation_id: operation_id.clone(),
            evidence_refs: Vec::new(),
            reconcile_key: Box::new(core::ReconcileKey {
                authority: self.authority.clone(),
                operation_id,
                request_id,
                meaning_digest,
            }),
        }
    }
}
fn expected(value: core::ExpectedRevision) -> ExpectedRevision {
    match value {
        core::ExpectedRevision::Absent => ExpectedRevision::Absent {},
        core::ExpectedRevision::Exact { revision } => ExpectedRevision::Exact {
            revision: wire::Revision(revision.as_str().into()),
        },
    }
}
fn evidence(values: Vec<core::ArtifactRef>) -> Vec<wire::ArtifactRef> {
    values
        .into_iter()
        .map(|value| wire::ArtifactRef {
            kind: value.kind.as_str().into(),
            format_revision: value.format_revision.get(),
            digest: wire::Digest(format!(
                "sha256:{}",
                value
                    .digest
                    .bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            )),
            byte_length: wire::UInt64Decimal(value.byte_length.to_string()),
        })
        .collect()
}
impl<V: CatalogView + Send, E: StoreDiagnostics> RuntimePinPort for CatalogPins<V, E> {
    fn acquire(&self, request: PinAcquireRequest) -> PortFuture<'_, MutationOutcome<PinRecord>> {
        Box::pin(async move {
            let pin_id = wire::OpaqueId(request.pin_id.as_str().into());
            let command = PinCommand::Acquire {
                request: PinAcquireRequestBody {
                    operation_id: wire::OpaqueId(request.operation_id.as_str().into()),
                    pin_id: pin_id.clone(),
                    subject: request.subject,
                    owner: request.owner,
                    expected: expected(request.expected),
                    evidence_refs: evidence(request.evidence_refs),
                },
            };
            self.mutate(request.operation_id, pin_id, command, request.ctx)
        })
    }
    fn transition(
        &self,
        request: PinTransitionRequest,
    ) -> PortFuture<'_, MutationOutcome<PinRecord>> {
        Box::pin(async move {
            let pin_id = wire::OpaqueId(request.pin_id.as_str().into());
            let command = PinCommand::Transition {
                request: PinTransitionRequestBody {
                    operation_id: wire::OpaqueId(request.operation_id.as_str().into()),
                    pin_id: pin_id.clone(),
                    expected: wire::Revision(request.expected.as_str().into()),
                    next: request.next,
                    evidence_refs: evidence(request.evidence_refs),
                },
            };
            self.mutate(request.operation_id, pin_id, command, request.ctx)
        })
    }
    fn read(
        &self,
        pin_id: core::PinId,
        ctx: CallContext,
    ) -> PortFuture<'_, Result<Option<PinRecord>, PortError>> {
        Box::pin(async move {
            let key = CatalogKey::Pin {
                id: wire::OpaqueId(pin_id.as_str().into()),
            };
            let snapshot = self
                .catalog
                .read(
                    vec![key.clone()],
                    None,
                    catalog::context(catalog::read_identity(&ctx), &ctx),
                )
                .map_err(|error| self.error(error, None, ctx.clone()))?;
            if snapshot.records.is_empty() {
                return Ok(None);
            }
            if snapshot.records.len() == 1 {
                let row = snapshot.records.into_iter().next().expect("one row");
                if let (CatalogKey::Pin { id }, CatalogBody::Pin { value }) =
                    (row.key.clone(), row.body)
                {
                    if row.key == key && id == value.id && row.revision == value.revision {
                        return Ok(Some(value));
                    }
                }
            }
            Err(self.error(
                catalog::failure(
                    CatalogErrorCode::Corrupt,
                    "The pin lookup returned a record outside its requested key or body.",
                ),
                None,
                ctx,
            ))
        })
    }
}
