//! Bounded exact project documents and current project Read authorization.
//! Domain readers additionally validate entity keys, indexes and generations.
use crate::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationRecheck, DeniedVerdict,
        PermitVerdict,
    },
    foundation::{CallContext, PortError, UseCaseContext},
    storage::{ArtifactReadRequest, ArtifactStorePort, ReadRange},
};
use migra_contracts::{
    self as w,
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, CodecLimits},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::ProjectRecord,
};
use migra_core::{AuthorizationAction, AuthorizationScope, AuthorizationSnapshot, ProjectId};
use std::collections::BTreeSet;

pub enum RecordReadFailure {
    Port(PortError),
    Codec(CodecError),
    Scalar(CodecFailure),
    Boundary(w::codec::JsonBoundaryError),
    Deadline,
    BudgetExceeded,
    InvalidObservation,
    InvalidSelector,
    ObservationChanged,
    UnsupportedObservation,
    CloseAfterFailure {
        original: Box<Self>,
        close: PortError,
    },
    AuthorizationDenied {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: DeniedVerdict,
    },
    InvalidAuthorization {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: Box<PermitVerdict>,
    },
}
pub(crate) fn live(call: &CallContext) -> Result<(), RecordReadFailure> {
    if call
        .deadline
        .is_some_and(|deadline| deadline <= std::time::Instant::now())
    {
        Err(RecordReadFailure::Deadline)
    } else {
        Ok(())
    }
}
pub(crate) fn budget(call: &CallContext, key: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == key)
        .map_or(0, |(_, value)| *value)
}
pub(crate) fn limits(call: &CallContext) -> Result<CodecLimits, RecordReadFailure> {
    let bytes = budget(call, "store.artifact_bytes").min(1_048_576);
    let items = budget(call, "store.document_items").min(65_536);
    let depth = budget(call, "store.document_depth").min(64);
    if bytes == 0 || items == 0 || depth == 0 {
        return Err(RecordReadFailure::BudgetExceeded);
    }
    Ok(CodecLimits {
        max_bytes: w::UInt64Decimal(bytes.to_string()),
        max_depth: depth as u32,
        max_items: w::UInt64Decimal(items.to_string()),
    })
}
pub async fn authorize(
    authorization: &dyn AuthorizationPort,
    context: &UseCaseContext,
    project_id: &ProjectId,
) -> Result<(), RecordReadFailure> {
    use RecordReadFailure as F;
    live(&context.call)?;
    let scope = AuthorizationScope::Project {
        project_id: project_id.clone(),
    };
    let actions = vec![AuthorizationAction::Read];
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
        AuthorizationDecision::Denied { snapshot, verdict } => {
            Err(F::AuthorizationDenied { snapshot, verdict })
        }
        AuthorizationDecision::Allowed {
            snapshot, verdict, ..
        } => {
            if verdict.scope != scope
                || verdict.actions != actions
                || snapshot.scope != scope
                || snapshot.actions != actions
                || snapshot.actor != context.actor
            {
                Err(F::InvalidAuthorization { snapshot, verdict })
            } else {
                Ok(())
            }
        }
    }
}
pub async fn document<E: Fn(CodecFailure) -> CodecError>(
    artifacts: &dyn ArtifactStorePort,
    registry: &BuiltinRegistry<E>,
    call: &CallContext,
    row: &ProjectRecord,
    remaining: &mut u64,
) -> Result<ArtifactDocument, RecordReadFailure> {
    use RecordReadFailure as F;
    live(call)?;
    let limits = limits(call)?;
    let cap = limits
        .max_bytes
        .0
        .parse::<u64>()
        .map_err(|_| F::BudgetExceeded)?;
    let length = row
        .payload
        .byte_length
        .0
        .parse::<u64>()
        .map_err(|_| F::InvalidObservation)?;
    if length == 0 || length > cap || length > *remaining {
        return Err(F::BudgetExceeded);
    }
    // Charge before opening, including failures. No nested read resets quotas.
    *remaining -= length;
    w::raw_core::revision(&row.revision).map_err(F::Scalar)?;
    let artifact = w::raw_core::artifact(&row.payload).map_err(F::Scalar)?;
    let mut reader = artifacts
        .open_artifact(ArtifactReadRequest {
            artifact,
            ctx: call.clone(),
        })
        .await
        .map_err(F::Port)?;
    let captured = async {
        let mut bytes = Vec::new();
        while (bytes.len() as u64) < length {
            live(call)?;
            let offset = bytes.len() as u64;
            let maximum = (length - offset).min(65_536);
            let part = reader
                .read(ReadRange {
                    offset,
                    max_bytes: maximum,
                })
                .await
                .map_err(F::Port)?;
            live(call)?;
            if part.offset != offset
                || part.bytes.is_empty()
                || part.bytes.len() as u64 > maximum
                || part.end != (offset + part.bytes.len() as u64 == length)
            {
                return Err(F::InvalidObservation);
            }
            bytes.extend(part.bytes);
        }
        Ok(bytes)
    }
    .await;
    let bytes = match (captured, reader.close().await) {
        (Ok(bytes), Ok(())) => bytes,
        (Err(original), Err(close)) => {
            return Err(F::CloseAfterFailure {
                original: Box::new(original),
                close,
            });
        }
        (Err(original), Ok(())) => return Err(original),
        (Ok(_), Err(close)) => return Err(F::Port(close)),
    };
    live(call)?;
    let codec = ProtocolCodec::new(registry);
    let decoded = codec
        .verify_artifact(&row.payload, &bytes, limits.clone())
        .map_err(F::Codec)?;
    let refs = codec
        .artifact_references(&row.payload, &bytes, limits)
        .map_err(F::Codec)?;
    let identities = |values: &[w::storage::ResourceSubject]| {
        values
            .iter()
            .map(|value| w::storage_codec::resource_identity(value).map(|value| value.bytes))
            .collect::<Result<BTreeSet<_>, _>>()
    };
    let actual = identities(&refs).map_err(F::Boundary)?;
    let declared = identities(&row.references).map_err(F::Boundary)?;
    if decoded.contract != row.schema
        || declared.len() != row.references.len()
        || actual != declared
    {
        return Err(F::InvalidObservation);
    }
    Ok(decoded.value)
}
