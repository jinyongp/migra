//! Shared wire vocabulary. Semantic values and their validation APIs are owned
//! by migra-core; these carriers confer neither validation nor authority.
use crate::{ArtifactRef, CommandDiagnostic, EvidenceRef, OpaqueId, ReconcileKey, Revision};
use serde::{Deserialize, Serialize};

pub use crate::domain::{
    Base64Bytes as ByteString, Pointer as JsonPointer, PortErrorDto, PositiveInt,
    ProviderErrorCode, Timestamp,
};
pub type ErrorDto = PortErrorDto;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Observation<T> {
    Observed {
        value: T,
        observed_at: Timestamp,
        coverage: ArtifactRef,
    },
    Unknown {
        reason: Box<CommandDiagnostic>,
        evidence: Vec<EvidenceRef>,
    },
    NotChecked {
        reason: String,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PageConsistency {
    Snapshot { snapshot_id: OpaqueId },
    Live,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Page<T> {
    pub items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub next_cursor: Option<OpaqueId>,
    pub observed_at: Timestamp,
    pub coverage: ArtifactRef,
    pub consistency: PageConsistency,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MutationOutcome<T> {
    Committed {
        value: T,
        revision: Revision,
    },
    Unchanged {
        value: T,
        revision: Revision,
    },
    Rejected {
        error: PortErrorDto,
    },
    Unknown {
        operation_id: OpaqueId,
        evidence_refs: Vec<EvidenceRef>,
        reconcile_key: ReconcileKey,
    },
}
