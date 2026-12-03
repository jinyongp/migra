//! Native persistence records for a frozen set and each original child attempt.
use crate::{ArtifactRef, Digest, OpaqueId, cli::PlanCreateInput};
use serde::{Deserialize, Serialize};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedTargetInput {
    pub input_id: String,
    pub request_id: OpaqueId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<crate::HistoryKey>,
    pub duplicate_history: bool,
    pub input: PlanCreateInput,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SetSlot {
    Frozen {
        request_id: OpaqueId,
        meaning: Digest,
        entries: Vec<PlannedTargetInput>,
    },
    ChildStarted {
        request_id: OpaqueId,
        parent: ArtifactRef,
    },
    ChildSettled {
        request_id: OpaqueId,
        outcome: String,
        view: String,
    },
    Result {
        request_id: OpaqueId,
        meaning: Digest,
        index: ArtifactRef,
        view: String,
    },
}
