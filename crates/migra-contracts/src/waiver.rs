//! Closed retained waiver records and independent issuer policy inputs.
use crate::{ArtifactRef, Digest, OpaqueId, Revision, cli::WaiverStatus, domain::Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedWaiver {
    pub kind: WaiverKind,
    pub revision: u32,
    pub project_id: OpaqueId,
    pub id: OpaqueId,
    pub request_id: OpaqueId,
    pub requester: OpaqueId,
    pub plan_id: OpaqueId,
    pub plan_ref: ArtifactRef,
    pub policy_ref: ArtifactRef,
    pub findings: Vec<String>,
    pub justification: String,
    pub expires_at: Timestamp,
    pub status: WaiverStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<OpaqueId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_ref: Option<ArtifactRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_request_ref: Option<ArtifactRef>,
    pub evidence: Vec<ArtifactRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    pub mutation_request_id: OpaqueId,
    pub mutation_digest: Digest,
    pub updated_at: Timestamp,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub enum WaiverKind {
    #[serde(rename = "migra.local_waiver")]
    Record,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WaiverApproval {
    pub format_revision: u32,
    pub project_id: OpaqueId,
    pub waiver_request: ArtifactRef,
    pub plan_ref: ArtifactRef,
    pub policy_ref: ArtifactRef,
    pub finding_ids: Vec<String>,
    pub issuer: OpaqueId,
    pub revision: Revision,
    pub expires_at: Timestamp,
    pub evidence: Vec<ArtifactRef>,
    pub revocation_allowed: bool,
}
