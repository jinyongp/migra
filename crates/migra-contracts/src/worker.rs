//! Host-owned local runner enrollment and original detached-job records.
use crate::{
    ArtifactRef, Digest, OpaqueId, Revision, domain::Timestamp, storage::RuntimeRequirement,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub runner: OpaqueId,
    pub project: OpaqueId,
    pub worktree: OpaqueId,
    pub declared_profile: ArtifactRef,
    pub runtime: RuntimeRequirement,
    pub valid_until: Timestamp,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub run: OpaqueId,
    pub request: OpaqueId,
    pub meaning: Digest,
    pub plan: ArtifactRef,
    pub runtime: ArtifactRef,
    pub runner: OpaqueId,
    pub policy: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    pub assignment: Assignment,
    pub generation: Revision,
    pub run_revision: Revision,
    pub accepted_at: Timestamp,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub runner: OpaqueId,
    pub policy: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Presence {
    pub probe: Probe,
    pub generation: Revision,
    pub observed_at: Timestamp,
}
