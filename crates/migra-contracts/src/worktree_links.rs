//! Private host-local worktree association and its original mutation receipts.
use crate::{ArtifactRef, Digest, OpaqueId, Revision, cli::AbsolutePath};
use serde::{Deserialize, Serialize};

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub project: OpaqueId,
    pub anchor: ArtifactRef,
    pub primary_root: AbsolutePath,
    pub source_root: OpaqueId,
    pub worktree: OpaqueId,
    pub path: AbsolutePath,
    pub revision: Revision,
    pub linked: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub id: OpaqueId,
    pub meaning: Digest,
    pub result: Link,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkCatalog {
    pub host: OpaqueId,
    pub links: Vec<Link>,
    pub requests: Vec<Receipt>,
}
