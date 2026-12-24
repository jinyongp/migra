//! An immutable management result template names its original catalog commit.
//! New revisions are resolved from that commit, never predicted before CAS.
//! These wire values and consistency checks are not authority/effect proofs.
use crate::{
    ArtifactRef, Digest, Nullable, OpaqueId, Revision, SchemaRef,
    cli::{BindingView, FormatRevisionOne},
    storage::ResourceSubject,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ManagementResultKind {
    #[serde(rename = "migra.management_result")]
    ManagementResult,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ManagementResultCommand {
    EnvCreate,
    EnvUpdate,
    EnvRemove,
    EnvBind,
    EnvUnbind,
    ContextSet,
    ContextClear,
    TargetRegister,
    TargetUpdate,
    TargetRemove,
    ChangeNew,
    ChangeRemove,
}
impl ManagementResultCommand {
    pub fn action(self) -> migra_core::ManagementAction {
        match self {
            Self::EnvCreate | Self::EnvUpdate | Self::EnvRemove => {
                migra_core::ManagementAction::ManageEnvironment
            }
            Self::EnvBind | Self::EnvUnbind => migra_core::ManagementAction::ManageBinding,
            Self::ContextSet | Self::ContextClear => migra_core::ManagementAction::ManageContext,
            Self::TargetRegister | Self::TargetUpdate | Self::TargetRemove => {
                migra_core::ManagementAction::ManageTarget
            }
            Self::ChangeNew | Self::ChangeRemove => migra_core::ManagementAction::EditSource,
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Self::EnvCreate => "env_create",
            Self::EnvUpdate => "env_update",
            Self::EnvRemove => "env_remove",
            Self::EnvBind => "env_bind",
            Self::EnvUnbind => "env_unbind",
            Self::ContextSet => "context_set",
            Self::ContextClear => "context_clear",
            Self::TargetRegister => "target_register",
            Self::TargetUpdate => "target_update",
            Self::TargetRemove => "target_remove",
            Self::ChangeNew => "change_new",
            Self::ChangeRemove => "change_remove",
        }
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ManagementWrittenRecord {
    pub key: ManagementRecordKey,
    pub schema: SchemaRef,
    pub payload: ArtifactRef,
    pub references: Vec<ResourceSubject>,
    pub expected: ManagementExpectedRevision,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagementRecordKey {
    Environment {
        id: OpaqueId,
    },
    EnvironmentName {
        name: String,
    },
    Binding {
        id: OpaqueId,
    },
    BindingName {
        environment_id: OpaqueId,
        resource: String,
    },
    Context {
        id: OpaqueId,
    },
    ContextForWorktree {
        worktree_id: OpaqueId,
    },
    Target {
        id: OpaqueId,
    },
    TargetName {
        name: String,
    },
    Draft {
        id: OpaqueId,
    },
}
impl ManagementRecordKey {
    pub fn native(&self) -> crate::storage::ProjectRecordKey {
        use crate::storage::ProjectRecordKey as K;
        match self {
            Self::Environment { id } => K::Environment { id: id.clone() },
            Self::EnvironmentName { name } => K::EnvironmentName { name: name.clone() },
            Self::Binding { id } => K::Binding { id: id.clone() },
            Self::BindingName {
                environment_id,
                resource,
            } => K::BindingName {
                environment_id: environment_id.clone(),
                resource: resource.clone(),
            },
            Self::Context { id } => K::Context { id: id.clone() },
            Self::ContextForWorktree { worktree_id } => K::ContextForWorktree {
                worktree_id: worktree_id.clone(),
            },
            Self::Target { id } => K::Target { id: id.clone() },
            Self::TargetName { name } => K::TargetName { name: name.clone() },
            Self::Draft { id } => K::Draft { id: id.clone() },
        }
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagementExpectedRevision {
    Absent {},
    Exact { revision: Revision },
}
impl ManagementExpectedRevision {
    pub fn native(&self) -> crate::storage::ExpectedRevision {
        match self {
            Self::Absent {} => crate::storage::ExpectedRevision::Absent {},
            Self::Exact { revision } => crate::storage::ExpectedRevision::Exact {
                revision: revision.clone(),
            },
        }
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ManagementReadCondition {
    pub key: ManagementRecordKey,
    pub expected: ManagementExpectedRevision,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagementRevisionSource {
    Written {
        key: ManagementRecordKey,
    },
    Observed {
        key: ManagementRecordKey,
        revision: Revision,
    },
}
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagementResourceSnapshot {
    Draft {
        id: OpaqueId,
        name: String,
        source_path: crate::domain::VirtualPath,
        source_digest: Digest,
        graph_ids: Vec<OpaqueId>,
    },
    Target {
        id: OpaqueId,
        name: String,
        adapter_id: String,
        connection_ref: String,
        connection_revision: Revision,
        scope_snapshots: Vec<crate::cli::ScopeSnapshot>,
    },
    Binding {
        id: OpaqueId,
        environment_id: OpaqueId,
        resource: String,
        binding: Box<crate::cli::PersistentBinding>,
    },
    Context {
        id: OpaqueId,
        worktree_id: OpaqueId,
        selection: crate::cli::SelectionInput,
    },
    Environment {
        id: OpaqueId,
        name: String,
        bindings: Vec<BindingView>,
    },
    Removed {
        id: OpaqueId,
    },
}
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ManagementResultRecord {
    pub kind: ManagementResultKind,
    pub format_revision: FormatRevisionOne,
    pub project_id: OpaqueId,
    pub request_id: OpaqueId,
    pub operation_id: OpaqueId,
    pub commit_operation_id: OpaqueId,
    pub meaning_digest: Digest,
    pub command: ManagementResultCommand,
    pub input_closure: ArtifactRef,
    pub request_revision: Revision,
    /// Business writes only. The request-completion row is bound separately,
    /// avoiding an artifact/self-digest cycle through its result reference.
    #[cfg_attr(feature = "schema", schemars(length(max = 3)))]
    pub writes: Vec<ManagementWrittenRecord>,
    #[cfg_attr(feature = "schema", schemars(length(max = 4096)))]
    pub read_conditions: Vec<ManagementReadCondition>,
    pub revision: ManagementRevisionSource,
    /// Null is an explicit omitted projection, never an invented empty binding
    /// list. The receipt still resolves the original exact resource revision.
    pub resource: Nullable<ManagementResourceSnapshot>,
}

/// Whether a stored row holds the same document revision. A row keeps the
/// schema digest of the build that wrote it, so only its payload digest proves
/// the bytes.
fn same_schema_revision(left: &SchemaRef, right: &SchemaRef) -> bool {
    left.id == right.id && left.revision == right.revision
}

mod binding;
mod codec;
mod preparation;
pub use binding::{ExpectedManagementResult, FrozenManagementCompletion};
pub use codec::{FrozenManagementResult, ManagementResultCodec};
pub use preparation::{FrozenManagementPreparation, RecoveredManagementPreparation};

#[cfg(test)]
mod tests;

/// Stable v1 child identity; changing it requires a new owner profile. This is
/// an internal storage operation ID, never migration execution authority.
pub fn commit_operation(parent: &OpaqueId) -> Result<OpaqueId, crate::codec::CodecFailure> {
    if parent.0.is_empty() || parent.0.len() > 1_048_576 || parent.0.chars().any(char::is_control) {
        return Err(crate::commands::CodecErrorCode::InvalidValue.into());
    }
    let digest = crate::codec::canonical_json(
        "migra/management-commit/1/jcs-rfc8785-v1",
        &serde_json::json!({"operation":parent.0}),
    )
    .map_err(|cause| crate::codec::CodecFailure::from(cause.code))?
    .digest;
    Ok(OpaqueId(format!("management:{}", &digest.0[7..])))
}

pub fn draft_view_revision(
    revision: &Revision,
    source_digest: &Digest,
) -> Result<Revision, crate::codec::CodecFailure> {
    let value = crate::codec::canonical_json(
        "migra/draft-view/1/jcs-rfc8785-v1",
        &serde_json::json!({"revision": revision, "source_digest": source_digest}),
    )
    .map_err(|cause| crate::codec::CodecFailure::from(cause.code))?;
    Ok(Revision(format!("draft:{}", &value.digest.0[7..])))
}

/// Stable record identity for a newly reserved worktree preference. This is
/// address derivation, never worktree registration or execution authority.
pub fn context_identity(
    project: &OpaqueId,
    worktree: &OpaqueId,
    operation: &OpaqueId,
) -> Result<OpaqueId, crate::codec::CodecFailure> {
    for value in [project, worktree, operation] {
        crate::raw_core::identity::<migra_core::identity::Operation>(value)?;
    }
    let digest = crate::codec::canonical_json("migra/worktree-context-id/1/jcs-rfc8785-v1", &serde_json::json!({"project_id": project, "worktree_id": worktree, "operation_id": operation}))
        .map_err(|cause| crate::codec::CodecFailure::from(cause.code))?.digest;
    Ok(OpaqueId(format!("context:{}", &digest.0[7..])))
}
