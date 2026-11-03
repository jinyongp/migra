use crate::{Revision, SchemaRef};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Program {
    #[serde(rename = "migra")]
    Migra,
    #[serde(rename = "migra-install")]
    MigraInstall,
}

/// An advisory action, never an authorization token or an automatic instruction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NextAction {
    pub program: Program,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), inner(length(min = 1))))]
    pub command: Vec<String>,
    pub arguments: Vec<String>,
    pub required_inputs: Vec<RequiredRecoveryInput>,
    pub expected_revisions: Vec<RecoveryRevision>,
    pub effects: Vec<EffectSpec>,
    pub permissions: Vec<PermissionSpec>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RequiredRecoveryInput {
    pub field: String,
    pub schema: SchemaRef,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecoveryRevision {
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub resource: String,
    pub revision: Revision,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EffectSpec {
    pub kind: EffectKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub resource_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub conditional_on: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EffectKind {
    StaticRead,
    LocalRead,
    LocalWrite,
    NetworkRead,
    TargetRead,
    TargetWrite,
    ProcessStart,
    ServiceStart,
    StorageDelete,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PermissionSpec {
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub resource_path: Option<String>,
    pub scope: PermissionScope,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PermissionScope {
    Project,
    Host,
    Target,
    Trust,
}
