//! Native installer protocol. No request permits an arbitrary download URL/root.
use crate::release::*;
use crate::{ArtifactRef, Digest, Nullable, OpaqueId, ResultEnvelope, Revision};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("allOf" = [
    {"if":{"properties":{"command":{"const":["install"]}},"required":["command"]},"then":{"properties":{"body":{"required":["source"]}}}},
    {"if":{"properties":{"command":{"const":["list"]}},"required":["command"]},"then":{"properties":{"body":{"not":{"anyOf":[{"required":["source"]},{"required":["installation_id"]}]}}}}},
    {"if":{"properties":{"command":{"const":["activate"]}},"required":["command"]},"then":{"properties":{"body":{"required":["installation_id","if_revision"]}}}}
])))]
pub struct InstallerRequest {
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u32,
    pub command: InstallerCommand,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub request_id: Option<OpaqueId>,
    pub body: InstallerBody,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InstallerCommand {
    Install([InstallCommandWord; 1]),
    List([ListCommandWord; 1]),
    Activate([ActivateCommandWord; 1]),
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InstallCommandWord {
    Install,
}
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ListCommandWord {
    List,
}
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ActivateCommandWord {
    Activate,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InstallerBody {
    Install(InstallInput),
    Activate(ActivateInput),
    List(InstallListInput),
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("allOf" = [
    {"if":{"not":{"anyOf":[{"properties":{"activate":{"const":true}},"required":["activate"]},{"properties":{"update":{"const":true}},"required":["update"]}]}},"then":{"not":{"required":["expected_selection_revision"]}}},
    {"not":{"properties":{"activate":{"const":true},"update":{"const":true}},"required":["activate","update"]}}
])))]
pub struct InstallInput {
    pub source: InstallSourceInput,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub install_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub bin_dir: Option<String>,
    #[serde(default)]
    pub activate: bool,
    #[serde(default)]
    pub update: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub expected_selection_revision: Option<Revision>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InstallSourceInput {
    Version {
        version: ExactVersion,
    },
    Bundle {
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        bundle: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        bundle_sha256: Option<Digest>,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InstallListInput {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub install_root: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ActivateInput {
    pub installation_id: OpaqueId,
    pub if_revision: Revision,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub install_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub bin_dir: Option<String>,
}

/// Reuses the single carrier while fixing installer command/data associations.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("allOf" = [
    {"if":{"properties":{"outcome":{"enum":["succeeded","accepted"]}},"required":["outcome"]},"then":{"properties":{"command":{"enum":[["install"],["list"],["activate"]]}}}},
    {"if":{"properties":{"command":{"const":["install"]}},"required":["command"]},"then":{"properties":{"data":{"required":["installation_status","activation_status","staging_evidence"]}}}},
    {"if":{"properties":{"command":{"const":["list"]}},"required":["command"]},"then":{"properties":{"data":{"required":["installations","catalog_revision","scope"]}}}},
    {"if":{"properties":{"command":{"const":["activate"]}},"required":["command"]},"then":{"properties":{"data":{"required":["installation_id","selection","activation_status"]}}}}
])))]
pub struct InstallerEnvelope(pub ResultEnvelope<InstallerData>);

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InstallerData {
    Install(InstallData),
    Activate(ActivateData),
    List(InstallListData),
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InstallationStatus {
    NotCreated,
    Installed,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ActivationStatus {
    NotRequested,
    Activated,
    AlreadySelected,
    Rejected,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ActivateStatus {
    Activated,
    AlreadySelected,
    Rejected,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("allOf" = [
    {"if":{"properties":{"installation_status":{"const":"installed"}},"required":["installation_status"]},"then":{"properties":{
        "installation_id":{"not":{"type":"null"}},"version":{"not":{"type":"null"}},"target":{"not":{"type":"null"}},
        "digest":{"not":{"type":"null"}},"archive_digest":{"not":{"type":"null"}},"executable_digest":{"not":{"type":"null"}},
        "executable_path":{"not":{"type":"null"}},"release_manifest_ref":{"not":{"type":"null"}},"release_manifest_path":{"not":{"type":"null"}}
    }}},
    {"if":{"properties":{"activation_status":{"enum":["activated","already_selected"]}},"required":["activation_status"]},"then":{"properties":{"installation_status":{"const":"installed"},"selection_revision":{"not":{"type":"null"}}}}},
    {"if":{"anyOf":[{"properties":{"installation_status":{"const":"unknown"}},"required":["installation_status"]},{"properties":{"activation_status":{"const":"unknown"}},"required":["activation_status"]}]},"then":{"properties":{"recovery":{"not":{"type":"null"}}}}}
])))]
pub struct InstallData {
    pub installation_id: Nullable<OpaqueId>,
    pub version: Nullable<ExactVersion>,
    pub target: Nullable<NativeTarget>,
    pub digest: Nullable<Digest>,
    pub archive_digest: Nullable<Digest>,
    pub executable_digest: Nullable<Digest>,
    pub executable_path: Nullable<AbsolutePath>,
    pub release_manifest_ref: Nullable<ReleaseManifestIdentity>,
    pub release_manifest_path: Nullable<AbsolutePath>,
    pub installation_status: InstallationStatus,
    pub activation_status: ActivationStatus,
    pub selection_revision: Nullable<Revision>,
    pub previous_selection: Nullable<SelectionRecord>,
    pub replayed: bool,
    pub staging_evidence: Vec<ArtifactRef>,
    pub recovery: Nullable<RecoveryHint>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ActivateData {
    pub installation_id: OpaqueId,
    pub activation_status: ActivateStatus,
    pub selection: Nullable<SelectionRecord>,
    pub previous_selection: Nullable<SelectionRecord>,
    pub recovery: Nullable<RecoveryHint>,
}

pub type InstallListData = InstallationList;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecoveryHint {
    pub request_id: OpaqueId,
    pub operation_id: Nullable<OpaqueId>,
    pub evidence_refs: Vec<ArtifactRef>,
    pub reconcile_key: String,
}
