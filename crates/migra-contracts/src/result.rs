use crate::{CommandDiagnostic, NextAction, OpaqueId};
use serde::{Deserialize, Serialize};

/// A required wire field whose value may explicitly be JSON null.
///
/// The untagged union is intentional: unlike an optional field, its presence is
/// required by the enclosing schema. Schema validation must precede decoding.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Nullable<T> {
    Value(T),
    Null,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CommandOutcome {
    Succeeded,
    Accepted,
    Incomplete,
    Rejected,
    Failed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EffectStatus {
    None,
    NotStarted,
    Partial,
    Complete,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ConditionStatus {
    NotChecked,
    Satisfied,
    Unsatisfied,
    Unknown,
}

/// Shared transport envelope. `Data` needs a separate command-specific schema.
/// This generic carrier does not declare any command implemented or supported.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("allOf" = [
    {
        "if": {
            "properties": {"outcome": {"enum": ["succeeded", "accepted"]}},
            "required": ["outcome"]
        },
        "then": {"properties": {"command": {"minItems": 1}}}
    },
    {
        "if": {
            "properties": {"command": {"maxItems": 0}},
            "required": ["command"]
        },
        "then": {
            "properties": {
                "outcome": {"const": "rejected"},
                "effect_status": {"const": "none"},
                "condition_status": {"const": "not_checked"},
                "data": {"type": "null"}
            }
        }
    },
    {
        "if": {
            "properties": {"outcome": {"enum": ["failed", "rejected", "incomplete"]}},
            "required": ["outcome"]
        },
        "then": {
            "properties": {
                "diagnostics": {
                    "contains": {
                        "properties": {"severity": {"const": "error"}},
                        "required": ["severity"]
                    }
                }
            }
        }
    }
])))]
pub struct ResultEnvelope<Data> {
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u32,
    #[cfg_attr(feature = "schema", schemars(inner(length(min = 1))))]
    pub command: Vec<String>,
    pub invocation_id: OpaqueId,
    pub request_id: Nullable<OpaqueId>,
    pub outcome: CommandOutcome,
    pub effect_status: EffectStatus,
    pub condition_status: ConditionStatus,
    pub data: Nullable<Data>,
    pub diagnostics: Vec<CommandDiagnostic>,
    pub next_actions: Vec<NextAction>,
}

pub type CliEnvelope<Data> = ResultEnvelope<Data>;
pub type InstallerEnvelope<Data> = ResultEnvelope<Data>;
