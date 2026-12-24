//! Source definitions for migra wire contracts.
//!
//! Wire definitions and offline protocol codecs. This crate does not execute
//! migrations or initialize providers. Schema checks precede typed decoding;
//! Serde derives alone are not semantic validation. Schema generation is optional.

#![forbid(unsafe_code)]

pub mod assessment;
pub mod catalog;
pub mod classifier;
pub mod cli;
pub mod codec;
pub mod commands;
pub mod diagnostic;
pub mod diagnostic_archive;
pub mod diagnostics;
pub mod document_codec;
pub mod documents;
pub mod domain;
pub mod environment_records;
pub mod error_mapping;
pub mod execution;
pub mod execution_record_codec;
pub mod external_history;
pub mod failure_scenarios;
pub mod foundation;
pub mod initialization_journal;
pub mod installer;
pub mod management_result;
pub mod native_writer;
pub mod output;
pub mod output_policy;
pub mod plan_collection;
pub mod postgres;
pub mod project_creation;
pub mod protocol;
pub mod raw_core;
pub mod recovery;
mod references;
pub mod registry;
pub mod release;
pub mod result;
pub mod semantic_json;
pub mod sql_source;
pub mod sqlite;
pub mod storage;
pub mod storage_codec;
pub mod text;
pub mod waiver;
pub mod worker;
pub mod worktree_links;

pub use assessment::*;
pub use diagnostic::*;
pub use output::*;
pub use recovery::*;
pub use result::*;

use serde::{Deserialize, Serialize};

/// An opaque wire identifier. Meaning-specific core identity types are separate.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OpaqueId(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[^\x00-\x1F\x7F-\x9F]+$"))
    )]
    pub String,
);

/// Equality token issued by one authority, not a sortable version number.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Revision(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[^\x00-\x1F\x7F-\x9F]+$"))
    )]
    pub String,
);

/// A digest whose domain is fixed by the containing kind/schema/profile.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Digest(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^sha256:[0-9a-f]{64}$"))
    )]
    pub String,
);

/// Exact unsigned 64-bit decimal text, including the upper bound.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UInt64Decimal(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(
            pattern = r"^(0|[1-9][0-9]{0,18}|1[0-7][0-9]{18}|18[0-3][0-9]{17}|184[0-3][0-9]{16}|1844[0-5][0-9]{15}|18446[0-6][0-9]{14}|184467[0-3][0-9]{13}|1844674[0-3][0-9]{12}|184467440[0-6][0-9]{10}|1844674407[0-2][0-9]{9}|18446744073[0-6][0-9]{8}|1844674407370[0-8][0-9]{6}|18446744073709[0-4][0-9]{5}|184467440737095[0-4][0-9]{4}|18446744073709550[0-9]{3}|18446744073709551[0-5][0-9]{2}|1844674407370955160[0-9]|1844674407370955161[0-4]|18446744073709551615)$"
        ))
    )]
    pub String,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ArtifactRef {
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub format_revision: u32,
    pub digest: Digest,
    pub byte_length: UInt64Decimal,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlobRef {
    pub digest: Digest,
    pub byte_length: UInt64Decimal,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SchemaRef {
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub id: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub revision: u32,
    pub digest: Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EvidenceRef {
    pub artifact: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub subject: String,
    pub coverage_digest: Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReconcileKey {
    pub authority: ArtifactRef,
    pub operation_id: OpaqueId,
    pub request_id: OpaqueId,
    pub meaning_digest: Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HistoryKey {
    pub physical_target_id: OpaqueId,
    pub target_incarnation: OpaqueId,
    pub project_id: OpaqueId,
    pub scope_id: OpaqueId,
    pub graph_id: OpaqueId,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RuntimeProfileRef {
    pub id: OpaqueId,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub revision: u32,
    pub digest: Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BindingIdentity {
    DatabaseGraph {
        history: HistoryKey,
        scope_revision: Revision,
        graph_revision: Revision,
    },
    DatabaseScope {
        physical_target_id: OpaqueId,
        incarnation: OpaqueId,
        project_id: OpaqueId,
        scope_id: OpaqueId,
        scope_revision: Revision,
        graphs: Vec<GraphRevision>,
    },
    Storage {
        authority: ArtifactRef,
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        namespace: String,
        revision: Revision,
    },
    Resource {
        identity_schema: SchemaRef,
        identity: ArtifactRef,
        authority: ArtifactRef,
        revision: Revision,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GraphRevision {
    pub graph_id: OpaqueId,
    pub graph_revision: Revision,
}
