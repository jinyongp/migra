//! Command-specific wire records. Dispatch and rendering are intentionally absent.

use crate::commands::{CommandSpec, CommandSupport, SchemaDocument};
use crate::domain::FixedRuntimeProfileRef as RuntimeProfileRef;
use crate::release::{
    CliPin, ExactVersion, FullCommitId, InstallationRecord, NativeTarget, PinSummary, ProfileRef,
    RelativePath, ReleaseManifestIdentity,
};
use crate::storage::StoredClosure;
use crate::{
    ArtifactRef, BlobRef, CommandDiagnostic, Digest, EffectSpec, EffectStatus, HistoryKey,
    Nullable, OpaqueId, PermissionSpec, Revision, SchemaRef, UInt64Decimal,
};
use serde::{Deserialize, Serialize};

pub use crate::domain::Timestamp;
pub use crate::release::AbsolutePath;

macro_rules! records {
    ($($(#[$record_attr:meta])* $name:ident { $($(#[$field_attr:meta])* $field:ident : $ty:ty),* $(,)? } optional { $($(#[$optional_attr:meta])* $optional:ident : $optional_ty:ty),* $(,)? })*) => {$ (
        #[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
        #[serde(deny_unknown_fields)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        $(#[$record_attr])*
        pub struct $name {
            $($(#[$field_attr])* pub $field: $ty,)*
            $($(#[$optional_attr])*
              #[serde(skip_serializing_if = "Option::is_none")]
              #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
              pub $optional: Option<$optional_ty>,)*
        }
    )*};
}

macro_rules! values {
    ($($name:ident { $($variant:ident),* $(,)? })*) => {$ (
        #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(rename_all = "snake_case")]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum $name { $($variant),* }
    )*};
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PathInput(
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[^\x00]+$")))] pub String,
);

/// The SQLx ledger of an adoption: the PostgreSQL schema that holds
/// `_sqlx_migrations` (SQLite uses `main`) and the migration files to compare.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SqlxHistoryInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("not" = {"type":"null"}), length(min = 1, max = 63))
    )]
    pub schema: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub migrations_dir: Option<PathInput>,
}

/// The Wrangler 4.147.0 configuration whose D1 binding names the adopted
/// database, its migration files and its `d1_migrations` ledger.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WranglerHistoryInput {
    /// `wrangler.toml`, `wrangler.json` or `wrangler.jsonc`.
    pub config_path: PathInput,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 256)))]
    pub binding: String,
    /// The Wrangler environment; omission selects the root configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("not" = {"type":"null"}), length(min = 1, max = 256))
    )]
    pub env: Option<String>,
    /// The deploy manifest of the reviewed deployment of these files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub applied_manifest_path: Option<PathInput>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DurationInput(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^[1-9][0-9]*(ms|s|m|h|d)$"))
    )]
    pub String,
);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AlwaysTrue(#[cfg_attr(feature = "schema", schemars(extend("const" = true)))] pub bool);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AlwaysFalse(#[cfg_attr(feature = "schema", schemars(extend("const" = false)))] pub bool);

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CliRequest<Input> {
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u32,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), inner(length(min = 1))))]
    pub command: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub request_id: Option<OpaqueId>,
    pub body: Input,
}

records! {
    InvocationOptions { output: crate::OutputMode, color: ColorMode, no_input: bool, interactive: bool, quiet: bool }
        optional { wait_timeout: DurationInput, project: PathInput, config: PathInput }
    Empty {} optional {}
    ExpectedInput { if_revision: Revision } optional {}
    CreateInput { expected: ExpectedAbsent } optional {}
    PageInput {} optional { limit: PositiveLimit, cursor: OpaqueId }
    ReadScope { project_id: Nullable<OpaqueId>, target_ids: Vec<OpaqueId>, complete_for_requested_scope: bool, omitted: Vec<OmittedScope> } optional {}
    OmittedScope { reason: String, scope_ref: String } optional {}
    GateResult { checks: Vec<CheckResult>, checked_layers: Vec<String>, unchecked_layers: Vec<UncheckedLayer> } optional {}
    UncheckedLayer { layer: String, reason: String } optional {}
    CheckResult { code: String, status: crate::ConditionStatus, subject_ref: String, evidence_refs: Vec<ArtifactRef>, diagnostics: Vec<CommandDiagnostic> } optional {}
    FileResult { path: AbsolutePath, blob: BlobRef, kind: String, created: bool, source_ref: Nullable<ArtifactRef> } optional {}
    #[derive(Default)] SelectionInput {} optional { env: String, target: OpaqueId, scope: OpaqueId, graph: OpaqueId, binding: OpaqueId }
    FilterInput { selection: SelectionInput, page: PageInput } optional {}
    TypedValues { entries: Vec<crate::domain::CompileInput> } optional {}
    SelectionSource { field: String, origin: SelectionOrigin, source_ref: String } optional {}
    SelectionResolved {
        requested: SelectionInput, sources: Vec<SelectionSource>, project_id: OpaqueId,
        environment_id: Nullable<OpaqueId>, binding_id: Nullable<OpaqueId>, binding_revision: Nullable<Revision>,
        goal_revision: Nullable<Revision>, target_ref: OpaqueId, target_binding_revision: Revision,
        adapter_id: String, adapter_digest: Digest, connection_revision: Revision,
        physical_target_id: Nullable<OpaqueId>, target_incarnation: Nullable<OpaqueId>, identity_evidence_ref: Nullable<ArtifactRef>,
        scope_id: OpaqueId, scope_revision: Revision, scope_digest: Digest, resolved_extent: Nullable<ArtifactRef>,
        graph_id: Nullable<OpaqueId>, graph_revision: Nullable<Revision>, graph_digest: Nullable<Digest>,
        goal_ref: Nullable<ArtifactRef>, goal_digest: Nullable<Digest>
    } optional {}
    ResourceSelectionView {
        resource: String, adapter_id: String, descriptor: ArtifactRef, runtime_profile: RuntimeProfileRef,
        binding_ref: ArtifactRef, observed_identity: Nullable<ArtifactRef>, management_scope: Nullable<ArtifactRef>,
        graph_id: Nullable<OpaqueId>, goal: Nullable<ArtifactRef>
    } optional {}
}

pub type RecoveryHint = crate::NextAction;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Nullable<OpaqueId>,
    pub observed_at: Timestamp,
    pub scope: ReadScope,
    pub ordering: String,
    pub consistency: ReadConsistency,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MutationResult<T> {
    pub resource: Nullable<T>,
    pub revision: Nullable<Revision>,
    pub disposition: MutationDisposition,
    pub replayed: bool,
    pub receipt_ref: Nullable<ArtifactRef>,
    pub recovery: Nullable<RecoveryHint>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Removed {
    pub id: OpaqueId,
    pub removed: AlwaysTrue,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PositiveLimit(#[cfg_attr(feature = "schema", schemars(range(min = 1)))] pub u32);

values! {
    ColorMode { Auto, Always, Never }
    MutationDisposition { Committed, Unchanged, Rejected, Unknown }
    SelectionOrigin { Flag, Input, TargetsFile, EnvironmentBinding, UniqueDeclaration, WorktreeContext }
    DocumentKind { Project, Fragment, Change, TestSuite, Values, Targets, Ir, Candidate, Plan, Lock, Adapter }
    SchemaOrigin { Builtin, ExplicitVersion }
    Shell { Bash, Zsh, Fish, Powershell, Elvish }
    ContextOrigin { Explicit, Worktree, Absent }
    Packaging { Builtin, Stdio }
    WriterExecution { NotRequired, RequiredNotAuthorized, Completed, Unknown }
    OutputAvailability { NotRequired, Available, Unavailable, Unknown }
    MeaningChange { Added, Removed, Replaced }
    DependencyKind { Schema, Compiler, Writer, Operation, Runtime }
    AuthorityState { Initialized, Uninitialized, Unavailable, Unknown }
    AuthorizedAction { Observe, Initialize, Apply, SqlFiles, Roles }
    HistorySchemaState { Current, Drift, Unknown }
    HistorySourceState { Archived, Current, LedgerDrift, ExternalAdvance, Unknown }
    HistoryLayout { Entries, Checkpoint }
    WranglerApproval { ObservedOnly, Matched }
    WranglerApplyMode { Online, Maintenance }
    ExternalFileMode { Online, Maintenance, Unspecified }
    CascadeAction { Cascade, SetNull, SetDefault }
    WranglerSchemaBasis { Replayed, Snapshot }
    RunStatus { Accepted, Running, Paused, Succeeded, Failed, CancelRequested, Cancelled, Unknown }
    PublicEffectStatus { NotStarted, Running, Committed, RolledBack, Failed, Unknown }
    WaitUntil { Completed }
    RequestDisposition { Accepted, Committed, Rejected, Unknown }
    WorkerState { Declared, Ready, Serving, Stopped, Unavailable, Unknown }
    ArtifactOrigin { Imported, Built, Restored }
    LocationKind { Hot, Archive }
    Availability { Available, Unavailable, Unknown }
    SquashLifecycle { Prepared, Published, Retired }
    WaiverStatus { Requested, Issued, Revoked, Expired }
    PolicyDecision { Allow, Deny, Unknown }
    ReportRender { Json, Markdown, Html }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SquashMode {
    #[default]
    Package,
    Optimize,
    Bootstrap,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReadConsistency {
    Snapshot { revision: Revision },
    Live { generation: Revision },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ExpectedAbsent {
    Absent,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanRefInput {
    Stored { plan_id: OpaqueId },
    File { plan_file: PathInput },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ArtifactInput {
    Exact {
        artifact: ArtifactRef,
    },
    Registered {
        id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        expected_revision: Option<Revision>,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceInput {
    File { source_file: PathInput },
    Registered { source_ref: OpaqueId },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ValuesInput {
    File { values_file: PathInput },
    Inline { values: TypedValues },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BoundSelectionView {
    Database {
        selection: Box<SelectionResolved>,
    },
    Resources {
        project_id: OpaqueId,
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        bindings: Vec<ResourceSelectionView>,
    },
    Storage {
        store: ArtifactRef,
        expected_catalog_revision: Revision,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("allOf" = [{
    "if":{"properties":{"type":{"const":"document"},"kind":{"not":{"const":"project"}}},"required":["type","kind"]},
    "then":{"required":["document_version"]}
}])))]
pub enum SchemaInput {
    Index,
    Command {
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        path: Vec<String>,
    },
    Document {
        kind: DocumentKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        document_version: Option<PositiveLimit>,
    },
    Operation {
        operation_type: String,
        operation_version: PositiveLimit,
    },
}

records! {
    SchemaData { selection: SchemaInput, #[cfg_attr(feature = "schema", schemars(length(min = 1)))] entries: Vec<SchemaDocument>, command_spec: Nullable<CommandSpec>, source_profile: Nullable<ProfileRef>, locked: bool, origin: SchemaOrigin } optional {}
    VersionData { product: ProductName, version: ExactVersion, target: NativeTarget, release_manifest_ref: Nullable<ReleaseManifestIdentity>, executable_digest: Digest, source_commit: FullCommitId, build_profile: ProfileRef } optional {}
    UpdateInput {} optional { assets_dir: String, update_sha256: Digest }
    UpdateData { previous_version: ExactVersion, version: ExactVersion, executable_digest: Digest, changed: bool } optional {}
    #[cfg_attr(feature = "schema", schemars(extend("allOf" = [{"if":{"properties":{"selection":{"minProperties":1}},"required":["selection"]},"then":{"properties":{"live":{"const":true}},"required":["live"]}}])))]
    CapabilityInput { #[serde(default)] live: bool, #[serde(default)] selection: SelectionInput } optional {}
    CapabilityData { r#static: Vec<StaticCapabilityView>, live: Nullable<LiveCapabilityView> } optional {}
    StaticCapabilityView { id: String, revision: PositiveLimit, support: CommandSupport, limitations: Vec<String> } optional {}
    LiveCapabilityView { selection: BoundSelectionView, observed_at: Timestamp, profile: ProfileRef, checks: Vec<CheckResult>, coverage_ref: ArtifactRef } optional {}
    CompletionInput { shell: Shell } optional {}
    CompletionData { shell: Shell, content: String, installed: AlwaysFalse } optional {}
    HelpInput { path: Vec<String> } optional {}
    HelpData { path: Vec<String>, text: String, specs: Vec<CommandSpec> } optional {}
    InitInput {} optional { directory: PathInput, project_id: OpaqueId, name: String, replace_request_id: OpaqueId, if_revision: Revision }
    InitData { project_id: OpaqueId, files: Vec<FileResult>, config_revision: Revision, lock_revision: Nullable<Revision>, execution_eligible: bool, missing_pins: Vec<String> } optional {}
    DoctorInput { #[serde(default)] live: bool, #[serde(default)] selection: SelectionInput } optional {}
    DoctorData { gate: GateResult, observations: Vec<ArtifactRef>, repairs_performed: AlwaysFalse } optional {}
    EnvironmentView { id: OpaqueId, name: String, revision: Revision, bindings: Vec<BindingView> } optional {}
    EnvShowInput { env: String } optional {}
    EnvCreateInput { name: String } optional {}
    EnvUpdateInput { env: String, if_revision: Revision, name: String } optional {}
    EnvRemoveInput { env: String, if_revision: Revision } optional {}
    EnvUnbindInput { env: String, resource: String, if_revision: Revision } optional {}
    TargetView { id: OpaqueId, name: String, adapter_id: String, connection_ref: String, connection_revision: Revision, scope_refs: Vec<OpaqueId>, revision: Revision, scope_snapshots: Vec<ScopeSnapshot>, observed_identity: Nullable<PhysicalIdentityView> } optional { record_ref: ArtifactRef }
    ScopeSnapshot { id: OpaqueId, revision: Revision, digest: Digest } optional {}
    PhysicalIdentityView { physical_target_id: OpaqueId, target_incarnation: OpaqueId, evidence_ref: ArtifactRef, observed_at: Timestamp } optional {}
    TargetShowInput { target: OpaqueId } optional {}
    TargetRegisterInput { name: String, adapter: String, connection_ref: String, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] scope_refs: Vec<OpaqueId> } optional {}
    #[cfg_attr(feature = "schema", schemars(extend("anyOf" = [{"required":["name"]},{"required":["connection_ref"]},{"required":["scope_refs"]}])))]
    TargetUpdateInput { target: OpaqueId, if_revision: Revision } optional { connection_ref: String, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] scope_refs: Vec<OpaqueId>, name: String }
    TargetRemoveInput { target: OpaqueId, if_revision: Revision } optional {}
    /// What this home may do with one database. The secret, certificate,
    /// directory and D1 identifiers keep their value when left out and the
    /// registration is unchanged. The permissions, their end and the address
    /// are always the ones given here.
    TargetAuthorizeInput { selection: SelectionInput, #[serde(default)] allow_initialize: bool, #[serde(default)] allow_apply: bool, #[serde(default)] allow_roles: bool } optional { allow_sql_files: String, secret_file: PathInput, ca_file: PathInput, address: String, root: PathInput, account_id: String, database_id: String, valid_for: DurationInput }
    /// `other_graphs` may still run changes until the same time.
    /// `missing_from_history` is set when the database has a history of this
    /// project that a scope plan has yet to extend with this scope or graph.
    TargetAuthorizationView { target_id: OpaqueId, scope_id: OpaqueId, graph_id: OpaqueId, physical_target_id: OpaqueId, target_incarnation: Nullable<OpaqueId>, authority_state: AuthorityState, #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] allowed: Vec<AuthorizedAction>, valid_until: Timestamp, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] other_graphs: Vec<OpaqueId>, missing_from_history: bool } optional { sql_file_table: SqlFileTable }
    SqlFileTable { schema: String, table: String } optional {}
    ContextView { worktree_id: OpaqueId, selection: SelectionInput, revision: Nullable<Revision>, origin: ContextOrigin } optional {}
    ContextSetInput { selection: SelectionInput } optional { if_revision: Revision }
    ContextClearInput { if_revision: Revision } optional {}
    WorktreeLinkInput { source_root: PathInput } optional { if_revision: Revision }
    WorktreeUnlinkInput { worktree_id: OpaqueId, if_revision: Revision } optional {}
    WorktreeView { worktree_id: OpaqueId, source_root: OpaqueId, path: AbsolutePath, revision: Nullable<Revision>, linked: bool, primary: bool } optional {}
    WorktreeListData { project_id: OpaqueId, worktrees: Vec<WorktreeView> } optional {}
    RemovalPayload { previous: ArtifactRef, request_id: OpaqueId, operation_id: OpaqueId, #[cfg_attr(feature = "schema", schemars(length(min = 1)))] evidence_refs: Vec<ArtifactRef> } optional {}
    AdapterView { id: String, version: ExactVersion, descriptor_ref: ArtifactRef, packaging: Packaging, runtime_profile: ProfileRef, installed: bool, installation_ref: Nullable<ArtifactRef>, locked: bool, trust: crate::ConditionStatus } optional { adoption: AdapterAdoptionView }
    AdapterAdoptionView { #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] capabilities: Vec<String>, history_sources: Vec<HistorySourceView>, status: crate::ConditionStatus } optional {}
    HistorySourceView { source_type: String, #[cfg_attr(feature = "schema", schemars(range(min = 1)))] format_revision: u32 } optional {}
    AdapterShowInput { adapter_id: String } optional { version: ExactVersion }
    AdapterCheckInput {} optional { adapter_id: String, lock_file: PathInput }
    AdapterInstallData { adapters: Vec<AdapterView>, materialized: Vec<BlobRef>, reused: Vec<BlobRef>, missing: Vec<BlobRef>, receipt_ref: Nullable<ArtifactRef> } optional {}
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ProductName {
    #[serde(rename = "migra")]
    Migra,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BindingView {
    Database {
        id: OpaqueId,
        resource: String,
        target_ref: OpaqueId,
        scope_ref: OpaqueId,
        graph_ref: OpaqueId,
        goal_ref: Nullable<ArtifactRef>,
        revision: Revision,
    },
    Resource {
        id: OpaqueId,
        resource: String,
        binding_ref: ArtifactRef,
        binding_revision: Revision,
        profile: Box<RuntimeProfileRef>,
        goal_ref: Nullable<ArtifactRef>,
        revision: Revision,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EnvBindInput {
    Database {
        env: String,
        resource: String,
        target: OpaqueId,
        scope: OpaqueId,
        graph: OpaqueId,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        goal: Option<ArtifactInput>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        if_revision: Option<Revision>,
    },
    ExistingResource {
        env: String,
        resource: String,
        binding_ref: ArtifactInput,
        binding_revision: Revision,
        profile: Box<RuntimeProfileRef>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        goal: Option<ArtifactInput>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        if_revision: Option<Revision>,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AdapterInstallInput {
    Locked {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        lock_file: Option<PathInput>,
    },
    Bundle {
        bundle: PathInput,
    },
}

records! {
    DraftView { id: OpaqueId, name: String, revision: Revision, source: SourceInput, source_digest: Digest, graph_ids: Vec<OpaqueId>, candidate_refs: Vec<ArtifactRef> } optional { base_candidate: ArtifactRef }
    ChangeShowInput { draft: OpaqueId } optional {}
    ChangeNewInput { name: String } optional { source_file: PathInput }
    ChangeEditInput { draft: OpaqueId, if_revision: Revision, edit: ChangeEdit } optional {}
    SourceEdit { start_byte: UInt64Decimal, end_byte: UInt64Decimal, replacement_utf8: String } optional {}
    ChangeRebaseInput { draft: OpaqueId, if_revision: Revision, onto: ArtifactInput } optional {}
    ChangeSplitInput { draft: OpaqueId, if_revision: Revision, #[cfg_attr(feature = "schema", schemars(length(min = 1)))] parts: Vec<SplitPart> } optional {}
    SplitPart { name: String, source_file: PathInput } optional {}
    ChangeSplitData { original: OpaqueId, original_revision: Revision, drafts: Vec<DraftView>, disposition: MutationDisposition, receipt_ref: Nullable<ArtifactRef>, recovery: Nullable<RecoveryHint> } optional {}
    ChangeRemoveInput { draft: OpaqueId, if_revision: Revision } optional {}
    BuildInput { draft: OpaqueId, if_revision: Revision } optional { graph: OpaqueId, params: ValuesInput, execute_writer: String }
    BuildData { candidate: Nullable<ArtifactRef>, source_snapshot: ArtifactRef, compile_attempt_id: OpaqueId, graph_id: OpaqueId, writer_execution: WriterExecution, diagnostics: Vec<CommandDiagnostic>, output_availability: OutputAvailability, replayed: bool, receipt_ref: Nullable<ArtifactRef> } optional {}
    SourceComposeInput { source: SourceInput } optional {}
    SourceCheckInput { source: SourceInput } optional {}
    SourceShowInput { source: SourceInput } optional {}
    SourceData { snapshot_ref: ArtifactRef, fragments: Vec<ArtifactRef>, normalized_manifest: ArtifactRef, source_map: ArtifactRef, gate: GateResult, dynamic_requirements: Vec<DynamicRequirement> } optional {}
    DynamicRequirement { writer_id: String, required_capabilities: Vec<String> } optional {}
    DocumentCheckInput { source_file: PathInput } optional {}
    DocumentFormatInput { source_file: PathInput, mode: DocumentFormatMode } optional {}
    DocumentUpgradeInput { source_file: PathInput, to_version: PositiveLimit, out: PathInput } optional {}
    DocumentCheckData { kind: String, source_revision: Revision, source_profile: ProfileRef, schema: SchemaRef, locked: bool, gate: GateResult } optional {}
    DocumentFormatData { source_revision: Revision, formatter_profile: ProfileRef, changed: bool, content: Nullable<String>, written_revision: Nullable<Revision>, semantic_digest_before: Digest, semantic_digest_after: Digest } optional {}
    DocumentUpgradeData { source_revision: Revision, source_profile: ProfileRef, target_profile: ProfileRef, output: Nullable<FileResult>, semantic_diff: Vec<MeaningDiff>, losses: Vec<CommandDiagnostic>, proposed_lock: Nullable<ArtifactRef>, original_preserved: AlwaysTrue } optional {}
    MeaningDiff { path: String, change: MeaningChange, before_ref: Nullable<ArtifactRef>, after_ref: Nullable<ArtifactRef>, explanation: String } optional {}
    LockCheckInput { selector: LockSelector } optional {}
    LockUpdateInput { if_revision: Revision, update: LockUpdate } optional {}
    ExactDependency { kind: DependencyKind, id: String, version: String } optional { digest: Digest }
    LockCheckData { lock_revision: Revision, gate: GateResult, required_cli: Nullable<CliPin>, actual_cli: Nullable<VersionData>, local_installations: Vec<InstallationRecord>, locked_closure: Vec<ArtifactRef> } optional {}
    LockUpdateData { mutation: MutationResult<LockView>, diff: Vec<MeaningDiff>, preserved_closure: Vec<ArtifactRef>, pending_pins: Vec<PinSummary> } optional {}
    LockView { r#ref: ArtifactRef, revision: Revision, project_config_schema: SchemaRef, normalizer: ProfileRef, defaults: ProfileRef, cli: Nullable<CliPin>, dependencies: Vec<ArtifactRef> } optional {}
    InspectInput { selection: SelectionInput, #[serde(default)] coverage: Vec<String> } optional { wrangler: WranglerHistoryInput }
    StatusInput { filter: FilterInput, #[serde(default)] live: bool } optional {}
    DiffInput { left: StateRef, right: StateRef } optional {}
    InspectData { selection: BoundSelectionView, observation_ref: ArtifactRef, observed_at: Timestamp, gate: GateResult } optional { adoption_schema_ref: ArtifactRef }
    StatusRow { selection: BoundSelectionView, history_key: Nullable<HistoryKey>, authority_state: AuthorityState, frontier: Vec<ArtifactRef>, coverage: Vec<CheckResult>, unresolved_effects: Vec<OpaqueId>, active_runs: Vec<OpaqueId>, goal: Nullable<ArtifactRef> } optional { adoption_ref: ArtifactRef, external_history: ExternalHistoryView }
    ExternalHistoryView { format_revision: u32, schema_state: HistorySchemaState, sources: Vec<ExternalHistorySourceView> } optional {}
    ExternalHistorySourceView { source_id: String, source_type: String, source_format_revision: u32, evidence_ref: ArtifactRef, provenance: crate::execution::ExternalHistoryProvenance, layout: HistoryLayout, state: HistorySourceState } optional { entry_count: UInt64Decimal, heads: Vec<Vec<String>>, table: crate::execution::LedgerLocation, checksum_matched: bool, wrangler: WranglerSourceView }
    /// The Wrangler binding a source continues: its trust, the last row Migra
    /// knows as applied (`null` before any), and in a fixed plan the file it runs.
    WranglerSourceView { binding_ref: ArtifactRef, trust: WranglerApproval, last_applied: Nullable<WranglerLedgerEntry> } optional { next: WranglerNextFile }
    WranglerLedgerEntry { id: UInt64Decimal, name: String } optional {}
    WranglerNextFile { name: String, sha256: String, mode: ExternalFileMode } optional {}
    DiffData { left: StateRef, right: StateRef, observations: Vec<ArtifactRef>, changes: Vec<MeaningDiff>, has_changes: bool, coverage: GateResult } optional {}
    #[cfg_attr(feature = "schema", schemars(extend("allOf" = [
      {"if":{"properties":{"selection":{"properties":{"type":{"const":"targets"}},"required":["type"]}},"required":["selection"]},"then":{"properties":{"intent":{"properties":{"type":{"enum":["forward","down"]}}}}}},
      {"if":{"properties":{"intent":{"properties":{"type":{"const":"prune"}},"required":["type"]}},"required":["intent"]},"then":{"properties":{"selection":{"properties":{"type":{"const":"storage"}}}}},"else":{"properties":{"selection":{"properties":{"type":{"not":{"const":"storage"}}}}}}}
    ])))]
    PlanCreateInput { intent: PlanIntentInput, #[serde(default)] check: bool, selection: PlanSelectionInput } optional { values: ValuesInput }
    TargetEntry { id: String, target: OpaqueId, scope: OpaqueId, graph: OpaqueId } optional { env: String, binding: OpaqueId, to: ArtifactInput, values: ValuesInput }
    PlanSummary { id: OpaqueId, r#ref: ArtifactRef, intent: String, has_changes: bool, selection: BoundSelectionView, ready: bool, required_permissions: Vec<PermissionSpec>, diagnostics: Vec<CommandDiagnostic> } optional {}
    PlanRecord { kind: PlanRecordKind, #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))] format_revision: u32, project_id: OpaqueId, request_id: OpaqueId, id: OpaqueId, manifest: ArtifactRef, selection: BoundSelectionView, required_permissions: Vec<PermissionSpec>, diagnostics: Vec<CommandDiagnostic>, ready_at_creation: bool } optional {}
    PlanSetEntry { input_id: String, selection: SelectionInput, child: Nullable<PlanSummary>, #[cfg_attr(feature = "schema", schemars(range(max = 8)))] exit_code: u8, diagnostics: Vec<CommandDiagnostic> } optional {}
    PlanShowInput { plan_id: OpaqueId } optional {}
    PlanListInput { page: PageInput } optional {}
    PlanExportInput { plan_id: OpaqueId, out: PathInput } optional {}
    PlanShowData { summary: Nullable<PlanSummary>, core: Nullable<crate::domain::BoundPlanCore>, execution_manifest: Nullable<ArtifactRef>, set: Nullable<Vec<PlanSetEntry>> } optional { adoption: AdoptionView, external_history: ExternalHistoryView, external_file: ExternalFileView, sql_files: SqlFilesView }
    /// The SQL files a PostgreSQL plan runs, with the text it sends.
    SqlFilesView { payload_ref: ArtifactRef, origin_ref: ArtifactRef, source_id: String, direction: crate::postgres::Direction, format: crate::sql_source::FileFormat, files: Vec<SqlFileView>, table: crate::execution::LedgerLocation, version_tables: Vec<crate::sql_source::VersionTable>, search_path: Vec<String>, schema_basis: crate::postgres::SchemaBasis, timeout_seconds: u32 } optional { lock: String }
    SqlFileView { name: String, version: UInt64Decimal, sha256: String, line: UInt64Decimal, statement_count: UInt64Decimal, sql: String, checks: Vec<crate::postgres::MigrationCheck> } optional { reverts: crate::postgres::RevertedFile }
    /// The Wrangler files a plan runs. `files` has all of them in order, and
    /// the fields of a file beside it are those of the last one.
    ExternalFileView { payload_ref: ArtifactRef, source_type: String, file_name: String, sha256: String, mode: ExternalFileMode, approval: WranglerApproval, approval_recorded: bool, ledger_id: UInt64Decimal, statement_count: UInt64Decimal, schema_ref: ArtifactRef, cascades: Vec<CascadeView>, allow_cascade: Vec<String>, files: Vec<ExternalFileEntry> } optional {}
    ExternalFileEntry { name: String, sha256: String, ledger_id: UInt64Decimal, statement_count: UInt64Decimal, cascades: Vec<CascadeView> } optional {}
    CascadeView { parent: String, child: String, action: CascadeAction, allowed: bool } optional {}
    AdoptionView { evidence_ref: ArtifactRef, physical_target_id: OpaqueId, intended_incarnation: OpaqueId, schema_ref: ArtifactRef, management_scope: ArtifactRef, sources: Vec<AdoptionSourceView> } optional { external_history_ref: ArtifactRef, wrangler: WranglerBindingView }
    /// What an adoption read of a Wrangler deployment. `creates_table` is true
    /// for an empty database, where the adoption makes Wrangler's table.
    WranglerBindingView { binding_ref: ArtifactRef, approval: WranglerApproval, schema_basis: WranglerSchemaBasis, applied_count: UInt64Decimal, pending_count: UInt64Decimal, #[serde(default)] creates_table: bool } optional { schema_ref: ArtifactRef }
    AdoptionSourceView { source_id: String, source_type: String, source_format_revision: u32, normalization_revision: u32, provenance: crate::execution::ExternalHistoryProvenance, normalized_ref: ArtifactRef } optional {}
    ApplyInput { plan: PlanRefInput, #[serde(default)] detach: bool } optional { runner: OpaqueId,
        /// Approval for a plan that undoes SQL files, which needs `true`.
        allow_data_loss: bool }
    VerifyInput { selection: SelectionInput, contract_ref: ArtifactInput, #[cfg_attr(feature = "schema", schemars(length(min = 1)))] predicates: Vec<String> } optional {}
    VerifyData { selection: BoundSelectionView, gate: GateResult, observation_refs: Vec<ArtifactRef> } optional {}
    RunSummary { id: OpaqueId, plan_id: OpaqueId, status: RunStatus, revision: Revision, effect_status: EffectStatus, unresolved_effects: Vec<OpaqueId>, original_runtime: ArtifactRef, accepted_at: Timestamp, updated_at: Timestamp } optional {}
    RunData { plan_id: OpaqueId, run: Nullable<RunSummary>, replayed: bool, observations: Vec<ArtifactRef>, receipt_ref: Nullable<ArtifactRef>, output_availability: OutputAvailability, resume_allowed: bool, replacement_run: Nullable<OpaqueId> } optional {}
    RunIdInput { run_id: OpaqueId } optional {}
    RunEventsInput { run_id: OpaqueId, #[serde(default)] follow: bool } optional { after: OpaqueId }
    RunEvent { id: OpaqueId, run_id: OpaqueId, sequence: UInt64Decimal, cursor: OpaqueId, observed_at: Timestamp, payload: RunEventPayload } optional {}
    RunEventsData { events: Vec<RunEvent>, last_cursor: Nullable<OpaqueId>, complete_for_requested_range: bool, observed_at: Timestamp } optional {}
    RunWaitInput { run_id: OpaqueId, until: WaitUntil } optional {}
    RunResumeInput { run_id: OpaqueId } optional { runner: OpaqueId }
    RunCancelInput { run_id: OpaqueId, #[serde(default)] wait: bool } optional {}
    RunCancelData { run: RunSummary, requested: bool, confirmed_terminal: bool, further_dispatch_blocked: bool, original_effects: Vec<OpaqueId>, evidence_refs: Vec<ArtifactRef> } optional {}
    RequestShowInput { request_id: OpaqueId } optional {}
    RequestData { request_id: OpaqueId, semantic_digest: Digest, resource_refs: Vec<String>, run_id: Nullable<OpaqueId>, receipt_ref: Nullable<ArtifactRef>, disposition: RequestDisposition, observed_at: Timestamp, replayed: bool } optional {}
    WorkerServeInput { runner: OpaqueId } optional {}
    WorkerShowInput { worker_id: OpaqueId, #[serde(default)] live: bool } optional {}
    WorkerData { worker_id: OpaqueId, runner: OpaqueId, declared_profile: ArtifactRef, runtime_ref: ArtifactRef, state: WorkerState, owner: Nullable<OpaqueId>, generation: Nullable<Revision>, observed_at: Nullable<Timestamp>, evidence_refs: Vec<ArtifactRef> } optional {}
    TestRunInput { suite: PathInput, fixture: OpaqueId } optional {}
    TestListInput { suite: PathInput } optional {}
    TestShowInput { suite: PathInput, case_id: String } optional {}
    TestCaseView { id: String, description: String, setup_effects: Vec<EffectSpec>, #[cfg_attr(feature = "schema", schemars(length(min = 1)))] assertions: Vec<String>, cleanup_effects: Vec<EffectSpec> } optional {}
    TestCaseResult { id: String, setup: GateResult, assertion: GateResult, cleanup: GateResult, run_ids: Vec<OpaqueId>, evidence_refs: Vec<ArtifactRef> } optional {}
    TestSetupRecord { fixture: OpaqueId, suite: ArtifactRef, enrollment: Digest, history: crate::HistoryKey, selection: SelectionInput, candidate: ArtifactRef } optional {}
    TestResultRecord { setup: ArtifactRef, fixture: OpaqueId, suite_ref: ArtifactRef, cases: Vec<TestCaseResult> } optional {}
    TestRunData { suite_ref: ArtifactRef, fixture: OpaqueId, cases: Vec<TestCaseResult>, result_ref: ArtifactRef, fixture_retained: bool } optional {}
    TestListData { suite_ref: ArtifactRef, cases: Vec<TestCaseView> } optional {}
    TestShowData { suite_ref: ArtifactRef, case: TestCaseView } optional {}
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ChangeEdit {
    FileReplacement {
        source_file: PathInput,
    },
    Patch {
        patch_format: SourceEditFormat,
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        edits: Vec<SourceEdit>,
    },
    Editor {
        editor_profile: String,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceEditFormat {
    #[serde(rename = "migra.source_edits.v1")]
    V1,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DocumentFormatMode {
    Return,
    Check,
    Write { if_revision: Revision },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum LockSelector {
    All,
    Cli,
    Adapter { id: String },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum LockUpdate {
    Dependencies {
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        requirements: Vec<ExactDependency>,
    },
    Adapter {
        id: String,
        version: ExactVersion,
    },
    ProjectProfile {
        schema: SchemaRef,
        normalizer: ProfileRef,
        defaults: ProfileRef,
    },
    Cli {
        version: ExactVersion,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        cli_manifest: Option<PathInput>,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StateRef {
    Artifact {
        r#ref: ArtifactRef,
    },
    Observation {
        r#ref: ArtifactRef,
    },
    Live {
        selection: SelectionInput,
        coverage: Vec<String>,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanSelectionInput {
    Scalar {
        selection: SelectionInput,
    },
    Targets {
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        targets: Vec<TargetEntry>,
    },
    Storage {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        store: Option<ArtifactInput>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        expected_catalog_revision: Option<Revision>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanRecordKind {
    #[serde(rename = "migra.plan_record")]
    Record,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RecoveryResultKind {
    #[serde(rename = "migra.recovery_result")]
    RecoveryResult,
}
records! {
    RecoveryResultRecord { kind: RecoveryResultKind, format_revision: FormatRevisionOne,
        plan: ArtifactRef, request_id: OpaqueId, original_run: OpaqueId, data: RunData } optional {}
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanIntentInput {
    Forward {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        to: Option<ArtifactInput>,
    },
    Down {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        to: Option<ArtifactInput>,
    },
    Revert {
        change: OpaqueId,
    },
    Recover {
        from_run: OpaqueId,
    },
    Adopt {
        squash: OpaqueId,
    },
    Baseline {
        state: ArtifactRef,
        management_scope: ArtifactRef,
        #[serde(default)]
        initialize_authority: bool,
    },
    /// Observe one existing target without Migra authority and fix it as the
    /// baseline. Stored as `Baseline { initialize_authority: true }`.
    /// `history_manifests` and `history_table_maps` are operator files with
    /// external history; omission means none.
    AdoptExisting {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[cfg_attr(feature = "schema", schemars(length(max = 16)))]
        history_manifests: Vec<PathInput>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[cfg_attr(feature = "schema", schemars(length(max = 16)))]
        history_table_maps: Vec<PathInput>,
        /// Read the SQLx 0.8.6 `_sqlx_migrations` ledger; omission reads none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        sqlx: Option<SqlxHistoryInput>,
        /// Read the Wrangler D1 ledger and migration files; omission reads none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        wrangler: Option<WranglerHistoryInput>,
    },
    /// Run pending files of the adopted Wrangler binding and record each in
    /// the Wrangler ledger, all in the same transaction: `name`, the first of
    /// them, or all up to `through`. One of the two is needed. Stored as
    /// `ExternalFile`. `expected_sha256` and `mode` come together, for `name`
    /// alone; without them the observed hash and `unspecified` are fixed.
    WranglerForward {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(
            feature = "schema",
            schemars(length(min = 1, max = 1024), extend("not" = {"type":"null"}))
        )]
        name: Option<String>,
        /// The last file to run. It and every pending file before it run in
        /// the same transaction, and `name` is not needed then.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(
            feature = "schema",
            schemars(length(min = 1, max = 1024), extend("not" = {"type":"null"}))
        )]
        through: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(
            feature = "schema",
            schemars(regex(pattern = r"^[0-9a-f]{64}$"), extend("not" = {"type":"null"}))
        )]
        expected_sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        mode: Option<WranglerApplyMode>,
        /// A deploy manifest that approves the applied run of an
        /// `observed_only` binding.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        applied_manifest_path: Option<PathInput>,
        /// Child tables whose rows the files may delete or change through a
        /// dropped parent's foreign key action.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[cfg_attr(feature = "schema", schemars(length(max = 64)))]
        allow_cascade: Vec<String>,
    },
    /// Run the pending SQL files of the PostgreSQL history that the
    /// `migra.sql_source` document names, and record them in that history
    /// table: `file_name`, the first of them, or all up to `through_name`.
    /// With `baseline`, start an empty schema from the document's baseline
    /// file instead. With `down_to`, undo the applied files above that
    /// version. Exactly one of the three is asked for. Stored as
    /// `ExternalFile`.
    SqlFiles {
        source_path: PathInput,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(
            feature = "schema",
            schemars(length(min = 1, max = 1024), extend("not" = {"type":"null"}))
        )]
        file_name: Option<String>,
        #[serde(default)]
        baseline: bool,
        /// A version the history has had since Migra continues it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        down_to: Option<u32>,
        /// The last file to run. It and every pending file before it run in
        /// the same transaction, and `file_name` is not needed then.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(
            feature = "schema",
            schemars(length(min = 1, max = 1024), extend("not" = {"type":"null"}))
        )]
        through_name: Option<String>,
        /// Limit for running all files; omission means 300 seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(
            feature = "schema",
            schemars(range(min = 1, max = 3600), extend("not" = {"type":"null"}))
        )]
        timeout_seconds: Option<u32>,
    },
    Repair {
        from_run: OpaqueId,
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        correction_evidence: Vec<ArtifactRef>,
    },
    Scope {
        scope: OpaqueId,
        to_scope_revision: Revision,
    },
    Restore {
        backup: ArtifactRef,
        new_writes_policy: ArtifactRef,
    },
    Prune {
        scope: PruneScope,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        catalog_revision: Option<Revision>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        retention_policy: Option<ArtifactInput>,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PruneScope {
    Objects {
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        objects: Vec<PruneObject>,
    },
    SquashHotCopies {
        squash_id: OpaqueId,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PruneObject {
    ArtifactCopy {
        artifact: ArtifactRef,
        location_id: String,
    },
    AdapterPackage {
        package: ArtifactRef,
    },
    Runtime {
        installation_id: OpaqueId,
    },
    SquashCopies {
        squash_id: OpaqueId,
        #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))]
        locations: Vec<String>,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanCreateData {
    Single {
        plan: PlanSummary,
    },
    Set {
        set_ref: ArtifactRef,
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        children: Vec<PlanSetEntry>,
        directly_applicable: AlwaysFalse,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RunEventPayload {
    StateEvent {
        status: RunStatus,
        revision: Revision,
    },
    EffectEvent {
        effect_id: OpaqueId,
        status: PublicEffectStatus,
        evidence_refs: Vec<ArtifactRef>,
    },
    CheckpointEvent {
        checkpoint: ArtifactRef,
    },
    DiagnosticEvent {
        diagnostic: Box<CommandDiagnostic>,
    },
}

records! {
    ArtifactView { r#ref: ArtifactRef, display_name: Nullable<String>, created_at: Timestamp, origin: ArtifactOrigin, closure: Vec<ArtifactRef>, locations: Vec<ArtifactLocation>, pins: Vec<PinSummary> } optional {}
    ArtifactLocation { id: String, kind: LocationKind, availability: Availability } optional {}
    ExportBundle { kind: ExportBundleKind, format_revision: FormatRevisionOne, root: ArtifactRef, closure: StoredClosure, #[cfg_attr(feature = "schema", schemars(length(min = 1)))] assets: Vec<ExportBundleAsset>, #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] required_readers: Vec<ProfileRef> } optional {}
    ExportBundleAsset { blob: BlobRef, path: RelativePath } optional {}
    ArtifactShowInput { artifact: ArtifactInput } optional {}
    ArtifactImportInput { file: PathInput } optional {}
    ArtifactExportInput { artifact: ArtifactInput, out: PathInput } optional {}
    ArtifactPublishInput { artifact: ArtifactInput, ref_name: String } optional { if_revision: Revision }
    ArtifactPublishView { ref_name: String, artifact: ArtifactRef, revision: Revision } optional {}
    SquashCreateInput { from: ArtifactInput, to: ArtifactInput, #[serde(default)] mode: SquashMode } optional { #[cfg_attr(feature = "schema", schemars(length(min = 1)))] scope: Vec<ArtifactRef> }
    SquashView { id: OpaqueId, candidate: ArtifactRef, manifest: ArtifactRef, manifest_schema: SchemaRef, source_graph_revision: Revision, #[cfg_attr(feature = "schema", schemars(length(min = 1)))] originals: Vec<ArtifactRef>, #[cfg_attr(feature = "schema", schemars(length(min = 1)))] entries: Vec<SquashEntryView>, reverse: Vec<SquashReverseView>, validation: Vec<ArtifactRef>, lifecycle: SquashLifecycle, catalog_revision: Nullable<Revision> } optional { retirement_eligible_at: Timestamp }
    SquashEntryView { id: String, route_ref: ArtifactRef } optional {}
    SquashReverseView { checkpoint: ArtifactRef, closure: Vec<ArtifactRef> } optional {}
    SquashIdInput { squash_id: OpaqueId } optional {}
    SquashExplainInput { squash_id: OpaqueId, selection: SelectionInput } optional {}
    SquashExplainData { squash: SquashView, selection: BoundSelectionView, observed_at: Nullable<Timestamp>, route: Nullable<ArtifactRef>, reusable_receipts: Vec<ArtifactRef>, remaining_obligations: Vec<String>, unresolved_effects: Vec<OpaqueId>, required_archive: Vec<ArtifactRef>, gate: GateResult } optional {}
    SquashPublishInput { squash_id: OpaqueId, if_revision: Revision } optional {}
    SquashRetireInput { squash_id: OpaqueId, if_revision: Revision, support_policy: ArtifactInput } optional {}
    SquashRestoreData { squash_id: OpaqueId, recovered: Vec<ArtifactRef>, reused: Vec<ArtifactRef>, missing: Vec<ArtifactRef>, receipt_ref: Nullable<ArtifactRef> } optional {}
    WaiverRequestInput { plan_id: OpaqueId, #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] findings: Vec<String>, justification: String, expires_at: Timestamp } optional {}
    WaiverIssueInput { waiver_request_id: OpaqueId, if_revision: Revision, #[cfg_attr(feature = "schema", schemars(length(min = 1)))] policy_evidence: Vec<ArtifactRef> } optional {}
    WaiverView { id: OpaqueId, request_id: OpaqueId, plan_ref: ArtifactRef, #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] finding_ids: Vec<String>, issuer: Nullable<OpaqueId>, status: WaiverStatus, expires_at: Timestamp, revision: Revision, evidence_refs: Vec<ArtifactRef> } optional {}
    WaiverShowInput { waiver_id: OpaqueId } optional {}
    WaiverRevokeInput { waiver_id: OpaqueId, if_revision: Revision, reason: String } optional {}
    PolicyShowInput { selection: SelectionInput } optional {}
    PolicyCheckInput { plan_id: OpaqueId } optional {}
    PolicyData { policy_ref: ArtifactRef, authority_revision: Revision, decisions: Vec<PolicyDecisionView>, gate: GateResult } optional {}
    PolicyDecisionView { action: String, resource_ref: String, result: PolicyDecision, evidence_refs: Vec<ArtifactRef> } optional {}
    ReportInput { subject: ReportSubject, render: ReportRender, out: PathInput } optional {}
    ReportData { subject_ref: ArtifactRef, output: FileResult, evidence_refs: Vec<ArtifactRef>, generated_at: Timestamp, new_checks_performed: AlwaysFalse } optional {}
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ExportBundleKind {
    #[serde(rename = "migra.export_bundle")]
    ExportBundle,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SquashPackageKind {
    #[serde(rename = "migra.squash_record")]
    Record,
}
records! {
    SquashOriginalRecord { plan: ArtifactRef, receipt: ArtifactRef } optional {}
    SquashPackageRecord { kind: SquashPackageKind, format_revision: FormatRevisionOne, id: OpaqueId,
        manifest: ArtifactRef, source_graph: ArtifactRef, originals: Vec<SquashOriginalRecord>,
        routes: Vec<SquashEntryView>, lifecycle: SquashLifecycle, support_policy: ArtifactRef,
        source_catalog_revision: Revision, meaning_digest: Digest } optional {
        archive: BlobRef, transition_meaning: Digest, retirement_eligible_at_unix: UInt64Decimal
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FormatRevisionOne(
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))] pub u32,
);

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReportSubject {
    Plan { plan_id: OpaqueId },
    Run { run_id: OpaqueId },
}

records! {
    EnvironmentRecord { kind: EnvironmentRecordKind, format_revision: FormatRevisionOne, id: OpaqueId, state: EnvironmentState } optional {}
    TargetRecord { kind: TargetRecordKind, format_revision: FormatRevisionOne, id: OpaqueId, state: TargetState } optional {}
    BindingRecord { kind: BindingRecordKind, format_revision: FormatRevisionOne, id: OpaqueId, environment_id: OpaqueId, resource: String, state: BindingState } optional {}
    ContextRecord { kind: ContextRecordKind, format_revision: FormatRevisionOne, project_id: OpaqueId, worktree_id: OpaqueId, state: ContextState } optional {}
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EnvironmentRecordKind {
    #[serde(rename = "migra.environment_record")]
    EnvironmentRecord,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TargetRecordKind {
    #[serde(rename = "migra.target_record")]
    TargetRecord,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BindingRecordKind {
    #[serde(rename = "migra.binding_record")]
    BindingRecord,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ContextRecordKind {
    #[serde(rename = "migra.context_record")]
    ContextRecord,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EnvironmentState {
    Active {
        name: String,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        binding_ids: Vec<OpaqueId>,
    },
    Removed {
        removal: RemovalPayload,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TargetState {
    Active {
        name: String,
        adapter_id: String,
        connection_ref: String,
        connection_snapshot: ArtifactRef,
        connection_revision: Revision,
        scope_snapshots: Vec<ScopeSnapshot>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        identity_observation: Option<ArtifactRef>,
    },
    Removed {
        removal: RemovalPayload,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BindingState {
    Active { binding: Box<PersistentBinding> },
    Removed { removal: RemovalPayload },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PersistentBinding {
    Database {
        target_ref: OpaqueId,
        scope_ref: OpaqueId,
        graph_ref: OpaqueId,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        goal_ref: Option<ArtifactRef>,
    },
    Resource {
        binding_ref: ArtifactRef,
        binding_revision: Revision,
        profile: Box<RuntimeProfileRef>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        goal_ref: Option<ArtifactRef>,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ContextState {
    Set { selection: SelectionInput },
    Cleared { removal: RemovalPayload },
}

/// Exhaustive association table used by schemas, app entry contracts and tests.
/// It carries types and path constants, never executable handlers.
#[macro_export]
macro_rules! for_each_cli_command {
    ($consumer:ident) => { $consumer! {
        Help ["--help"] $crate::cli::HelpInput => $crate::cli::HelpData;
        Version ["version"] $crate::cli::Empty => $crate::cli::VersionData;
        Update ["update"] $crate::cli::UpdateInput => $crate::cli::UpdateData;
        Schema ["schema"] $crate::cli::SchemaInput => $crate::cli::SchemaData;
        Capabilities ["capabilities"] $crate::cli::CapabilityInput => $crate::cli::CapabilityData;
        Completion ["completion"] $crate::cli::CompletionInput => $crate::cli::CompletionData;
        Init ["init"] $crate::cli::InitInput => $crate::cli::InitData;
        Doctor ["doctor"] $crate::cli::DoctorInput => $crate::cli::DoctorData;
        EnvList ["env", "list"] $crate::cli::PageInput => $crate::cli::Page<$crate::cli::EnvironmentView>;
        EnvShow ["env", "show"] $crate::cli::EnvShowInput => $crate::cli::EnvironmentView;
        EnvCreate ["env", "create"] $crate::cli::EnvCreateInput => $crate::cli::MutationResult<$crate::cli::EnvironmentView>;
        EnvUpdate ["env", "update"] $crate::cli::EnvUpdateInput => $crate::cli::MutationResult<$crate::cli::EnvironmentView>;
        EnvRemove ["env", "remove"] $crate::cli::EnvRemoveInput => $crate::cli::MutationResult<$crate::cli::Removed>;
        EnvBind ["env", "bind"] $crate::cli::EnvBindInput => $crate::cli::MutationResult<$crate::cli::BindingView>;
        EnvUnbind ["env", "unbind"] $crate::cli::EnvUnbindInput => $crate::cli::MutationResult<$crate::cli::Removed>;
        TargetList ["target", "list"] $crate::cli::PageInput => $crate::cli::Page<$crate::cli::TargetView>;
        TargetShow ["target", "show"] $crate::cli::TargetShowInput => $crate::cli::TargetView;
        TargetRegister ["target", "register"] $crate::cli::TargetRegisterInput => $crate::cli::MutationResult<$crate::cli::TargetView>;
        TargetUpdate ["target", "update"] $crate::cli::TargetUpdateInput => $crate::cli::MutationResult<$crate::cli::TargetView>;
        TargetRemove ["target", "remove"] $crate::cli::TargetRemoveInput => $crate::cli::MutationResult<$crate::cli::Removed>;
        TargetAuthorize ["target", "authorize"] $crate::cli::TargetAuthorizeInput => $crate::cli::TargetAuthorizationView;
        AdapterList ["adapter", "list"] $crate::cli::PageInput => $crate::cli::Page<$crate::cli::AdapterView>;
        AdapterShow ["adapter", "show"] $crate::cli::AdapterShowInput => $crate::cli::AdapterView;
        AdapterCheck ["adapter", "check"] $crate::cli::AdapterCheckInput => $crate::cli::GateResult;
        AdapterInstall ["adapter", "install"] $crate::cli::AdapterInstallInput => $crate::cli::AdapterInstallData;
        ContextShow ["context", "show"] $crate::cli::Empty => $crate::cli::ContextView;
        ContextSet ["context", "set"] $crate::cli::ContextSetInput => $crate::cli::MutationResult<$crate::cli::ContextView>;
        ContextClear ["context", "clear"] $crate::cli::ContextClearInput => $crate::cli::MutationResult<$crate::cli::Removed>;
        WorktreeLink ["worktree", "link"] $crate::cli::WorktreeLinkInput => $crate::cli::MutationResult<$crate::cli::WorktreeView>;
        WorktreeUnlink ["worktree", "unlink"] $crate::cli::WorktreeUnlinkInput => $crate::cli::MutationResult<$crate::cli::WorktreeView>;
        WorktreeList ["worktree", "list"] $crate::cli::Empty => $crate::cli::WorktreeListData;
        ChangeNew ["change", "new"] $crate::cli::ChangeNewInput => $crate::cli::MutationResult<$crate::cli::DraftView>;
        ChangeShow ["change", "show"] $crate::cli::ChangeShowInput => $crate::cli::DraftView;
        ChangeEdit ["change", "edit"] $crate::cli::ChangeEditInput => $crate::cli::MutationResult<$crate::cli::DraftView>;
        ChangeRebase ["change", "rebase"] $crate::cli::ChangeRebaseInput => $crate::cli::MutationResult<$crate::cli::DraftView>;
        ChangeSplit ["change", "split"] $crate::cli::ChangeSplitInput => $crate::cli::ChangeSplitData;
        ChangeRemove ["change", "remove"] $crate::cli::ChangeRemoveInput => $crate::cli::MutationResult<$crate::cli::Removed>;
        ChangeBuild ["change", "build"] $crate::cli::BuildInput => $crate::cli::BuildData;
        SourceCompose ["source", "compose"] $crate::cli::SourceComposeInput => $crate::cli::SourceData;
        SourceCheck ["source", "check"] $crate::cli::SourceCheckInput => $crate::cli::SourceData;
        SourceShow ["source", "show"] $crate::cli::SourceShowInput => $crate::cli::SourceData;
        DocumentCheck ["document", "check"] $crate::cli::DocumentCheckInput => $crate::cli::DocumentCheckData;
        DocumentFormat ["document", "format"] $crate::cli::DocumentFormatInput => $crate::cli::DocumentFormatData;
        DocumentUpgrade ["document", "upgrade"] $crate::cli::DocumentUpgradeInput => $crate::cli::DocumentUpgradeData;
        LockCheck ["lock", "check"] $crate::cli::LockCheckInput => $crate::cli::LockCheckData;
        LockUpdate ["lock", "update"] $crate::cli::LockUpdateInput => $crate::cli::LockUpdateData;
        Inspect ["inspect"] $crate::cli::InspectInput => $crate::cli::InspectData;
        Status ["status"] $crate::cli::StatusInput => $crate::cli::Page<$crate::cli::StatusRow>;
        Diff ["diff"] $crate::cli::DiffInput => $crate::cli::DiffData;
        PlanCreate ["plan", "create"] $crate::cli::PlanCreateInput => $crate::cli::PlanCreateData;
        PlanShow ["plan", "show"] $crate::cli::PlanShowInput => $crate::cli::PlanShowData;
        PlanList ["plan", "list"] $crate::cli::PlanListInput => $crate::cli::Page<$crate::cli::PlanSummary>;
        PlanExport ["plan", "export"] $crate::cli::PlanExportInput => $crate::cli::FileResult;
        Apply ["apply"] $crate::cli::ApplyInput => $crate::cli::RunData;
        Verify ["verify"] $crate::cli::VerifyInput => $crate::cli::VerifyData;
        TestRun ["test", "run"] $crate::cli::TestRunInput => $crate::cli::TestRunData;
        TestList ["test", "list"] $crate::cli::TestListInput => $crate::cli::TestListData;
        TestShow ["test", "show"] $crate::cli::TestShowInput => $crate::cli::TestShowData;
        RunList ["run", "list"] $crate::cli::FilterInput => $crate::cli::Page<$crate::cli::RunSummary>;
        RunShow ["run", "show"] $crate::cli::RunIdInput => $crate::cli::RunData;
        RunEvents ["run", "events"] $crate::cli::RunEventsInput => $crate::cli::RunEventsData;
        RunWait ["run", "wait"] $crate::cli::RunWaitInput => $crate::cli::RunData;
        RunReconcile ["run", "reconcile"] $crate::cli::RunIdInput => $crate::cli::RunData;
        RunResume ["run", "resume"] $crate::cli::RunResumeInput => $crate::cli::RunData;
        RunCancel ["run", "cancel"] $crate::cli::RunCancelInput => $crate::cli::RunCancelData;
        WorkerServe ["worker", "serve"] $crate::cli::WorkerServeInput => $crate::cli::WorkerData;
        WorkerShow ["worker", "show"] $crate::cli::WorkerShowInput => $crate::cli::WorkerData;
        RequestShow ["request", "show"] $crate::cli::RequestShowInput => $crate::cli::RequestData;
        ArtifactList ["artifact", "list"] $crate::cli::PageInput => $crate::cli::Page<$crate::cli::ArtifactView>;
        ArtifactShow ["artifact", "show"] $crate::cli::ArtifactShowInput => $crate::cli::ArtifactView;
        ArtifactImport ["artifact", "import"] $crate::cli::ArtifactImportInput => $crate::cli::MutationResult<$crate::cli::ArtifactView>;
        ArtifactExport ["artifact", "export"] $crate::cli::ArtifactExportInput => $crate::cli::FileResult;
        ArtifactPublish ["artifact", "publish"] $crate::cli::ArtifactPublishInput => $crate::cli::MutationResult<$crate::cli::ArtifactPublishView>;
        SquashCreate ["squash", "create"] $crate::cli::SquashCreateInput => $crate::cli::SquashView;
        SquashCheck ["squash", "check"] $crate::cli::SquashIdInput => $crate::cli::GateResult;
        SquashShow ["squash", "show"] $crate::cli::SquashIdInput => $crate::cli::SquashView;
        SquashExplain ["squash", "explain"] $crate::cli::SquashExplainInput => $crate::cli::SquashExplainData;
        SquashPublish ["squash", "publish"] $crate::cli::SquashPublishInput => $crate::cli::MutationResult<$crate::cli::SquashView>;
        SquashRetire ["squash", "retire"] $crate::cli::SquashRetireInput => $crate::cli::MutationResult<$crate::cli::SquashView>;
        SquashRestoreSource ["squash", "restore-source"] $crate::cli::SquashIdInput => $crate::cli::SquashRestoreData;
        WaiverRequest ["waiver", "request"] $crate::cli::WaiverRequestInput => $crate::cli::MutationResult<$crate::cli::WaiverView>;
        WaiverIssue ["waiver", "issue"] $crate::cli::WaiverIssueInput => $crate::cli::MutationResult<$crate::cli::WaiverView>;
        WaiverList ["waiver", "list"] $crate::cli::PageInput => $crate::cli::Page<$crate::cli::WaiverView>;
        WaiverShow ["waiver", "show"] $crate::cli::WaiverShowInput => $crate::cli::WaiverView;
        WaiverRevoke ["waiver", "revoke"] $crate::cli::WaiverRevokeInput => $crate::cli::MutationResult<$crate::cli::WaiverView>;
        PolicyShow ["policy", "show"] $crate::cli::PolicyShowInput => $crate::cli::PolicyData;
        PolicyCheck ["policy", "check"] $crate::cli::PolicyCheckInput => $crate::cli::PolicyData;
        ReportCreate ["report", "create"] $crate::cli::ReportInput => $crate::cli::ReportData;
    }};
}

macro_rules! define_commands {
    ($($name:ident [$($path:literal),+] $input:ty => $data:ty;)*) => {
        /// Internal typed request alternatives. No extra wire discriminator.
        #[derive(Clone, Debug, PartialEq)]
        pub enum CommandInput { $($name(Box<CliRequest<$input>>),)* }
        impl CommandInput {
            pub fn header(&self) -> RequestHeader<'_> {
                match self { $(Self::$name(request) => RequestHeader {
                    api_version: request.api_version, command: &request.command, request_id: request.request_id.as_ref(),
                },)* }
            }
            pub fn declared_path(&self) -> &'static [&'static str] {
                match self { $(Self::$name(_) => &[$($path),+],)* }
            }
        }
        /// Internal data alternatives. The selected command determines the wire schema.
        #[derive(Clone, Debug, PartialEq)]
        pub enum CommandData { $($name(Box<$data>),)* }
        /// Schema-validated examples only. A codec must select its exact body
        /// type from the command path before decoding an executable request.
        #[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
        #[serde(untagged)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum CommandExampleRequest {
            $($name(#[cfg_attr(feature = "schema", schemars(extend("allOf" = [{"properties":{"command":{"const":[$($path),+]}}}])))] Box<CliRequest<$input>>),)*
            Installer(Box<crate::installer::InstallerRequest>),
        }
        #[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(rename_all = "snake_case")]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum CommandId { $($name,)* }
        pub mod binding {
            $(pub struct $name;
              impl crate::commands::CommandContract for $name {
                  type Input = $input;
                  type Data = $data;
                  const PATH: &'static [&'static str] = &[$($path),+];
              })*
        }
        pub const COMMAND_PATHS: &[(CommandId, &[&str])] = &[$((CommandId::$name, &[$($path),+])),*];
    };
}
/// A borrowed transport view preserves the caller's request identity without
/// serializing a body, generating a new identity or creating execution authority.
pub struct RequestHeader<'a> {
    pub api_version: u32,
    pub command: &'a [String],
    pub request_id: Option<&'a OpaqueId>,
}
crate::for_each_cli_command!(define_commands);
