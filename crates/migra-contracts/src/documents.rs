use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::domain::ValueExpr;
use crate::{ArtifactRef, Digest, OpaqueId};

pub const PROJECT_FILENAME: &str = "migra.toml";
pub const LOCK_FILENAME: &str = "migra.lock.json";
pub const CHANGE_FILENAME: &str = "change.toml";
pub const TEST_SUITE_SUFFIX: &str = ".migra-test.toml";
pub const TARGETS_SUFFIX: &str = ".targets.toml";
pub const FORBIDDEN_PROJECT_VERSION_FIELDS: [&str; 4] =
    ["dsl_version", "version", "config_version", "schema_version"];

pub type SourceName = OpaqueId;
pub type SourcePath = crate::domain::VirtualPath;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DslVersionOne(
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))] pub u32,
);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ProjectKind {
    #[serde(rename = "migra.project")]
    Project,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ChangeKind {
    #[serde(rename = "migra.change")]
    Change,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FragmentKind {
    #[serde(rename = "migra.fragment")]
    Fragment,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ValuesKind {
    #[serde(rename = "migra.values")]
    Values,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TargetsKind {
    #[serde(rename = "migra.targets")]
    Targets,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TestSuiteKind {
    #[serde(rename = "migra.test_suite")]
    TestSuite,
}

/// No inline config/CLI version. Exact reader and release pins live in the lock.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectDocument {
    pub kind: ProjectKind,
    pub project_id: OpaqueId,
    pub store_ref: SourceName,
    pub sources: Vec<ProjectSource>,
    pub scopes: Vec<ScopeDeclaration>,
    pub graphs: Vec<GraphDeclaration>,
    pub environments: Vec<EnvironmentDeclaration>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adapters: Vec<AdapterRequirement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<ConnectionDeclaration>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<SourceInput>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectSource {
    pub id: SourceName,
    pub file: SourcePath,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ScopeDeclaration {
    pub id: SourceName,
    pub adapter: SourceName,
    pub selector: SourceSelector,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceSelector {
    PostgresqlSchemas(PostgresqlSchemasSelector),
    Registered(RegisteredSelector),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PostgresqlSelectorKind {
    #[serde(rename = "postgresql.schemas")]
    Schemas,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PostgresqlSchemasSelector {
    #[serde(rename = "type")]
    pub selector_type: PostgresqlSelectorKind,
    pub version: DslVersionOne,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub names: Vec<SourceName>,
}

pub fn postgresql_schemas_schema() -> Result<serde_json::Value, crate::codec::CodecFailure> {
    let schema = serde_json::from_str(include_str!("../schemas/documents-v1.schema.json"))
        .map_err(|_| {
            crate::codec::CodecFailure::from(crate::commands::CodecErrorCode::UnresolvedSchema)
        })?;
    Ok(crate::codec::schema_slice(
        &schema,
        "PostgresqlSchemasSelector",
    )?)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RegisteredSelector {
    #[serde(rename = "type")]
    pub selector_type: SourceName,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub version: u32,
    pub payload: SourcePayload,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GraphDeclaration {
    pub id: SourceName,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub source_refs: Vec<SourceName>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EnvironmentDeclaration {
    pub name: SourceName,
    pub bindings: Vec<EnvironmentBinding>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EnvironmentBinding {
    Database(DatabaseEnvironmentBinding),
    Resource(ResourceEnvironmentBinding),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DatabaseEnvironmentBinding {
    pub resource: SourceName,
    pub target_ref: SourceName,
    pub scope_ref: SourceName,
    pub graph_ref: SourceName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub goal_ref: Option<SourceName>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ResourceEnvironmentBinding {
    pub resource: SourceName,
    pub binding_ref: SourceName,
    pub profile_ref: SourceName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub goal_ref: Option<SourceName>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AdapterRequirement {
    pub id: SourceName,
    pub provider: SourceName,
    pub version: SourceName,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConnectionDeclaration {
    pub id: SourceName,
    pub adapter: SourceName,
    pub endpoint: ConnectionEndpoint,
    pub credential: CredentialReference,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ConnectionEndpoint {
    TcpDatabase {
        host: SourceName,
        #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
        port: u16,
        database: SourceName,
        user: SourceName,
        tls: TlsPolicy,
        /// Execution profile of the adapter; when omitted the registered
        /// connection policy names it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile_ref: Option<SourceName>,
    },
    LocalDatabase {
        path: SourcePath,
        profile_ref: SourceName,
    },
    Registered {
        profile_ref: SourceName,
        payload: SourcePayload,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TlsPolicy {
    VerifyFull { trust_ref: SourceName },
    VerifyCa { trust_ref: SourceName },
    Disabled { policy_ref: SourceName },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CredentialReference {
    None,
    Provider {
        provider: SourceName,
        reference: SourceName,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceTypeRef {
    pub schema: SourceName,
    pub pointer: crate::domain::Pointer,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InputPhase {
    Build,
    Plan,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceInput {
    pub name: SourceName,
    #[serde(rename = "type")]
    pub value_type: SourceTypeRef,
    pub phase: InputPhase,
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub default: Option<ValueExpr>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceResource {
    pub name: SourceName,
    pub kind: SourceName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub adapter: Option<SourceName>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SecretPurpose {
    SemanticPayload,
    Credential,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceSecret {
    pub name: SourceName,
    #[serde(rename = "type")]
    pub value_type: SourceTypeRef,
    pub purpose: SecretPurpose,
}

/// Asset bytes and registered schema define the body. Bindings are declared typed slots.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourcePayload {
    pub file: SourcePath,
    pub bindings: BTreeMap<crate::domain::Pointer, ValueExpr>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceEffectSelection {
    Precise {
        selector: SourceSelector,
    },
    Opaque {
        reason: SourceName,
        upper_bound: SourceSelector,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceAccess {
    Read,
    Write,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceEffect {
    pub resource: SourceName,
    pub access: SourceAccess,
    pub selection: SourceEffectSelection,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceTransaction {
    Required,
    Forbidden,
    ExecutorDefined,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceCompletion {
    EffectReceipt,
    StateSatisfaction,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceSensitivity {
    Public,
    Protected,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceOutputContract {
    #[serde(rename = "type")]
    pub value_type: SourceTypeRef,
    pub sensitivity: SourceSensitivity,
    pub required_for_completion: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "strategy", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceRecovery {
    None,
    TransactionReceipt {
        receipt_schema: SourceName,
    },
    ProviderIdempotency {
        key_input: ValueExpr,
        validity: SourceName,
        lookup: SourcePayload,
    },
    EffectProbe {
        probe: SourcePayload,
        coverage: SourceCoverage,
    },
    ResumableExecutor {
        checkpoint_schema: SourceName,
        protocol: SourcePayload,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceOperation {
    #[serde(rename = "type")]
    pub operation_type: SourceName,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub version: u32,
    pub resource: SourceName,
    pub payload: SourcePayload,
    pub effects: Vec<SourceEffect>,
    pub transaction: SourceTransaction,
    pub completion: SourceCompletion,
    pub recovery: SourceRecovery,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub output: Option<SourceOutputContract>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_capabilities: Vec<SourceName>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceCoverageMode {
    WholeObject,
    DeclaredSubset,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceCoverage {
    pub selection: SourceSelector,
    pub mode: SourceCoverageMode,
    pub required_facets: Vec<SourceName>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceExpectation {
    Boolean {
        value: bool,
    },
    Typed {
        #[serde(rename = "type")]
        value_type: SourceTypeRef,
        predicate: SourcePayload,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum UnknownPolicy {
    Block,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceAtomicOutput {
    pub source: ValueExpr,
    pub contract: SourceOutputContract,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceLeafStep {
    Invoke {
        id: SourceName,
        needs: Vec<SourceName>,
        operation: SourceOperation,
    },
    Assert {
        id: SourceName,
        needs: Vec<SourceName>,
        probe: Box<SourceOperation>,
        expect: SourceExpectation,
        coverage: SourceCoverage,
        on_unknown: UnknownPolicy,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceBatchIdentity {
    pub stable_key: crate::domain::Pointer,
    pub key_type: SourceTypeRef,
    pub source_version: ValueExpr,
    pub source_set_policy: SourcePayload,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CheckpointAtomicity {
    SameCommit,
    RecoverableSeparate,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceCheckpoint {
    pub codec: SourceName,
    pub effect_atomicity: CheckpointAtomicity,
    pub recovery: SourceRecovery,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceTermination {
    pub predicate: SourcePayload,
    pub required_coverage: SourceCoverage,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceBatchBudget {
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = 9007199254740991_i64))
    )]
    pub batch_size: u64,
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = 9007199254740991_i64))
    )]
    pub concurrency: u64,
    pub execution: BTreeMap<SourceName, crate::UInt64Decimal>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceBatchBodyStep {
    Invoke {
        id: SourceName,
        needs: Vec<SourceName>,
        operation: SourceOperation,
    },
    Assert {
        id: SourceName,
        needs: Vec<SourceName>,
        probe: Box<SourceOperation>,
        expect: SourceExpectation,
        coverage: SourceCoverage,
        on_unknown: UnknownPolicy,
    },
    Atomic {
        id: SourceName,
        needs: Vec<SourceName>,
        resource: SourceName,
        bindings: BTreeMap<String, ValueExpr>,
        steps: Vec<SourceLeafStep>,
        outputs: BTreeMap<String, SourceAtomicOutput>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceStep {
    Invoke {
        id: SourceName,
        needs: Vec<SourceName>,
        operation: SourceOperation,
    },
    Assert {
        id: SourceName,
        needs: Vec<SourceName>,
        probe: SourceOperation,
        expect: SourceExpectation,
        coverage: SourceCoverage,
        on_unknown: UnknownPolicy,
    },
    Atomic {
        id: SourceName,
        needs: Vec<SourceName>,
        resource: SourceName,
        bindings: BTreeMap<String, ValueExpr>,
        steps: Vec<SourceLeafStep>,
        outputs: BTreeMap<String, SourceAtomicOutput>,
    },
    Batch {
        id: SourceName,
        needs: Vec<SourceName>,
        bindings: BTreeMap<String, ValueExpr>,
        item_input: SourceName,
        iterator: SourcePayload,
        identity: SourceBatchIdentity,
        body: Vec<SourceBatchBodyStep>,
        checkpoint: SourceCheckpoint,
        termination: SourceTermination,
        budget: SourceBatchBudget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        output: Option<SourceOutputContract>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceObligation {
    pub id: SourceName,
    pub revision: SourceName,
    pub completion: SourceCompletion,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub step: Vec<SourceName>,
    pub coverage: SourceCoverage,
    pub required_evidence_schema: SourceName,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReverseKind {
    StructuralReverse,
    Compensation,
    Restore,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceReverse {
    pub kind: ReverseKind,
    pub recipe: SourcePath,
    pub prerequisites: Vec<SourcePayload>,
    pub retained_assets: Vec<SourcePath>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ChangeDocument {
    pub kind: ChangeKind,
    pub dsl_version: DslVersionOne,
    pub change_id: SourceName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub description: Option<String>,
    pub resources: Vec<SourceResource>,
    pub inputs: Vec<SourceInput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SourceSecret>,
    pub steps: Vec<SourceStep>,
    pub obligations: Vec<SourceObligation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reverse: Vec<SourceReverse>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FragmentOwnership {
    WholeObject {
        selector: SourceSelector,
    },
    Facets {
        selector: SourceSelector,
        #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))]
        facets: Vec<SourceName>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FragmentDependency {
    pub fragment_id: SourceName,
    pub digest: Digest,
    pub required_coverage: SourceCoverage,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FragmentDocument {
    pub kind: FragmentKind,
    pub dsl_version: DslVersionOne,
    pub source_id: SourceName,
    pub writer_ref: SourceName,
    pub format_ref: SourceName,
    pub definition: SourcePayload,
    pub ownership: Vec<FragmentOwnership>,
    pub dependencies: Vec<FragmentDependency>,
    pub obligations: Vec<SourceObligation>,
    pub predicates: Vec<SourcePayload>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ValuesDocument {
    pub kind: ValuesKind,
    pub dsl_version: DslVersionOne,
    pub values: BTreeMap<String, ValueExpr>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("dependentRequired" = {"binding": ["env"]})))]
pub struct TargetSelectionDocument {
    pub id: SourceName,
    pub target: SourceName,
    pub scope: SourceName,
    pub graph: SourceName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub env: Option<SourceName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub binding: Option<SourceName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub to: Option<SourceName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub values_file: Option<SourcePath>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TargetsDocument {
    pub kind: TargetsKind,
    pub dsl_version: DslVersionOne,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub targets: Vec<TargetSelectionDocument>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TestEntry {
    Empty,
    Artifact { artifact: ArtifactRef },
    Registered { reference: SourceName },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TestCandidate {
    Artifact {
        artifact: ArtifactRef,
    },
    Registered {
        reference: SourceName,
    },
    Source {
        file: SourcePath,
        graph_ref: SourceName,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TestPhase {
    Setup,
    Migration,
    Assertion,
    Cleanup,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TestFixture {
    pub file: SourcePath,
    pub digest: Digest,
    pub media_type: SourceName,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TestRunner {
    pub runtime_ref: SourceName,
    pub executable: SourcePath,
    pub argv: Vec<String>,
    pub cwd: SourcePath,
    pub env: BTreeMap<String, ValueExpr>,
    pub effects: Vec<SourceEffect>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TestExpectation {
    Success {
        phase: TestPhase,
    },
    Failure {
        phase: TestPhase,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 255)))]
        exit_code: u8,
        diagnostic_code: crate::diagnostic::DiagnosticCode,
        effect: crate::result::EffectStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        predicate: Option<SourcePayload>,
    },
    Predicate {
        phase: TestPhase,
        predicate: SourcePayload,
        expected: bool,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TestCleanup {
    Retain,
    OwnedIsolated {
        ownership_ref: SourceName,
        recipe: SourcePath,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TestScenario {
    pub id: SourceName,
    pub entry: TestEntry,
    pub candidate: TestCandidate,
    pub fixtures: Vec<TestFixture>,
    pub runner: TestRunner,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub expectations: Vec<TestExpectation>,
    pub cleanup: TestCleanup,
    pub checks: Vec<ScenarioCheck>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ScenarioCheck {
    Forward,
    DownUp,
    Resume,
    OriginalVersusSquash,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TestSuiteDocument {
    pub kind: TestSuiteKind,
    pub dsl_version: DslVersionOne,
    pub suite_id: SourceName,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub scenarios: Vec<TestScenario>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AuthoredDocument {
    Project(ProjectDocument),
    Fragment(FragmentDocument),
    Change(ChangeDocument),
    TestSuite(TestSuiteDocument),
    Values(ValuesDocument),
    Targets(TargetsDocument),
}
