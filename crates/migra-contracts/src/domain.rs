//! Fixed domain wire data. These public DTOs are unchecked input, never proofs,
//! validated core constructors, runtime handles, or executable implementations.

use crate::{
    ArtifactRef, BindingIdentity, BlobRef, CommandDiagnostic, ConditionStatus, Digest,
    EffectStatus, EvidenceRef, OpaqueId, Revision, SchemaRef, UInt64Decimal,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// Declaration macros only: they keep the same closed-record policy on every DTO.
macro_rules! record {
    ($(#[$meta:meta])* pub struct $name:ident { $($fields:tt)* }) => {
        #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(deny_unknown_fields)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        $(#[$meta])*
        pub struct $name { $($fields)* }
    };
}

macro_rules! states {
    (pub enum $name:ident { $($variants:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(rename_all = "snake_case")]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum $name { $($variants),+ }
    };
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Name(
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[^\x00]+$")))] pub String,
);
pub type Diagnostics = Vec<CommandDiagnostic>;

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Pointer(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^(?:/(?:[^~/]|~[01])*)*$"))
    )]
    pub String,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SafeInt(
    #[cfg_attr(feature = "schema", schemars(range(min = -9007199254740991_i64, max = 9007199254740991_i64)))]
    pub i64,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PositiveInt(#[cfg_attr(feature = "schema", schemars(range(min = 1)))] pub u32);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VirtualPath(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(
            pattern = r"^(?!/)(?![A-Za-z]:)(?!.*\\)(?!.*\x00)(?!\.{1,2}(?:/|$))(?!.*(?:/\.{1,2})(?:/|$))[^/]+(?:/[^/]+)*$"
        ))
    )]
    pub String,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StepPath(#[cfg_attr(feature = "schema", schemars(length(min = 1)))] pub Vec<Name>);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Base64Bytes(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(
            pattern = r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$"
        ))
    )]
    pub String,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Timestamp(
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z$"), extend("format" = "date-time")))]
    pub String,
);

/// Ordinary JSON objects remain objects, including an object with `kind="null"`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PublicValue {
    Boolean(bool),
    Integer(SafeInt),
    String(String),
    List(Vec<PublicValue>),
    Map(BTreeMap<String, PublicValue>),
}

record!(
    pub struct TypeRef {
        pub schema: SchemaRef,
        pub pointer: Pointer,
    }
);
record!(
    pub struct ResourceBudget {
        pub limits: BTreeMap<Name, UInt64Decimal>,
    }
);
record!(
    pub struct SchemaBoundPayload {
        pub schema: SchemaRef,
        pub template: ArtifactRef,
        pub bindings: BTreeMap<Pointer, ValueExpr>,
    }
);

// Full locked runtime identity; the root diagnostic profile projection is separate.
record!(
    pub struct FixedRuntimeProfileRef {
        pub adapter_id: OpaqueId,
        pub descriptor: ArtifactRef,
        pub profile_id: OpaqueId,
        pub runtime_manifest: ArtifactRef,
    }
);
record!(
    pub struct ArtifactEntry {
        pub name: Name,
        pub artifact: ArtifactRef,
    }
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ValueExpr {
    Literal {
        value: PublicValue,
    },
    Null {},
    Input {
        name: Name,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pointer: Option<Pointer>,
    },
    Resource {
        name: Name,
    },
    Secret {
        name: Name,
    },
    StepOutput {
        step: StepPath,
        pointer: Pointer,
    },
}

states!(
    pub enum InputPhase {
        Build,
        Plan,
    }
);
states!(
    pub enum ValuePhase {
        Build,
        Plan,
        Dispatch,
    }
);
states!(
    pub enum SecretPurpose {
        SemanticPayload,
        Credential,
    }
);
states!(
    pub enum Sensitivity {
        Public,
        Protected,
    }
);
states!(
    pub enum Access {
        Read,
        Write,
    }
);
states!(
    pub enum CoverageMode {
        WholeObject,
        DeclaredSubset,
    }
);
states!(
    pub enum TransactionRequirement {
        Required,
        Forbidden,
        ExecutorDefined,
    }
);
states!(
    pub enum CompletionRequirement {
        EffectReceipt,
        StateSatisfaction,
    }
);
states!(
    pub enum UnknownPolicy {
        Block,
    }
);
states!(
    pub enum CheckpointAtomicity {
        SameCommit,
        RecoverableSeparate,
    }
);

record!(
    pub struct InputDecl {
        pub name: Name,
        pub r#type: TypeRef,
        pub phase: InputPhase,
        pub required: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub default: Option<ValueExpr>,
    }
);
record!(
    pub struct ResourceDecl {
        pub name: Name,
        pub kind: Name,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub adapter: Option<OpaqueId>,
    }
);
record!(
    pub struct SecretDecl {
        pub name: Name,
        pub r#type: TypeRef,
        pub purpose: SecretPurpose,
    }
);
record!(
    pub struct OutputContract {
        pub r#type: TypeRef,
        pub sensitivity: Sensitivity,
        pub required_for_completion: bool,
    }
);
record!(
    pub struct ObjectSelector {
        pub r#type: Name,
        pub version: PositiveInt,
        pub schema: SchemaRef,
        pub value: ArtifactRef,
    }
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EffectSelection {
    Precise {
        selector: ObjectSelector,
    },
    Opaque {
        reason: String,
        upper_bound: ObjectSelector,
    },
}
record!(
    pub struct EffectScope {
        pub resource: Name,
        pub access: Access,
        pub selection: EffectSelection,
    }
);
record!(
    pub struct ObjectCoverage {
        pub selection: ObjectSelector,
        pub mode: CoverageMode,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub required_facets: Vec<Name>,
    }
);
record!(
    pub struct Evidence {
        pub artifact: ArtifactRef,
        pub observed_at: Timestamp,
        pub coverage: ObjectCoverage,
        pub profile: FixedRuntimeProfileRef,
    }
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RecoveryContract {
    None {},
    TransactionReceipt {
        receipt_schema: SchemaRef,
    },
    ProviderIdempotency {
        key_input: ValueExpr,
        validity: UInt64Decimal,
        lookup: SchemaBoundPayload,
    },
    EffectProbe {
        probe: SchemaBoundPayload,
        coverage: ObjectCoverage,
    },
    ResumableExecutor {
        checkpoint_schema: SchemaRef,
        protocol: SchemaBoundPayload,
    },
}
record!(
    pub struct Operation {
        pub r#type: Name,
        pub version: PositiveInt,
        pub schema: SchemaRef,
        pub resource: Name,
        pub payload: SchemaBoundPayload,
        pub effects: Vec<EffectScope>,
        pub transaction: TransactionRequirement,
        pub completion: CompletionRequirement,
        pub recovery: RecoveryContract,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub output: Option<OutputContract>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub required_capabilities: Vec<Name>,
    }
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Expectation {
    Boolean {
        value: bool,
    },
    Typed {
        r#type: TypeRef,
        predicate: Box<SchemaBoundPayload>,
    },
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Condition {
    Satisfied {
        evidence: Vec<Evidence>,
    },
    Unsatisfied {
        evidence: Vec<Evidence>,
    },
    Unknown {
        diagnostics: Diagnostics,
        evidence: Vec<Evidence>,
    },
    NotChecked {
        reason: Name,
    },
}
record!(
    pub struct StepHeader {
        pub id: Name,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub needs: Vec<Name>,
    }
);
states!(
    pub enum InvokeKind {
        Invoke,
    }
);
states!(
    pub enum AssertKind {
        Assert,
    }
);
states!(
    pub enum AtomicKind {
        Atomic,
    }
);
states!(
    pub enum BatchKind {
        Batch,
    }
);
record!(
    pub struct InvokeStep {
        pub kind: InvokeKind,
        pub header: StepHeader,
        pub operation: Operation,
    }
);
record!(
    pub struct AssertStep {
        pub kind: AssertKind,
        pub header: StepHeader,
        pub probe: Operation,
        pub expect: Expectation,
        pub coverage: ObjectCoverage,
        pub on_unknown: UnknownPolicy,
    }
);
record!(
    pub struct AtomicOutput {
        pub source: ValueExpr,
        pub contract: OutputContract,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AtomicMemberStep {
    Invoke(Box<InvokeStep>),
    Assert(Box<AssertStep>),
}
record!(
    pub struct AtomicStep {
        pub kind: AtomicKind,
        pub header: StepHeader,
        pub resource: Name,
        pub bindings: BTreeMap<Name, ValueExpr>,
        pub steps: Vec<AtomicMemberStep>,
        pub outputs: BTreeMap<Name, AtomicOutput>,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BatchBodyStep {
    Invoke(Box<InvokeStep>),
    Assert(Box<AssertStep>),
    Atomic(Box<AtomicStep>),
}
record!(
    pub struct BatchIdentity {
        pub stable_key: Pointer,
        pub key_type: TypeRef,
        pub source_version: ValueExpr,
        pub source_set_policy: SchemaBoundPayload,
    }
);
record!(
    pub struct BatchCheckpoint {
        pub codec: SchemaRef,
        pub effect_atomicity: CheckpointAtomicity,
        pub recovery: RecoveryContract,
    }
);
record!(
    pub struct BatchTermination {
        pub predicate: SchemaBoundPayload,
        pub required_coverage: ObjectCoverage,
    }
);
record!(
    pub struct BatchBudget {
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"const": "0"})))]
        pub batch_size: UInt64Decimal,
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"const": "0"})))]
        pub concurrency: UInt64Decimal,
        pub execution: ResourceBudget,
    }
);
record!(
    pub struct BatchStep {
        pub kind: BatchKind,
        pub header: StepHeader,
        pub bindings: BTreeMap<Name, ValueExpr>,
        pub item_input: Name,
        pub iterator: SchemaBoundPayload,
        pub identity: BatchIdentity,
        pub body: Vec<BatchBodyStep>,
        pub checkpoint: BatchCheckpoint,
        pub termination: BatchTermination,
        pub budget: BatchBudget,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub output: Option<OutputContract>,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Step {
    Invoke(Box<InvokeStep>),
    Assert(Box<AssertStep>),
    Atomic(Box<AtomicStep>),
    Batch(Box<BatchStep>),
}
record!(
    pub struct Obligation {
        pub id: OpaqueId,
        pub revision: Revision,
        pub completion: CompletionRequirement,
        pub step: StepPath,
        pub coverage: ObjectCoverage,
        pub required_evidence_schema: SchemaRef,
    }
);
states!(
    pub enum ReverseKind {
        StructuralReverse,
        Compensation,
        Restore,
    }
);
record!(
    pub struct ReverseRecipe {
        pub kind: ReverseKind,
        pub recipe: ArtifactRef,
        pub prerequisites: Vec<SchemaBoundPayload>,
        pub retained_assets: Vec<ArtifactRef>,
    }
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CandidateContext {
    Graph {
        project_id: OpaqueId,
        graph_id: OpaqueId,
    },
    Metadata {
        project_id: OpaqueId,
        selection: Box<PlanSelection>,
        intent: Box<PlanIntent>,
    },
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RecipeKind {
    #[serde(rename = "migra.ir")]
    MigraIr,
}
record!(
    pub struct RecipeIr {
        pub kind: RecipeKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub ir_version: u8,
        pub context: CandidateContext,
        pub change_id: OpaqueId,
        pub resources: Vec<ResourceDecl>,
        pub inputs: Vec<InputDecl>,
        pub secrets: Vec<SecretDecl>,
        pub steps: Vec<Step>,
        pub obligations: Vec<Obligation>,
        pub reverse: Vec<ReverseRecipe>,
    }
);

states!(
    pub enum SourceRole {
        Document,
        Native,
        Dataset,
    }
);
record!(
    pub struct SourceFile {
        pub path: VirtualPath,
        pub role: SourceRole,
        pub bytes: Base64Bytes,
        pub digest: Digest,
    }
);
record!(
    pub struct SourceSnapshot {
        pub files: Vec<SourceFile>,
        pub entry: VirtualPath,
        pub source_digest: Digest,
        pub source_revision: Revision,
    }
);
// These content projections exclude their own digest. The source closure also
// excludes mutable capture revisions; compilation binds the lock by its exact
// immutable artifact reference rather than a host-local lock observation token.
record!(
    pub struct SourceClosureProjection {
        pub files: Vec<SourceFile>,
        pub entry: VirtualPath,
    }
);
record!(
    pub struct CompilationProjection {
        pub source: SourceSnapshot,
        pub lock: ArtifactRef,
        pub project_id: OpaqueId,
        pub graph_id: OpaqueId,
        pub build_inputs: Vec<CompileInput>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        pub base_candidate: Option<ArtifactRef>,
    }
);
record!(
    pub struct CompilationProvenance {
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub format_version: u32,
        pub entries: Vec<ProvenanceEntry>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub inputs: Vec<ArtifactRef>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub observations: Vec<ArtifactRef>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub boundaries: Vec<Name>,
    }
);
record!(
    pub struct PinnedComponent {
        pub id: Name,
        #[cfg_attr(
            feature = "schema",
            schemars(length(min = 1), regex(pattern = r"^(?!latest$)(?!.*[~^*<>=|\s]).+$"))
        )]
        pub version: String,
        pub manifest: ArtifactRef,
        pub assets: Vec<ArtifactEntry>,
    }
);
record!(
    pub struct ProjectConfigProfile {
        pub schema: SchemaRef,
        pub normalizer: PinnedComponent,
        pub defaults: ArtifactRef,
    }
);
record!(
    pub struct SchemaClosure {
        pub roots: Vec<SchemaRef>,
        pub documents: Vec<ArtifactEntry>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub supported_vocabularies: Vec<String>,
    }
);
record!(
    pub struct OperationRegistration {
        pub r#type: Name,
        pub version: PositiveInt,
        pub schema: SchemaRef,
        pub payload_schema: SchemaRef,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub profiles: Vec<OpaqueId>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub required_capabilities: Vec<Name>,
    }
);
states!(
    pub enum DocumentKind {
        Project,
        Fragment,
        Change,
        TestSuite,
        Values,
        Targets,
    }
);
record!(
    #[cfg_attr(feature = "schema", schemars(extend("allOf" = [{
    "if": {"properties": {"kind": {"const": "project"}}, "required": ["kind"]},
    "then": {"not": {"required": ["dsl_version"]}},
    "else": {"required": ["dsl_version"], "properties": {"dsl_version": {"const": 1}}}
}])))]
    pub struct DocumentProfile {
        pub kind: DocumentKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub dsl_version: Option<PositiveInt>,
        pub schema: SchemaRef,
        pub normalizer: PinnedComponent,
        pub defaults: ArtifactRef,
    }
);
states!(
    pub enum WriterKind {
        BuiltinStatic,
        External,
    }
);
record!(
    pub struct WriterBinding {
        pub id: OpaqueId,
        pub kind: WriterKind,
        pub component: PinnedComponent,
        pub input_schema: SchemaRef,
        pub output_schema: SchemaRef,
        pub allowed_effects: Vec<EffectScope>,
    }
);
record!(
    pub struct WriterAttemptRef {
        pub attempt_id: OpaqueId,
        pub request_id: OpaqueId,
        pub snapshot: Digest,
        pub writer: WriterBinding,
        pub output: ArtifactRef,
        pub evidence: Vec<ArtifactRef>,
    }
);
record!(
    pub struct LockSnapshot {
        pub artifact: ArtifactRef,
        pub bytes: Base64Bytes,
        pub revision: Revision,
        pub project_id: OpaqueId,
        pub project_config: ProjectConfigProfile,
        pub document_profiles: Vec<DocumentProfile>,
        pub compiler: PinnedComponent,
        pub writers: Vec<WriterBinding>,
        pub profiles: Vec<FixedRuntimeProfileRef>,
        pub schemas: SchemaClosure,
        pub operations: Vec<OperationRegistration>,
    }
);
record!(
    pub struct CompileInput {
        pub name: Name,
        pub r#type: TypeRef,
        pub value: ValueExpr,
    }
);
record!(
    pub struct CompilationSnapshot {
        pub source: SourceSnapshot,
        pub lock: LockSnapshot,
        pub project_id: OpaqueId,
        pub graph_id: OpaqueId,
        pub build_inputs: Vec<CompileInput>,
        pub snapshot_digest: Digest,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        pub base_candidate: Option<ArtifactRef>,
    }
);
record!(
    pub struct AssetEntry {
        pub path: VirtualPath,
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        pub media_type: String,
        pub blob: BlobRef,
        pub sensitivity: Sensitivity,
    }
);
record!(
    pub struct ByteRange {
        pub start: UInt64Decimal,
        pub end: UInt64Decimal,
    }
);
record!(
    pub struct ProvenanceEntry {
        pub output_pointer: Pointer,
        pub source_path: VirtualPath,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub source_pointer: Option<Pointer>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub byte_range: Option<ByteRange>,
    }
);
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CandidateKind {
    #[serde(rename = "migra.candidate")]
    MigraCandidate,
}
record!(
    pub struct CandidateManifest {
        pub kind: CandidateKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub candidate_version: u8,
        pub context: CandidateContext,
        pub ir: ArtifactRef,
        pub source: ArtifactRef,
        pub source_digest: Digest,
        pub lock: ArtifactRef,
        pub compiler: PinnedComponent,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub writer_attempt: Option<WriterAttemptRef>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        pub base_candidate: Option<ArtifactRef>,
        pub schemas: Vec<SchemaRef>,
        pub assets: Vec<AssetEntry>,
        pub provenance: ArtifactRef,
    }
);
record!(
    pub struct InlineBlob {
        pub r#ref: BlobRef,
        pub bytes: Base64Bytes,
    }
);
record!(
    pub struct CandidateBundle {
        pub manifest: CandidateManifest,
        pub candidate: ArtifactRef,
        pub ir: RecipeIr,
        pub blobs: Vec<InlineBlob>,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CandidateValidationInput {
    SourceCompilation {
        snapshot: Box<CompilationSnapshot>,
    },
    MetadataBuild {
        input: Box<MetadataCandidateInput>,
        lock: Box<LockSnapshot>,
    },
}
record!(
    pub struct PlanBinding {
        pub resource: Name,
        pub identity: BindingIdentity,
        pub binding_ref: ArtifactRef,
        pub binding_revision: Revision,
        pub selector: ObjectSelector,
        pub profile: FixedRuntimeProfileRef,
    }
);
record!(
    pub struct SemanticSecretBinding {
        pub name: Name,
        pub provider: Name,
        pub version: String,
        pub protected_ref: ArtifactRef,
        pub r#type: TypeRef,
    }
);
record!(
    pub struct NamedCondition {
        pub id: Name,
        pub condition: Condition,
    }
);
record!(
    pub struct RecoveryLink {
        pub run_id: OpaqueId,
        pub expected_revision: Revision,
    }
);
record!(
    pub struct BoundPlanCore {
        pub plan: ArtifactRef,
        pub candidate: ArtifactRef,
        pub intent: PlanIntent,
        pub bindings: Vec<PlanBinding>,
        pub plan_inputs: Vec<CompileInput>,
        pub semantic_secrets: Vec<SemanticSecretBinding>,
        pub conditions: Vec<NamedCondition>,
        pub guard_contracts: Vec<ArtifactRef>,
        pub policy: ArtifactRef,
        pub execution: ArtifactRef,
        pub obligations: Vec<Obligation>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub recovery_link: Option<RecoveryLink>,
        pub retention: Vec<ArtifactRef>,
    }
);
states!(
    pub enum RecheckRequirement {
        GuardRequired,
        DispatchRequired,
        Informational,
    }
);
record!(
    pub struct PlanObservation {
        pub id: Name,
        pub condition: Condition,
        pub recheck: RecheckRequirement,
    }
);
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanKind {
    #[serde(rename = "migra.plan")]
    MigraPlan,
}
record!(
    pub struct BoundPlanManifest {
        pub kind: PlanKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub plan_version: u8,
        pub candidate: ArtifactRef,
        pub project_id: OpaqueId,
        pub intent: PlanIntent,
        pub bindings: Vec<PlanBinding>,
        pub plan_inputs: Vec<CompileInput>,
        pub semantic_secrets: Vec<SemanticSecretBinding>,
        pub observations: Vec<PlanObservation>,
        pub guard_contracts: Vec<ArtifactRef>,
        pub policy: ArtifactRef,
        pub execution: ArtifactRef,
        pub obligations: Vec<Obligation>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub recovery_link: Option<RecoveryLink>,
        pub retention: Vec<ArtifactRef>,
    }
);
record!(
    pub struct BoundPlanBundle {
        pub plan: ArtifactRef,
        pub manifest: BoundPlanManifest,
        pub canonical_bytes: Base64Bytes,
        pub execution_manifest: crate::execution::ExecutionManifest,
        pub core: BoundPlanCore,
    }
);
record!(
    /// Serializable claims are a report projection, never an internal proof.
    /// ```compile_fail
    /// fn restore(dto: migra_contracts::domain::ValidationProof) -> migra_core::ValidationProof {
    ///     Box::new(dto)
    /// }
    /// ```
    pub struct ValidationProof {
        pub schema: SchemaRef,
        pub subject: ArtifactRef,
        pub validator: PinnedComponent,
        pub report: ArtifactRef,
    }
);
states!(
    pub enum DomainViolationCode {
        InvalidShape,
        DuplicateIdentity,
        UnresolvedReference,
        DependencyCycle,
        TypeMismatch,
        PhaseMismatch,
        UnsupportedSemantics,
        DigestMismatch,
        IdentityMismatch,
        MissingFixedBytes,
        StaleRevision,
        InvalidTransition,
        UnresolvedEffect,
        OutputUnavailable,
        ScopeViolation,
        BudgetExceeded,
    }
);
record!(
    pub struct DomainViolation {
        pub code: DomainViolationCode,
        pub diagnostics: Diagnostics,
    }
);
record!(
    pub struct QualifiedStep {
        pub path: StepPath,
        pub step: Step,
    }
);
record!(
    pub struct ValueEnvironment {
        pub phase: ValuePhase,
        pub inputs: BTreeMap<Name, ResolvedValue>,
        pub resources: BTreeMap<Name, ArtifactRef>,
        pub secrets: BTreeMap<Name, SemanticSecretBinding>,
        pub predecessor_outputs: Vec<OutputValue>,
        pub current_path: StepPath,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub iteration_key: Option<BlobRef>,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ResolvedValue {
    Public {
        r#type: TypeRef,
        value: PublicValue,
    },
    Null {
        r#type: TypeRef,
    },
    Protected {
        r#type: TypeRef,
        reference: ArtifactRef,
    },
    Resource {
        reference: ArtifactRef,
    },
}
states!(
    pub enum OutputVisibility {
        Committed,
        ContainerInternal,
    }
);
record!(
    pub struct OutputValue {
        pub step: StepPath,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub iteration_key: Option<BlobRef>,
        pub value: ResolvedValue,
        pub evidence: Vec<Evidence>,
        pub visibility: OutputVisibility,
    }
);
states!(
    pub enum ReadinessDecision {
        Ready,
        WaitingDependency,
        BlockedUnknown,
        BlockedOutput,
        BlockedAuthority,
        Complete,
    }
);
record!(
    pub struct Readiness {
        pub step: StepPath,
        pub decision: ReadinessDecision,
        pub diagnostics: Diagnostics,
    }
);

states!(
    pub enum DispatchKnowledge {
        NotStarted,
        Sent,
        Unknown,
    }
);
states!(
    pub enum CompletionKnowledge {
        Pending,
        Running,
        Committed,
        RolledBack,
        FailedConfirmed,
        StateSatisfied,
        Unknown,
    }
);
states!(
    pub enum ChangeKnowledge {
        None,
        Partial,
        Complete,
        Unknown,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutputKnowledge {
    NotRequired {},
    Available { values: Vec<OutputValue> },
    Unavailable { diagnostics: Diagnostics },
    Unknown {},
}
states!(
    pub enum AttemptStatus {
        Prepared,
        Dispatched,
        Observing,
        Closed,
        Unknown,
    }
);
states!(
    pub enum CancellationKnowledge {
        None,
        Requested,
        Attempted,
        Confirmed,
    }
);
states!(
    pub enum RecoveryState {
        Open,
        ReconcileRequired,
        ResumeForbidden,
    }
);
states!(
    pub enum AdmissionKnowledge {
        Admitted,
        Unknown,
    }
);
states!(
    pub enum ResourceReleaseKnowledge {
        Released,
        Unknown,
    }
);
record!(
    pub struct AttemptState {
        pub attempt_id: OpaqueId,
        pub generation: OpaqueId,
        pub profile: FixedRuntimeProfileRef,
        pub status: AttemptStatus,
        pub cancel: CancellationKnowledge,
        pub dispatch_fenced: bool,
    }
);
record!(
    pub struct EffectState {
        pub effect_id: OpaqueId,
        pub step: StepPath,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub iteration_key: Option<BlobRef>,
        pub dispatch: DispatchKnowledge,
        pub completion: CompletionKnowledge,
        pub changes: ChangeKnowledge,
        pub output: OutputKnowledge,
        pub attempts: Vec<AttemptState>,
        pub evidence: Vec<Evidence>,
        pub recovery: RecoveryState,
    }
);
record!(
    pub struct RunState {
        pub run_id: OpaqueId,
        pub plan: ArtifactRef,
        pub revision: Revision,
        pub effects: Vec<EffectState>,
        pub conditions: BTreeMap<Name, Condition>,
        pub admission: AdmissionKnowledge,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub recovery_owner: Option<OpaqueId>,
        pub stop_new_dispatch: bool,
    }
);
record!(
    pub struct EffectFact {
        pub effect_id: OpaqueId,
        pub attempt_id: OpaqueId,
        pub generation: OpaqueId,
        pub dispatch: DispatchKnowledge,
        pub completion: CompletionKnowledge,
        pub changes: ChangeKnowledge,
        pub output: OutputKnowledge,
        pub evidence: Vec<Evidence>,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TransitionEvent {
    Prepare {
        expected_revision: Revision,
        effect: Box<EffectState>,
        attempt: Box<AttemptState>,
    },
    DispatchIntent {
        expected_revision: Revision,
        effect_id: OpaqueId,
        attempt_id: OpaqueId,
    },
    Observe {
        expected_revision: Revision,
        fact: EffectFact,
    },
    StoreOutput {
        expected_revision: Revision,
        effect_id: OpaqueId,
        values: Vec<OutputValue>,
        evidence: Vec<Evidence>,
    },
    RequestCancel {
        expected_revision: Revision,
        effect_id: OpaqueId,
        attempt_id: OpaqueId,
        generation: OpaqueId,
        transmitted: bool,
        evidence: Vec<Evidence>,
    },
    CloseAttempt {
        expected_revision: Revision,
        effect_id: OpaqueId,
        attempt_id: OpaqueId,
        generation: OpaqueId,
        resource_state: ResourceReleaseKnowledge,
        evidence: Vec<Evidence>,
    },
    ReconcileBoundary {
        expected_revision: Revision,
        effect_id: OpaqueId,
        evidence: Vec<Evidence>,
        original_writer_stopped: bool,
        original_guard_released: bool,
        current_preconditions: Condition,
    },
    RecoveryClaim {
        expected_revision: Revision,
        owner: OpaqueId,
    },
    RecoveryRelease {
        expected_revision: Revision,
        owner: OpaqueId,
        resume_allowed: bool,
        evidence: Vec<Evidence>,
    },
}
record!(
    pub struct StateDelta {
        pub expected_revision: Revision,
        pub next: RunState,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub changed_effects: Vec<OpaqueId>,
        pub required_evidence: Vec<ArtifactRef>,
    }
);
states!(
    pub enum RunDisposition {
        Runnable,
        Waiting,
        Completed,
        Failed,
        ReconcileRequired,
        ResumeForbidden,
    }
);
record!(
    pub struct RunAssessment {
        pub effect: EffectStatus,
        pub condition: ConditionStatus,
        pub disposition: RunDisposition,
        pub diagnostics: Diagnostics,
    }
);

// Shared authoring/application value data; service traits live in migra-app.
states!(
    pub enum CheckLayer {
        TomlSyntax,
        TomlProfile,
        DocumentSchema,
        StaticSemantics,
        OperationPayload,
        NativeRuntime,
        LiveTarget,
        ExternalWriter,
    }
);
states!(
    pub enum LayerStatus {
        Passed,
        Failed,
        Unknown,
        NotChecked,
    }
);
record!(
    pub struct LayerResult {
        pub layer: CheckLayer,
        pub status: LayerStatus,
        pub diagnostics: Diagnostics,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Determinism {
    Deterministic {
        inputs: Vec<ArtifactRef>,
    },
    BoundedNondeterminism {
        observations: Vec<ArtifactRef>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        boundaries: Vec<Name>,
    },
}
record!(
    pub struct LoweringSnapshot {
        pub snapshot: CompilationSnapshot,
        pub writer: WriterBinding,
        pub input_ir: RecipeIr,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub facts: Option<SchemaBoundPayload>,
    }
);
record!(
    pub struct LoweredOperations {
        pub recipe: RecipeIr,
        pub assets: Vec<AssetEntry>,
        pub source_map: Vec<ProvenanceEntry>,
        pub determinism: Determinism,
        pub generated_blobs: Vec<InlineBlob>,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ArtifactSelector {
    Exact {
        artifact: ArtifactRef,
    },
    Registered {
        id: Name,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        expected_revision: Option<Revision>,
    },
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum GoalSelection {
    Artifact { selector: ArtifactSelector },
    BindingGoal { binding_id: OpaqueId },
}
record!(
    pub struct ScalarTargetSelection {
        pub registered_target_id: OpaqueId,
        pub scope_id: OpaqueId,
        pub graph_id: OpaqueId,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub environment: Option<Name>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub binding_id: Option<OpaqueId>,
    }
);
record!(
    pub struct ResourcePlanSelection {
        pub resource: Name,
        pub binding_ref: ArtifactRef,
        pub binding_revision: Revision,
        pub profile: FixedRuntimeProfileRef,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub environment: Option<Name>,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanSelection {
    Single {
        target: ScalarTargetSelection,
    },
    Resources {
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        bindings: Vec<ResourcePlanSelection>,
    },
    ExplicitSet {
        targets_document: SourceSnapshot,
    },
    Storage {
        store: ArtifactRef,
        expected_catalog_revision: Revision,
    },
    ScopeTransition {
        registered_target_id: OpaqueId,
        project_id: OpaqueId,
        scope_id: OpaqueId,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        environment: Option<Name>,
    },
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanIntent {
    Forward {
        goal: GoalSelection,
    },
    Down {
        goal: GoalSelection,
    },
    Revert {
        change_id: OpaqueId,
    },
    Recover {
        from_run: OpaqueId,
    },
    Adopt {
        squash: ArtifactSelector,
    },
    Baseline {
        state: ArtifactRef,
        management_scope: ObjectSelector,
        initialize_authority: bool,
    },
    Repair {
        from_run: OpaqueId,
        correction_evidence: ArtifactRef,
    },
    Scope {
        to_scope_revision: Revision,
    },
    Restore {
        source: ArtifactRef,
        concurrent_write_policy: ArtifactRef,
    },
    Prune {
        #[cfg_attr(feature = "schema", schemars(extend("x-migra-deletion-targets" = true)))]
        objects: Vec<ArtifactRef>,
        retention_scope: ArtifactRef,
    },
    /// Run one pending file of an adopted external tool under its own rules
    /// and record it in that tool's ledger. `binding` is the fixed reader
    /// binding; `file` is the `sqlite.migration.file` payload.
    ExternalFile {
        binding: ArtifactRef,
        file: ArtifactRef,
    },
}
record!(
    pub struct ResourceRevision {
        pub resource: ArtifactRef,
        pub revision: Revision,
    }
);
record!(
    pub struct MetadataCandidateInput {
        pub project_id: OpaqueId,
        pub intent: PlanIntent,
        pub selection: PlanSelection,
        pub expected_revisions: Vec<ResourceRevision>,
        pub builtin_recipe: PinnedComponent,
        pub profiles: Vec<FixedRuntimeProfileRef>,
        pub fixed_records: Vec<ArtifactRef>,
    }
);
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MetadataCandidateSourceKind {
    #[serde(rename = "migra.metadata_candidate_source")]
    MetadataCandidateSource,
}
record!(
    pub struct MetadataCandidateSource {
        pub kind: MetadataCandidateSourceKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub format_version: u8,
        pub input: MetadataCandidateInput,
    }
);

record!(
    pub struct OperationRef {
        pub candidate: ArtifactRef,
        pub step: StepPath,
    }
);
record!(
    pub struct ObligationRef {
        pub id: OpaqueId,
        pub revision: Revision,
    }
);
record!(
    pub struct SquashGraphNode {
        pub id: Name,
        pub artifact: ArtifactRef,
        pub state: ArtifactRef,
    }
);
record!(
    pub struct SquashGraphEdge {
        pub id: Name,
        pub from: Name,
        pub to: Name,
        pub recipe: ArtifactRef,
    }
);
record!(
    pub struct SquashGraphRange {
        pub nodes: Vec<SquashGraphNode>,
        pub edges: Vec<SquashGraphEdge>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub entries: Vec<Name>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub exits: Vec<Name>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub retained_internal_goals: Vec<Name>,
        pub external_dependencies: Vec<ArtifactRef>,
    }
);
record!(
    pub struct LeafLineage {
        pub leaf: ArtifactRef,
        pub through: Vec<ArtifactRef>,
    }
);
record!(
    pub struct RewriteRule {
        pub id: Name,
        pub version: PositiveInt,
        pub manifest: ArtifactRef,
    }
);

/// Disposition-specific fields encode the minimum rewrite proof shape directly.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SquashOperationMapping {
    Preserve {
        source: OperationRef,
        #[cfg_attr(feature = "schema", schemars(length(max = 0)))]
        replacement: Vec<OperationRef>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        rule: Option<RewriteRule>,
        evidence: Vec<ArtifactRef>,
    },
    Replace {
        source: OperationRef,
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        replacement: Vec<OperationRef>,
        rule: RewriteRule,
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        evidence: Vec<ArtifactRef>,
    },
    Omit {
        source: OperationRef,
        #[cfg_attr(feature = "schema", schemars(length(max = 0)))]
        replacement: Vec<OperationRef>,
        rule: RewriteRule,
        #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
        evidence: Vec<ArtifactRef>,
    },
}
states!(
    pub enum ObligationMappingMode {
        OriginalReceipt,
        CurrentPredicate,
        BootstrapEvidence,
        NotApplicableEmpty,
        PreserveOriginal,
    }
);
record!(
    #[cfg_attr(feature = "schema", schemars(extend("allOf" = [{
        "if": {"properties": {"mode": {"const": "current_predicate"}}, "required": ["mode"]},
        "then": {"required": ["predicate"]}
    }])))]
    pub struct SquashObligationMapping {
        pub source: ObligationRef,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub replacement: Option<ObligationRef>,
        pub mode: ObligationMappingMode,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub predicate: Option<SchemaBoundPayload>,
        pub evidence: Vec<ArtifactRef>,
    }
);
states!(
    pub enum ActiveEffectPolicy {
        RequireReconciliation,
    }
);
record!(
    pub struct SquashEntryCondition {
        pub structure: ArtifactRef,
        pub required_obligations: Vec<ObligationRef>,
        pub required_receipts: Vec<ArtifactRef>,
        pub predicates: Vec<SchemaBoundPayload>,
        pub active_or_unknown_effects: ActiveEffectPolicy,
        pub empty_target: bool,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SquashRoute {
    OriginalContinue { recipes: Vec<ArtifactRef> },
    Optimized { candidate: ArtifactRef },
    Bridge { candidate: ArtifactRef },
    Bootstrap { candidate: ArtifactRef },
    RecoverFirst { original_closure: Vec<ArtifactRef> },
    Unsupported { diagnostics: Diagnostics },
}
record!(
    pub struct SquashEntry {
        pub id: Name,
        pub condition: SquashEntryCondition,
        pub route: SquashRoute,
        pub obligations: Vec<SquashObligationMapping>,
        pub required_inputs: Vec<InputDecl>,
        pub profile: FixedRuntimeProfileRef,
    }
);
record!(
    pub struct RewriteApplication {
        pub rule: RewriteRule,
        pub input: Vec<OperationRef>,
        pub output: Vec<OperationRef>,
        pub preconditions: Vec<SchemaBoundPayload>,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub allowed_entries: Vec<Name>,
        pub preserved_contract: ArtifactRef,
        pub evidence: Vec<ArtifactRef>,
    }
);
states!(
    pub enum PreservedBoundaryKind {
        TransactionCommit,
        Lock,
        Authorization,
        Checkpoint,
        Verification,
        Cutover,
        ExternalDependency,
    }
);
record!(
    pub struct PreservedBoundary {
        pub kind: PreservedBoundaryKind,
        pub before: Vec<OperationRef>,
        pub after: Vec<OperationRef>,
        pub contract: ArtifactRef,
    }
);
record!(
    pub struct PreservedSegment {
        pub original: Vec<OperationRef>,
        pub reason: Name,
        pub boundaries: Vec<PreservedBoundary>,
    }
);
record!(
    pub struct SquashReverseCheckpoint {
        pub entry_id: Name,
        pub state: ArtifactRef,
        pub recipe: ReverseRecipe,
        pub required_originals: Vec<ArtifactRef>,
        pub required_data: Vec<ArtifactRef>,
        pub eligibility: Vec<SchemaBoundPayload>,
        pub evidence: Vec<ArtifactRef>,
    }
);
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SquashKind {
    #[serde(rename = "migra.squash")]
    MigraSquash,
}
record!(
    pub struct SquashManifest {
        pub kind: SquashKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub format_version: u8,
        pub squash_id: OpaqueId,
        pub source_graph: ArtifactRef,
        pub source_catalog_revision: Revision,
        pub source_artifacts: Vec<ArtifactRef>,
        pub parent_squashes: Vec<ArtifactRef>,
        pub leaf_lineage: Vec<LeafLineage>,
        pub range: SquashGraphRange,
        pub operations: Vec<SquashOperationMapping>,
        pub entries: Vec<SquashEntry>,
        pub rewrites: Vec<RewriteApplication>,
        pub preserved_segments: Vec<PreservedSegment>,
        pub reverse_checkpoints: Vec<SquashReverseCheckpoint>,
        pub support_policy: ArtifactRef,
        pub compiler: PinnedComponent,
        pub profiles: Vec<FixedRuntimeProfileRef>,
        pub schemas: Vec<SchemaRef>,
        pub retained_assets: Vec<ArtifactRef>,
        pub provenance: ArtifactRef,
    }
);
record!(
    pub struct SquashVerificationReport {
        pub manifest: ArtifactRef,
        pub entry_id: Name,
        pub fixture: ArtifactRef,
        pub runtime_closure: ArtifactRef,
        pub layers: Vec<LayerResult>,
        pub checked_contract: ArtifactRef,
        pub evidence: Vec<ArtifactRef>,
    }
);
states!(
    pub enum SquashCatalogStatus {
        Prepared,
        Published,
        Retired,
    }
);
record!(
    pub struct SquashCatalogRecord {
        pub manifest: ArtifactRef,
        pub status: SquashCatalogStatus,
        pub support_policy: ArtifactRef,
        pub support_policy_revision: Revision,
        pub verification: Vec<ArtifactRef>,
    }
);

states!(
    pub enum DraftStatus {
        Active,
        Removed,
    }
);
record!(
    pub struct WorkingSource {
        pub root_ref: ArtifactRef,
        pub entry: VirtualPath,
    }
);
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DraftKind {
    #[serde(rename = "migra.draft")]
    MigraDraft,
}
record!(
    pub struct DraftRecord {
        pub kind: DraftKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub format_version: u8,
        pub draft_id: OpaqueId,
        pub project_id: OpaqueId,
        pub name: String,
        pub original_source_digest: Digest,
        #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
        pub graphs: Vec<OpaqueId>,
        pub working_source: WorkingSource,
        pub status: DraftStatus,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub owning_worktree: Option<OpaqueId>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        pub base_candidate: Option<ArtifactRef>,
    }
);
record!(
    pub struct DraftView {
        pub record: DraftRecord,
        pub record_revision: Revision,
        pub source_fingerprint: Digest,
        pub view_revision: Revision,
    }
);
states!(
    pub enum CompileAttemptPhase {
        BeforeStart,
        Running,
        OutputCapture,
        Publication,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CompileAttemptState {
    Prepared {},
    Running {
        locator: ArtifactRef,
    },
    OutputReady {
        output: ArtifactRef,
        evidence: Vec<EvidenceRef>,
    },
    Published {
        candidate: ArtifactRef,
        receipt: ArtifactRef,
    },
    FailedConfirmed {
        diagnostics: Diagnostics,
        evidence: Vec<EvidenceRef>,
    },
    Unknown {
        phase: CompileAttemptPhase,
        evidence: Vec<EvidenceRef>,
    },
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CompileAttemptKind {
    #[serde(rename = "migra.compile_attempt")]
    MigraCompileAttempt,
}
record!(
    pub struct CompileAttemptRecord {
        pub kind: CompileAttemptKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub format_version: u8,
        pub attempt_id: OpaqueId,
        pub request_id: OpaqueId,
        pub meaning_digest: Digest,
        pub snapshot: ArtifactRef,
        pub writer: WriterBinding,
        pub state: CompileAttemptState,
    }
);
record!(
    pub struct BuildReceipt {
        pub request_id: OpaqueId,
        pub meaning_digest: Digest,
        pub draft_id: OpaqueId,
        pub draft_revision: Revision,
        pub snapshot: Digest,
        pub candidate: ArtifactRef,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub compile_attempt: Option<OpaqueId>,
        pub receipt: ArtifactRef,
    }
);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BuildInputSnapshotKind {
    #[serde(rename = "migra.build_input")]
    BuildInput,
}
record!(
    pub struct BuildInputSnapshot {
        pub kind: BuildInputSnapshotKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub format_version: u8,
        pub project_id: OpaqueId,
        pub worktree_id: OpaqueId,
        pub request_id: OpaqueId,
        pub meaning_digest: Digest,
        pub draft_id: OpaqueId,
        pub draft_revision: Revision,
        pub draft_record_revision: Revision,
        pub graph_id: OpaqueId,
        pub source: ArtifactRef,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
        pub base_candidate: Option<ArtifactRef>,
    }
);
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StaticBuildResultKind {
    #[serde(rename = "migra.static_build_result")]
    StaticBuildResult,
}
record!(
    pub struct StaticBuildResult {
        pub kind: StaticBuildResultKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub format_version: u8,
        pub input: ArtifactRef,
        pub compilation: ArtifactRef,
        pub candidate: ArtifactRef,
        pub compile_attempt_id: OpaqueId,
    }
);
states!(
    pub enum SourceAfterSnapshot {
        Unchanged,
        Changed,
        NotChecked,
    }
);
record!(
    pub struct ObjectOwnership {
        pub object: ObjectSelector,
        pub owner: Name,
    }
);
record!(
    pub struct ComposedSource {
        pub manifest: ArtifactRef,
        pub bytes: Base64Bytes,
        pub fragments: Vec<ArtifactRef>,
        pub ownership: Vec<ObjectOwnership>,
        pub obligations: Vec<Obligation>,
        pub provenance: Vec<ProvenanceEntry>,
    }
);
record!(
    pub struct PlanReceipt {
        pub request_id: OpaqueId,
        pub meaning_digest: Digest,
        pub plan: ArtifactRef,
        pub core: BoundPlanCore,
        pub observation_refs: Vec<ArtifactRef>,
        pub receipt: ArtifactRef,
    }
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ProjectRequestWorkflow {
    Build {
        draft_id: OpaqueId,
        draft_revision: Revision,
        graph_id: OpaqueId,
    },
    Plan {
        intent: Box<PlanIntent>,
        selection: Box<PlanSelection>,
    },
    SourceWrite {
        root_locator: OpaqueId,
        expected_revision: Revision,
    },
    Management {
        command_id: Name,
    },
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ProjectRequestResult {
    Build { receipt: Box<BuildReceipt> },
    Plan { receipt: Box<PlanReceipt> },
    PlanSet { index: ArtifactRef },
    SourceWrite { result: ArtifactRef },
    Management { result: ArtifactRef },
}

// Ordinary provider failures. Uncertain mutations use their explicit outcome union.
states!(
    pub enum ProviderErrorCode {
        InvalidInput,
        Unsupported,
        Denied,
        Conflict,
        NotFound,
        Unavailable,
        CursorExpired,
        BudgetExceeded,
        CancelledBeforeStart,
        IntegrityFailed,
        Internal,
    }
);
record!(
    pub struct PortErrorDto {
        pub code: ProviderErrorCode,
        pub diagnostics: Diagnostics,
        pub retry: crate::Retry,
        pub phase: crate::Phase,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ProjectRequestState {
    Prepared {
        operation_id: OpaqueId,
        closure: ArtifactRef,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        compile_attempt: Option<OpaqueId>,
    },
    Running {
        operation_id: OpaqueId,
        closure: ArtifactRef,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        compile_attempt: Option<OpaqueId>,
    },
    Completed {
        result: Box<ProjectRequestResult>,
        observed_at: Timestamp,
    },
    Unknown {
        operation_id: OpaqueId,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        compile_attempt: Option<OpaqueId>,
        evidence: Vec<EvidenceRef>,
        reconcile: ArtifactRef,
    },
    Rejected {
        error: PortErrorDto,
    },
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ProjectRequestKind {
    #[serde(rename = "migra.project_request")]
    MigraProjectRequest,
}
record!(
    pub struct ProjectRequestRecord {
        pub kind: ProjectRequestKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub format_version: u8,
        pub request_id: OpaqueId,
        pub meaning_digest: Digest,
        pub workflow: ProjectRequestWorkflow,
        pub state: ProjectRequestState,
    }
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BuildOutcome {
    Published {
        receipt: BuildReceipt,
        draft_revision: Revision,
        source_after_snapshot: SourceAfterSnapshot,
    },
    Existing {
        receipt: BuildReceipt,
        #[cfg_attr(feature = "schema", schemars(extend("const" = true)))]
        replayed: bool,
        original_observed_at: Timestamp,
    },
    WriterRequired {
        writer: WriterBinding,
        snapshot: Digest,
        diagnostics: Diagnostics,
    },
    Pending {
        attempt_id: OpaqueId,
        snapshot: Digest,
        diagnostics: Diagnostics,
    },
    Rejected {
        error: PortErrorDto,
    },
    Unknown {
        request_id: OpaqueId,
        meaning_digest: Digest,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        attempt: Option<OpaqueId>,
        evidence: Vec<EvidenceRef>,
        reconcile: ArtifactRef,
    },
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ComposeOutcome {
    Composed {
        source: ComposedSource,
        diagnostics: Diagnostics,
    },
    WriterRequired {
        writer: WriterBinding,
        diagnostics: Diagnostics,
    },
    Rejected {
        error: PortErrorDto,
    },
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanChildOutcome {
    Planned {
        selection: ScalarTargetSelection,
        receipt: Box<PlanReceipt>,
    },
    Rejected {
        selection: ScalarTargetSelection,
        error: PortErrorDto,
    },
    Unknown {
        selection: ScalarTargetSelection,
        request_id: OpaqueId,
        meaning_digest: Digest,
        evidence: Vec<EvidenceRef>,
        reconcile: ArtifactRef,
    },
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanSetKind {
    #[serde(rename = "migra.plan_set")]
    MigraPlanSet,
}
record!(
    pub struct PlanSetIndex {
        pub kind: PlanSetKind,
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
        pub format_version: u8,
        pub request_id: OpaqueId,
        pub meaning_digest: Digest,
        pub children: Vec<PlanChildOutcome>,
    }
);
states!(
    pub enum PlanSetCompleteness {
        Complete,
        Partial,
        Unknown,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanOutcome {
    Created {
        receipt: PlanReceipt,
    },
    Existing {
        receipt: PlanReceipt,
        #[cfg_attr(feature = "schema", schemars(extend("const" = true)))]
        replayed: bool,
        original_observed_at: Timestamp,
    },
    Set {
        index: ArtifactRef,
        result: PlanSetIndex,
        completeness: PlanSetCompleteness,
    },
    Rejected {
        error: PortErrorDto,
    },
    Unknown {
        request_id: OpaqueId,
        meaning_digest: Digest,
        evidence: Vec<EvidenceRef>,
        reconcile: ArtifactRef,
    },
}

record!(
    pub struct ReaderProfile {
        pub project_config: ProjectConfigProfile,
        pub documents: Vec<DocumentProfile>,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReaderSelection {
    Locked {
        profile: ReaderProfile,
        lock: ArtifactRef,
    },
    BuiltinBaseline {
        profile: ReaderProfile,
        release: ArtifactRef,
    },
}
record!(
    pub struct SourceLocation {
        pub path: VirtualPath,
        pub raw_start: UInt64Decimal,
        pub raw_end: UInt64Decimal,
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"const": "0"})))]
        pub line: UInt64Decimal,
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"const": "0"})))]
        pub column: UInt64Decimal,
    }
);
record!(
    pub struct SourceMapEntry {
        pub pointer: Pointer,
        pub primary: SourceLocation,
        pub related: Vec<SourceLocation>,
    }
);
record!(
    pub struct ParsedDocument {
        pub kind: DocumentKind,
        pub source: SourceFile,
        pub reader: ReaderSelection,
        pub normalized: PublicValue,
        pub normalized_digest: Digest,
        pub source_map: Vec<SourceMapEntry>,
        pub diagnostics: Diagnostics,
    }
);
record!(
    #[cfg_attr(feature = "schema", schemars(extend("allOf" = [{
    "if": {"properties": {"reader": {"properties": {"kind": {"const": "locked"}}, "required": ["kind"]}}, "required": ["reader"]},
    "then": {"properties": {"locked": {"const": true}}},
    "else": {"properties": {"locked": {"const": false}}}
}, {
    "properties": {"layers": {"items": {
        "if": {"properties": {"layer": {"enum": ["native_runtime", "live_target", "external_writer"]}}, "required": ["layer"]},
        "then": {"properties": {"status": {"const": "not_checked"}}}
    }}}
}])))]
    pub struct CheckReport {
        pub documents: Vec<ParsedDocument>,
        pub layers: Vec<LayerResult>,
        pub locked: bool,
        pub reader: ReaderSelection,
        pub checked_snapshot: Digest,
        pub diagnostics: Diagnostics,
    }
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WriterInput {
    StaticOnly {},
    ExternalOutput {
        attempt: Box<WriterAttemptRef>,
        output: Box<LoweredOperations>,
    },
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CompileOutcome {
    Compiled {
        bundle: Box<CandidateBundle>,
        diagnostics: Diagnostics,
    },
    WriterRequired {
        writer: Box<WriterBinding>,
        snapshot: Box<CompilationSnapshot>,
        input: Box<LoweringSnapshot>,
        diagnostics: Diagnostics,
    },
    Rejected {
        error: PortErrorDto,
    },
}
record!(
    pub struct FormatReport {
        pub source: VirtualPath,
        pub expected_source_revision: Revision,
        pub original_digest: Digest,
        pub formatted: Base64Bytes,
        pub formatted_digest: Digest,
        pub changed: bool,
        pub normalized_before: Digest,
        pub normalized_after: Digest,
        #[cfg_attr(feature = "schema", schemars(extend("const" = true)))]
        pub preserved_comments: bool,
        pub diagnostics: Diagnostics,
    }
);
record!(
    pub struct DocumentDiff {
        pub source: VirtualPath,
        pub destination: VirtualPath,
        pub before: Digest,
        pub after: Digest,
        pub semantic_change: bool,
        pub diagnostics: Diagnostics,
    }
);
states!(
    pub enum UpgradeIssueKind {
        Lossy,
        Unsupported,
        ManualAction,
    }
);
record!(
    pub struct UpgradeIssue {
        pub kind: UpgradeIssueKind,
        pub source: VirtualPath,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub pointer: Option<Pointer>,
        pub diagnostics: Diagnostics,
    }
);
record!(
    #[cfg_attr(feature = "schema", schemars(extend(
        "dependentRequired" = {
            "proposed_lock": ["proposed_lock_bytes"], "proposed_lock_bytes": ["proposed_lock"]
        },
        "allOf" = [{
            "if": {"properties": {"differences": {"contains": {
                "properties": {"semantic_change": {"const": true}}, "required": ["semantic_change"]
            }}}, "required": ["differences"]},
            "then": {"properties": {"requires_new_candidate": {"const": true}}}
        }]
    )))]
    pub struct UpgradeReport {
        pub sources: Vec<SourceFile>,
        pub differences: Vec<DocumentDiff>,
        pub issues: Vec<UpgradeIssue>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub proposed_lock: Option<ArtifactRef>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        pub proposed_lock_bytes: Option<Base64Bytes>,
        pub requires_new_candidate: bool,
        pub original_snapshot: Digest,
        pub target: ReaderProfile,
        pub diagnostics: Diagnostics,
    }
);
