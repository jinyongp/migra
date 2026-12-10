use crate::*;
use std::collections::{BTreeMap, BTreeSet};

/// Explicit `ValueExpr::Null` is distinct from the public literal value model.
/// ```compile_fail
/// let value = migra_core::PublicValue::Null;
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicValue {
    Boolean(bool),
    Integer(SafeInt),
    String(String),
    List(Vec<PublicValue>),
    Object(BTreeMap<String, PublicValue>),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypeRef {
    pub schema: SchemaRef,
    pub pointer: Pointer,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SchemaBoundPayload {
    pub schema: SchemaRef,
    pub template: ArtifactRef,
    pub bindings: BTreeMap<Pointer, ValueExpr>,
}
/// Ordered by the complete fixed reference for exact service-map membership.
/// Ordering supplies no latest-profile fallback or version precedence.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RuntimeProfileRef {
    pub adapter_id: AdapterId,
    pub descriptor: ArtifactRef,
    pub profile_id: ProfileId,
    pub runtime_manifest: ArtifactRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArtifactEntry {
    pub name: Name,
    pub artifact: ArtifactRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ValueExpr {
    Literal {
        value: PublicValue,
    },
    Null,
    Input {
        name: Name,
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputPhase {
    Build,
    Plan,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValuePhase {
    Build,
    Plan,
    Dispatch,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InputDecl {
    pub name: Name,
    pub r#type: TypeRef,
    pub phase: InputPhase,
    pub required: bool,
    pub default: Option<ValueExpr>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceDecl {
    pub name: Name,
    pub kind: Name,
    pub adapter: Option<AdapterId>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretPurpose {
    SemanticPayload,
    Credential,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretDecl {
    pub name: Name,
    pub r#type: TypeRef,
    pub purpose: SecretPurpose,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sensitivity {
    Public,
    Protected,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutputContract {
    pub r#type: TypeRef,
    pub sensitivity: Sensitivity,
    pub required_for_completion: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectSelector {
    pub r#type: Name,
    pub version: PositiveInt,
    pub schema: SchemaRef,
    pub value: ArtifactRef,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceAccess {
    Read,
    Write,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EffectSelection {
    Precise {
        selector: ObjectSelector,
    },
    Opaque {
        reason: String,
        upper_bound: ObjectSelector,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectScope {
    pub resource: Name,
    pub access: ResourceAccess,
    pub selection: EffectSelection,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageMode {
    WholeObject,
    DeclaredSubset,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectCoverage {
    pub selection: ObjectSelector,
    pub mode: CoverageMode,
    pub required_facets: BTreeSet<Name>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Evidence {
    pub artifact: ArtifactRef,
    pub observed_at: Timestamp,
    pub coverage: ObjectCoverage,
    pub profile: RuntimeProfileRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryContract {
    None,
    TransactionReceipt {
        receipt_schema: SchemaRef,
    },
    ProviderIdempotency {
        key_input: ValueExpr,
        validity: DurationMs,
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionRequirement {
    Required,
    Forbidden,
    ExecutorDefined,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionRequirement {
    EffectReceipt,
    StateSatisfaction,
}
#[derive(Clone, Debug, Eq, PartialEq)]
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
    pub output: Option<OutputContract>,
    pub required_capabilities: BTreeSet<Name>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Expectation {
    Boolean {
        value: bool,
    },
    Typed {
        r#type: TypeRef,
        predicate: Box<SchemaBoundPayload>,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepHeader {
    pub id: Name,
    pub needs: BTreeSet<Name>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvokeStep {
    pub header: StepHeader,
    pub operation: Operation,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnknownConditionPolicy {
    Block,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssertStep {
    pub header: StepHeader,
    pub probe: Operation,
    pub expect: Expectation,
    pub coverage: ObjectCoverage,
    pub on_unknown: UnknownConditionPolicy,
}
/// ```compile_fail
/// fn nested(step: migra_core::BatchStep) -> migra_core::AtomicChild {
///     migra_core::AtomicChild::Batch(step)
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AtomicChild {
    Invoke(Box<InvokeStep>),
    Assert(Box<AssertStep>),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AtomicOutput {
    pub source: ValueExpr,
    pub contract: OutputContract,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AtomicStep {
    pub header: StepHeader,
    pub resource: Name,
    pub bindings: BTreeMap<Name, ValueExpr>,
    pub steps: Vec<AtomicChild>,
    pub outputs: BTreeMap<Name, AtomicOutput>,
}
/// ```compile_fail
/// fn nested(step: migra_core::BatchStep) -> migra_core::BatchChild {
///     migra_core::BatchChild::Batch(step)
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BatchChild {
    Invoke(Box<InvokeStep>),
    Assert(Box<AssertStep>),
    Atomic(Box<AtomicStep>),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchIdentity {
    pub stable_key: Pointer,
    pub key_type: TypeRef,
    pub source_version: ValueExpr,
    pub source_set_policy: SchemaBoundPayload,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointAtomicity {
    SameCommit,
    RecoverableSeparate,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchCheckpoint {
    pub codec: SchemaRef,
    pub effect_atomicity: CheckpointAtomicity,
    pub recovery: RecoveryContract,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchTermination {
    pub predicate: SchemaBoundPayload,
    pub required_coverage: ObjectCoverage,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchBudget {
    pub batch_size: UInt64,
    pub concurrency: UInt64,
    pub execution: ResourceBudget,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchStep {
    pub header: StepHeader,
    pub bindings: BTreeMap<Name, ValueExpr>,
    pub item_input: Name,
    pub iterator: SchemaBoundPayload,
    pub identity: BatchIdentity,
    pub body: Vec<BatchChild>,
    pub checkpoint: BatchCheckpoint,
    pub termination: BatchTermination,
    pub budget: BatchBudget,
    pub output: Option<OutputContract>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Step {
    Invoke(Box<InvokeStep>),
    Assert(Box<AssertStep>),
    Atomic(Box<AtomicStep>),
    Batch(Box<BatchStep>),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Obligation {
    pub id: ObligationId,
    pub revision: Revision,
    pub completion: CompletionRequirement,
    pub step: StepPath,
    pub coverage: ObjectCoverage,
    pub required_evidence_schema: SchemaRef,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReverseKind {
    StructuralReverse,
    Compensation,
    Restore,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReverseRecipe {
    pub kind: ReverseKind,
    pub recipe: ArtifactRef,
    pub prerequisites: Vec<SchemaBoundPayload>,
    pub retained_assets: Vec<ArtifactRef>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CandidateContext {
    Graph {
        project_id: ProjectId,
        graph_id: GraphId,
    },
    Metadata {
        project_id: ProjectId,
        selection: Box<PlanSelection>,
        intent: Box<PlanIntent>,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecipeKind {
    MigraIr,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecipeIr {
    pub kind: RecipeKind,
    pub ir_version: PositiveInt,
    pub context: CandidateContext,
    pub change_id: ChangeId,
    pub resources: Vec<ResourceDecl>,
    pub inputs: Vec<InputDecl>,
    pub secrets: Vec<SecretDecl>,
    pub steps: Vec<Step>,
    pub obligations: Vec<Obligation>,
    pub reverse: Vec<ReverseRecipe>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceRole {
    Document,
    Native,
    Dataset,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceFile {
    pub path: VirtualPath,
    pub role: SourceRole,
    pub bytes: Bytes,
    pub digest: Digest,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceSnapshot {
    pub files: Vec<SourceFile>,
    pub entry: VirtualPath,
    pub source_digest: Digest,
    pub source_revision: Revision,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedComponent {
    pub id: Name,
    pub version: String,
    pub manifest: ArtifactRef,
    pub assets: Vec<ArtifactEntry>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectConfigProfile {
    pub schema: SchemaRef,
    pub normalizer: PinnedComponent,
    pub defaults: ArtifactRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SchemaClosure {
    pub roots: Vec<SchemaRef>,
    pub documents: Vec<ArtifactEntry>,
    pub supported_vocabularies: BTreeSet<String>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationRegistration {
    pub r#type: Name,
    pub version: PositiveInt,
    pub schema: SchemaRef,
    pub payload_schema: SchemaRef,
    pub profiles: BTreeSet<ProfileId>,
    pub required_capabilities: BTreeSet<Name>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockSnapshot {
    pub artifact: ArtifactRef,
    pub bytes: Bytes,
    pub revision: Revision,
    pub project_id: ProjectId,
    pub project_config: ProjectConfigProfile,
    pub document_profiles: Vec<DocumentProfile>,
    pub compiler: PinnedComponent,
    pub writers: Vec<WriterBinding>,
    pub profiles: Vec<RuntimeProfileRef>,
    pub schemas: SchemaClosure,
    pub operations: Vec<OperationRegistration>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompileInput {
    pub name: Name,
    pub r#type: TypeRef,
    pub value: ValueExpr,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompilationSnapshot {
    pub source: SourceSnapshot,
    pub lock: LockSnapshot,
    pub project_id: ProjectId,
    pub graph_id: GraphId,
    pub build_inputs: Vec<CompileInput>,
    pub base_candidate: Option<ArtifactRef>,
    pub snapshot_digest: Digest,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssetEntry {
    pub path: VirtualPath,
    pub media_type: String,
    pub blob: BlobRef,
    pub sensitivity: Sensitivity,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ByteRange {
    pub start: UInt64,
    pub end: UInt64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProvenanceEntry {
    pub output_pointer: Pointer,
    pub source_path: VirtualPath,
    pub source_pointer: Option<Pointer>,
    pub byte_range: Option<ByteRange>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateKind {
    MigraCandidate,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateManifest {
    pub kind: CandidateKind,
    pub candidate_version: PositiveInt,
    pub context: CandidateContext,
    pub ir: ArtifactRef,
    pub source: ArtifactRef,
    pub source_digest: Digest,
    pub lock: ArtifactRef,
    pub compiler: PinnedComponent,
    pub writer_attempt: Option<WriterAttemptRef>,
    pub base_candidate: Option<ArtifactRef>,
    pub schemas: Vec<SchemaRef>,
    pub assets: Vec<AssetEntry>,
    pub provenance: ArtifactRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobBytes {
    pub reference: BlobRef,
    pub bytes: Bytes,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateBundle {
    pub manifest: CandidateManifest,
    pub candidate: ArtifactRef,
    pub ir: RecipeIr,
    pub blobs: Vec<BlobBytes>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CandidateValidationInput {
    SourceCompilation {
        snapshot: Box<CompilationSnapshot>,
    },
    MetadataBuild {
        input: Box<MetadataCandidateInput>,
        lock: Box<LockSnapshot>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphRevision {
    pub graph_id: GraphId,
    pub graph_revision: Revision,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BindingIdentity {
    DatabaseGraph {
        history: HistoryKey,
        scope_revision: Revision,
        graph_revision: Revision,
    },
    DatabaseScope {
        physical_target_id: PhysicalTargetId,
        incarnation: IncarnationId,
        project_id: ProjectId,
        scope_id: ScopeId,
        scope_revision: Revision,
        graphs: Vec<GraphRevision>,
    },
    Storage {
        authority: ArtifactRef,
        namespace: Name,
        revision: Revision,
    },
    Resource {
        identity_schema: SchemaRef,
        identity: ArtifactRef,
        authority: ArtifactRef,
        revision: Revision,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanBinding {
    pub resource: Name,
    pub identity: BindingIdentity,
    pub binding_ref: ArtifactRef,
    pub binding_revision: Revision,
    pub selector: ObjectSelector,
    pub profile: RuntimeProfileRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticSecretBinding {
    pub name: Name,
    pub provider: Name,
    pub version: String,
    pub protected_ref: ArtifactRef,
    pub r#type: TypeRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryLink {
    pub run_id: RunId,
    pub expected_revision: Revision,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedCondition {
    pub id: Name,
    pub condition: Condition,
}
#[derive(Clone, Debug, Eq, PartialEq)]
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
    pub recovery_link: Option<RecoveryLink>,
    pub retention: Vec<ArtifactRef>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecheckPolicy {
    GuardRequired,
    DispatchRequired,
    Informational,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanObservation {
    pub id: Name,
    pub condition: Condition,
    pub recheck: RecheckPolicy,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanKind {
    MigraPlan,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundPlanManifest {
    pub kind: PlanKind,
    pub plan_version: PositiveInt,
    pub candidate: ArtifactRef,
    pub project_id: ProjectId,
    pub intent: PlanIntent,
    pub bindings: Vec<PlanBinding>,
    pub plan_inputs: Vec<CompileInput>,
    pub semantic_secrets: Vec<SemanticSecretBinding>,
    pub observations: Vec<PlanObservation>,
    pub guard_contracts: Vec<ArtifactRef>,
    pub policy: ArtifactRef,
    pub execution: ArtifactRef,
    pub obligations: Vec<Obligation>,
    pub recovery_link: Option<RecoveryLink>,
    pub retention: Vec<ArtifactRef>,
}
pub struct BoundPlanBundle {
    pub plan: ArtifactRef,
    pub manifest: BoundPlanManifest,
    pub canonical_bytes: Bytes,
    pub execution_manifest: ExecutionManifest,
    pub core: BoundPlanCore,
}

/// Read-only claims from an attestation issued by the trusted, exact validator.
/// These references carry no validation authority by themselves.
pub struct ValidationProofClaims<'a> {
    pub schema: &'a SchemaRef,
    pub subject: &'a ArtifactRef,
    pub validator: &'a PinnedComponent,
    pub report: &'a ArtifactRef,
}

/// Process-local evidence owned by a trusted decoder/schema-validator backend.
/// Only the explicitly composed validator may issue its private concrete type,
/// after checking the exact subject and offline schema bytes. Core consumers
/// match these claims against the locked issuer, subject, schema and profile;
/// they do not execute a decoder or schema engine. A user-provided wire report
/// cannot be restored into this interface.
///
/// This is an internal trusted-code boundary, not a sandbox against a malicious
/// in-process Rust implementation. Selecting the provider is host authority,
/// never an operation performed from repository metadata or a DTO claim.
pub trait SchemaValidationAttestation: Send + Sync {
    fn claims(&self) -> ValidationProofClaims<'_>;
}

/// An owned backend attestation. Copying claims cannot create a proof.
/// ```compile_fail
/// use migra_core::{ValidationProof, ValidationProofClaims};
/// fn forged(claims: ValidationProofClaims<'_>) -> ValidationProof {
///     Box::new(claims)
/// }
/// ```
pub type ValidationProof = Box<dyn SchemaValidationAttestation>;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValueEnvironment {
    pub phase: ValuePhase,
    pub inputs: BTreeMap<Name, ResolvedValue>,
    pub resources: BTreeMap<Name, ArtifactRef>,
    pub secrets: BTreeMap<Name, SemanticSecretBinding>,
    pub predecessor_outputs: Vec<OutputValue>,
    pub current_path: StepPath,
    pub iteration_key: Option<BlobRef>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputVisibility {
    Committed,
    ContainerInternal,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutputValue {
    pub step: StepPath,
    pub iteration_key: Option<BlobRef>,
    pub value: ResolvedValue,
    pub evidence: Vec<Evidence>,
    pub visibility: OutputVisibility,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadinessDecision {
    Ready,
    WaitingDependency,
    BlockedUnknown,
    BlockedOutput,
    BlockedAuthority,
    Complete,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Readiness {
    pub step: StepPath,
    pub decision: ReadinessDecision,
    pub diagnostics: Diagnostics,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QualifiedStep {
    pub path: StepPath,
    pub step: Step,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DocumentKind {
    Project,
    Fragment,
    Change,
    TestSuite,
    Values,
    Targets,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DocumentProfile {
    pub kind: DocumentKind,
    pub dsl_version: Option<PositiveInt>,
    pub schema: SchemaRef,
    pub normalizer: PinnedComponent,
    pub defaults: ArtifactRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReaderProfile {
    pub project_config: ProjectConfigProfile,
    pub documents: Vec<DocumentProfile>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceLocation {
    pub path: VirtualPath,
    pub raw_start: UInt64,
    pub raw_end: UInt64,
    pub line: UInt64,
    pub column: UInt64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceMapEntry {
    pub pointer: Pointer,
    pub primary: SourceLocation,
    pub related: Vec<SourceLocation>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedDocument {
    pub kind: DocumentKind,
    pub source: SourceFile,
    pub reader: ReaderSelection,
    pub normalized: PublicValue,
    pub normalized_digest: Digest,
    pub source_map: Vec<SourceMapEntry>,
    pub diagnostics: Diagnostics,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LayerStatus {
    Passed,
    Failed,
    Unknown,
    NotChecked,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LayerResult {
    pub layer: CheckLayer,
    pub status: LayerStatus,
    pub diagnostics: Diagnostics,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriterKind {
    BuiltinStatic,
    External,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriterBinding {
    pub id: WriterId,
    pub kind: WriterKind,
    pub component: PinnedComponent,
    pub input_schema: SchemaRef,
    pub output_schema: SchemaRef,
    pub allowed_effects: Vec<EffectScope>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriterAttemptRef {
    pub attempt_id: CompileAttemptId,
    pub request_id: RequestId,
    pub snapshot: Digest,
    pub writer: WriterBinding,
    pub output: ArtifactRef,
    pub evidence: Vec<ArtifactRef>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Determinism {
    Deterministic {
        inputs: Vec<ArtifactRef>,
    },
    BoundedNondeterminism {
        observations: Vec<ArtifactRef>,
        boundaries: BTreeSet<Name>,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoweringSnapshot {
    pub snapshot: CompilationSnapshot,
    pub writer: WriterBinding,
    pub input_ir: RecipeIr,
    pub facts: Option<SchemaBoundPayload>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoweredOperations {
    pub recipe: RecipeIr,
    pub assets: Vec<AssetEntry>,
    pub source_map: Vec<ProvenanceEntry>,
    pub determinism: Determinism,
    pub generated_blobs: Vec<BlobBytes>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriterInput {
    StaticOnly,
    ExternalOutput {
        attempt: Box<WriterAttemptRef>,
        output: Box<LoweredOperations>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArtifactSelector {
    Exact {
        artifact: ArtifactRef,
    },
    Registered {
        id: Name,
        expected_revision: Option<Revision>,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GoalSelection {
    Artifact { selector: ArtifactSelector },
    BindingGoal { binding_id: BindingId },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScalarTargetSelection {
    pub registered_target_id: RegisteredTargetId,
    pub scope_id: ScopeId,
    pub graph_id: GraphId,
    pub environment: Option<Name>,
    pub binding_id: Option<BindingId>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourcePlanSelection {
    pub resource: Name,
    pub binding_ref: ArtifactRef,
    pub binding_revision: Revision,
    pub profile: RuntimeProfileRef,
    pub environment: Option<Name>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlanSelection {
    Single {
        target: ScalarTargetSelection,
    },
    Resources {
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
        registered_target_id: RegisteredTargetId,
        project_id: ProjectId,
        scope_id: ScopeId,
        environment: Option<Name>,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlanIntent {
    Forward {
        goal: GoalSelection,
    },
    Down {
        goal: GoalSelection,
    },
    Revert {
        change_id: ChangeId,
    },
    Recover {
        from_run: RunId,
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
        from_run: RunId,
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
        objects: Vec<ArtifactRef>,
        retention_scope: ArtifactRef,
    },
    ExternalFile {
        binding: ArtifactRef,
        file: ArtifactRef,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceRevision {
    pub resource: ArtifactRef,
    pub revision: Revision,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetadataCandidateInput {
    pub project_id: ProjectId,
    pub intent: PlanIntent,
    pub selection: PlanSelection,
    pub expected_revisions: Vec<ResourceRevision>,
    pub builtin_recipe: PinnedComponent,
    pub profiles: Vec<RuntimeProfileRef>,
    pub fixed_records: Vec<ArtifactRef>,
}

pub trait DomainSemantics {
    fn validate_source(
        &self,
        source: SourceSnapshot,
        budget: ResourceBudget,
    ) -> Result<Validated<SourceSnapshot>, DomainViolation>;
    fn validate_lock_projection(
        &self,
        lock: LockSnapshot,
        proofs: Vec<ValidationProof>,
    ) -> Result<Validated<LockSnapshot>, DomainViolation>;
    fn validate_recipe(
        &self,
        recipe: RecipeIr,
        lock: &Validated<LockSnapshot>,
        proofs: Vec<ValidationProof>,
    ) -> Result<Validated<RecipeIr>, DomainViolation>;
    fn validate_candidate(
        &self,
        bundle: CandidateBundle,
        input: CandidateValidationInput,
    ) -> Result<Validated<CandidateBundle>, DomainViolation>;
    fn validate_plan_core(
        &self,
        plan: BoundPlanCore,
        candidate: &Validated<CandidateBundle>,
    ) -> Result<Validated<BoundPlanCore>, DomainViolation>;
    fn qualify_steps(
        &self,
        recipe: &Validated<RecipeIr>,
    ) -> Result<Vec<QualifiedStep>, DomainViolation>;
    fn resolve_value(
        &self,
        expression: ValueExpr,
        expected_type: TypeRef,
        environment: ValueEnvironment,
    ) -> Result<ResolvedValue, DomainViolation>;
    fn ready_steps(
        &self,
        recipe: &Validated<RecipeIr>,
        run: &Validated<RunState>,
    ) -> Result<Vec<Readiness>, DomainViolation>;
}
