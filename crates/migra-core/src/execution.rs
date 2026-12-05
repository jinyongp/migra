//! Pure execution and authorization meanings; no provider, clock or driver I/O.
use crate::*;
use std::collections::BTreeMap;

mod semantics;
pub use semantics::{
    ExecutionEvidenceVerifier, ExecutionLimits, OPERATION_DIGEST_DOMAIN, StandardExecutionSemantics,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TargetBinding {
    pub binding: ArtifactRef,
    pub binding_revision: Revision,
    pub identity: BindingIdentity,
    pub resource_name: Name,
    pub profile: RuntimeProfileRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectionTarget {
    pub registered_target_id: RegisteredTargetId,
    pub binding: ArtifactRef,
    pub binding_revision: Revision,
    pub profile: RuntimeProfileRef,
    pub expected_identity: Option<ObservedTargetIdentity>,
    pub requested_scope: Option<ArtifactRef>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorityPresence {
    Present,
    Absent,
    Unknown,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObservedTargetIdentity {
    Database {
        physical_target_id: PhysicalTargetId,
        target_incarnation: Option<IncarnationId>,
        authority_presence: AuthorityPresence,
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
pub struct ObservationStamp {
    pub observed_at: Timestamp,
    pub evidence: Vec<ArtifactRef>,
}
pub enum IdentityObservation {
    Observed {
        value: Box<ObservedTargetIdentity>,
        stamp: ObservationStamp,
    },
    Unknown {
        stamp: ObservationStamp,
        diagnostics: Diagnostics,
    },
    NotChecked {
        diagnostics: Diagnostics,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActorScope {
    pub actor: ActorId,
    pub principal: PrincipalId,
    pub issuer: IssuerId,
    pub audience: String,
    pub policy: ArtifactRef,
    pub policy_revision: Revision,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionBinding {
    pub target: TargetBinding,
    pub candidate: ArtifactRef,
    pub plan: ArtifactRef,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptRef {
    pub run_id: RunId,
    pub activation_id: ActivationId,
    pub effect_id: EffectId,
    pub attempt_id: AttemptId,
    pub session_generation: SessionGeneration,
}
pub struct Coverage {
    pub requested: Vec<Name>,
    pub checked: Vec<Name>,
    pub excluded: Vec<Name>,
    pub unsupported: Vec<Name>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckResult {
    Satisfied {
        stamp: ObservationStamp,
    },
    Unsatisfied {
        stamp: ObservationStamp,
        diagnostics: Diagnostics,
    },
    Unknown {
        stamp: ObservationStamp,
        diagnostics: Diagnostics,
    },
    NotChecked {
        diagnostics: Diagnostics,
    },
}
pub struct Fact {
    pub name: Name,
    pub schema: SchemaRef,
    pub value: BlobRef,
    pub stamp: ObservationStamp,
}
pub struct ReservationRecovery {
    pub request_id: RequestId,
    pub meaning_digest: Digest,
}
pub struct RecoveryKey {
    pub target: TargetBinding,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub plan: ArtifactRef,
    pub attempt: Option<AttemptRef>,
    pub reservation: Option<ReservationRecovery>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementAction {
    CreateProject,
    ManageEnvironment,
    ManageTarget,
    ManageBinding,
    ManageContext,
    EditSource,
    UpdateLock,
    PublishArtifact,
    PruneStorage,
    ManageSquash,
    RequestWaiver,
    IssueWaiver,
    RevokeWaiver,
    RunScenario,
    MaterializeAdapter,
    WriteOutput,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationAction {
    Read,
    CompileWriter,
    InitializeAuthority,
    Admit,
    Dispatch,
    Observe,
    Cancel,
    DelegateWorker,
    ResolveSecret,
    DeliverSecret,
    Management { operation: ManagementAction },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorizationScope {
    /// Initialization is authorized before any project identity is selected.
    /// Both IDs come from trusted native host/source registration.
    ProjectInitialization {
        host_id: HostId,
        source_root: SourceRootId,
    },
    Project {
        project_id: ProjectId,
    },
    Connection {
        target: InspectionTarget,
    },
    Bootstrap {
        binding: Box<BootstrapBinding>,
    },
    Target {
        binding: TargetBinding,
    },
    Program {
        program: TrustedProgram,
    },
    Runner {
        runner: RunnerRef,
    },
    Secret {
        provider: ArtifactRef,
        purpose: ExecutionSecretPurpose,
    },
    HostPackage {
        package: ArtifactRef,
        platform: Name,
    },
    TrustAuthority {
        authority: ArtifactRef,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleEffect {
    Permit,
    Deny,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationRule {
    pub effect: RuleEffect,
    pub principal: PrincipalId,
    pub actions: Vec<AuthorizationAction>,
    pub scope: AuthorizationScope,
    pub valid_from: Option<Timestamp>,
    pub valid_until: Option<Timestamp>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationSnapshot {
    pub actor: ActorScope,
    pub scope: AuthorizationScope,
    pub actions: Vec<AuthorizationAction>,
    pub rules: Vec<AuthorizationRule>,
    pub trust: CheckResult,
    pub revocation: CheckResult,
    pub revocation_revision: Revision,
    pub evaluated_at: Timestamp,
    pub source_policy: ArtifactRef,
    pub stamp: ObservationStamp,
}
pub enum AuthorizationVerdict {
    Permit {
        scope: Box<AuthorizationScope>,
        actions: Vec<AuthorizationAction>,
    },
    Deny {
        diagnostics: Diagnostics,
    },
    Unknown {
        diagnostics: Diagnostics,
    },
}
/// The implementation must validate provenance, intervals, exact scope, current
/// principal, explicit denies and trust/revocation before granting permission.
/// ```compile_fail
/// use migra_core::{AuthorizationSemantics, AuthorizationSnapshot};
/// fn unchecked(evaluator: &dyn AuthorizationSemantics, raw: AuthorizationSnapshot) {
///     let _ = evaluator.evaluate_authorization(&raw);
/// }
/// ```
pub trait AuthorizationSemantics {
    fn validate_authorization_snapshot(
        &self,
        snapshot: AuthorizationSnapshot,
    ) -> Result<Validated<AuthorizationSnapshot>, Diagnostics>;
    fn evaluate_authorization(
        &self,
        snapshot: &Validated<AuthorizationSnapshot>,
    ) -> AuthorizationVerdict;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Inspect,
    Writer,
    Execute,
    Authority,
    Control,
    Bootstrap,
}
pub struct OperationKey {
    pub namespace: Name,
    pub name: Name,
    pub semantic_revision: PositiveInt,
}
pub struct OperationDescriptor {
    pub key: OperationKey,
    pub payload_schema: SchemaRef,
    pub output_schema: Option<SchemaRef>,
    pub roles: Vec<Role>,
    pub supports_atomic_group: bool,
    pub supports_batch_chunk: bool,
    pub supports_state_satisfaction: bool,
    pub recovery_schema: Option<SchemaRef>,
}
pub enum ConformanceDeclaration {
    NotRun,
    Recorded {
        report: ArtifactRef,
        scope: ArtifactRef,
    },
}
pub struct CapabilityDeclaration {
    pub name: Name,
    pub declared: bool,
    pub constraints: Option<SchemaRef>,
    pub conformance: ConformanceDeclaration,
}
pub struct ProfileDescriptor {
    pub profile_id: ProfileId,
    pub runtime_manifest: ArtifactRef,
    pub operations: Vec<OperationKey>,
    pub capabilities: Vec<CapabilityDeclaration>,
    pub requirements: ArtifactRef,
}
pub struct AdapterDescriptor {
    pub adapter_id: AdapterId,
    pub provider_id: ProviderId,
    pub package: ArtifactRef,
    pub roles: Vec<Role>,
    pub operations: Vec<OperationDescriptor>,
    pub profiles: Vec<ProfileDescriptor>,
}
/// No unchecked public constructor. StandardExecutionSemantics binds descriptor,
/// payload, resource, exact profile and trusted process-local evidence together.
/// ```compile_fail
/// use migra_core::{Operation, ValidatedOperation};
/// fn mutate_validated(value: &mut ValidatedOperation, replacement: Operation) {
///     value.operation = replacement;
/// }
/// ```
pub struct ValidatedOperation {
    operation: Operation,
    operation_digest: Digest,
    descriptor: ArtifactRef,
    profile: RuntimeProfileRef,
    validation_evidence: ArtifactRef,
    _validated: (),
}
pub struct ValidatedOperationView<'a> {
    pub operation: &'a Operation,
    pub operation_digest: &'a Digest,
    pub descriptor: &'a ArtifactRef,
    pub profile: &'a RuntimeProfileRef,
    pub validation_evidence: &'a ArtifactRef,
}
impl ValidatedOperation {
    /// Borrow the actual sealed value. A publicly constructible view is only a
    /// carrier; providers requiring validation accept this owner, not a view.
    pub fn view(&self) -> ValidatedOperationView<'_> {
        ValidatedOperationView {
            operation: &self.operation,
            operation_digest: &self.operation_digest,
            descriptor: &self.descriptor,
            profile: &self.profile,
            validation_evidence: &self.validation_evidence,
        }
    }
}
pub enum AtomicMember {
    Invoke {
        operation: Box<ValidatedOperation>,
    },
    Assert {
        probe: Box<ValidatedOperation>,
        expect: Box<Expectation>,
        coverage: Box<ObjectCoverage>,
        on_unknown: BlockOnUnknown,
    },
}
pub enum BlockOnUnknown {
    Block,
}
pub enum ExecutionUnit {
    Single {
        operation: Box<ValidatedOperation>,
    },
    AtomicGroup {
        members: Vec<AtomicMember>,
        resource_name: Name,
    },
    BatchChunk {
        operation: Box<ValidatedOperation>,
        batch_step: StepPath,
        stable_key: Box<BlobRef>,
        range_schema: Box<SchemaRef>,
        range: Box<BlobRef>,
        checkpoint_before: Option<Box<ArtifactRef>>,
    },
    MetadataTransition {
        operation: Box<ValidatedOperation>,
        expected_metadata_revision: ExpectedRevision,
    },
}
pub enum UnitTemplate {
    Fixed {
        unit: ExecutionUnit,
        effect_id: EffectId,
    },
    Batch {
        controller: Box<BatchStep>,
        operations: Vec<ValidatedOperation>,
        effect_namespace: EffectNamespaceId,
    },
}
pub struct PlannedUnit {
    pub step: StepPath,
    pub needs: Vec<StepPath>,
    pub target: TargetBinding,
    pub template: UnitTemplate,
    pub template_digest: Digest,
}
pub struct Precondition {
    pub id: Name,
    pub schema: SchemaRef,
    pub payload: BlobRef,
}
pub struct ExecutionManifest {
    pub kind: ExecutionManifestKind,
    pub execution_version: PositiveInt,
    pub candidate: ArtifactRef,
    pub recipe: RecipeIr,
    pub admission_target: TargetBinding,
    pub resources: Vec<TargetBinding>,
    pub units: Vec<PlannedUnit>,
    pub preconditions: Vec<Precondition>,
    pub runtime_closure: ArtifactRef,
}
pub enum ExecutionManifestKind {
    Execution,
}
pub struct Inspection {
    pub target: InspectionTarget,
    pub actual_identity: IdentityObservation,
    pub identity: CheckResult,
    pub profile_eligibility: CheckResult,
    pub scope: CheckResult,
    pub facts: Vec<Fact>,
    pub coverage: Coverage,
    pub stamp: ObservationStamp,
}
pub enum AuthorityLookup {
    Request {
        request_id: RequestId,
        meaning_digest: Digest,
    },
    Reservation {
        request_id: RequestId,
        meaning_digest: Digest,
    },
    Plan {
        plan: ArtifactRef,
    },
    Run {
        run_id: RunId,
    },
    Effect {
        run_id: RunId,
        effect_id: EffectId,
    },
    History {
        limit: PositiveInt,
        cursor: Option<String>,
    },
}
pub enum AuthorityLookupTarget {
    Resolved { target: Box<TargetBinding> },
    Bootstrap { recovery: Box<BootstrapRecoveryKey> },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionRecord {
    pub binding: ExecutionBinding,
    pub run_id: RunId,
    pub activation_id: ActivationId,
    pub admission_revision: Revision,
    pub receipt: ArtifactRef,
    pub accepted_at: Timestamp,
}
pub enum AuthorityItem {
    Admission {
        record: Box<AdmissionRecord>,
    },
    Bootstrap {
        record: Box<BootstrapRecord>,
    },
    Reservation {
        receipt: ArtifactRef,
        tickets: Vec<EffectTicket>,
    },
    Effect {
        attempt: AttemptRef,
        observation: Box<EffectObservation>,
    },
    HistoryEvent {
        sequence: UInt64,
        schema: SchemaRef,
        payload: BlobRef,
    },
}
pub enum AuthorityRecovery {
    Execution { key: RecoveryKey },
    Bootstrap { key: BootstrapRecoveryKey },
}
pub enum AbsenceScope {
    CurrentRetainedIndex,
}
pub enum AuthorityObservation {
    Found {
        revision: Revision,
        items: Vec<AuthorityItem>,
        stamp: ObservationStamp,
        next_cursor: Option<String>,
        retention_start: Option<Timestamp>,
    },
    Absent {
        revision: Revision,
        lookup: AuthorityLookup,
        stamp: ObservationStamp,
        retention_start: Option<Timestamp>,
        absence_scope: AbsenceScope,
    },
    AuthorityMissing {
        stamp: ObservationStamp,
    },
    OutsideRetention {
        stamp: ObservationStamp,
        recovery: Box<AuthorityRecovery>,
    },
    Indeterminate {
        stamp: ObservationStamp,
        diagnostics: Diagnostics,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapContext {
    pub project_id: ProjectId,
    pub scope_id: ScopeId,
    pub graph_id: Option<GraphId>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapBinding {
    pub target: InspectionTarget,
    pub observed_physical_target_id: PhysicalTargetId,
    pub intended_incarnation: IncarnationId,
    pub context: BootstrapContext,
    pub candidate: ArtifactRef,
    pub plan: ArtifactRef,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
}
pub enum BootstrapManifestKind {
    AuthorityBootstrap,
}
pub enum MetadataOnly {
    True,
}
pub struct AuthorityBootstrapManifest {
    pub kind: BootstrapManifestKind,
    pub bootstrap_version: PositiveInt,
    pub authority_namespace: Name,
    pub authority_format: SchemaRef,
    pub intended_incarnation: IncarnationId,
    pub context: BootstrapContext,
    pub management_scope: ArtifactRef,
    pub metadata_only: MetadataOnly,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapRecord {
    pub binding: BootstrapBinding,
    pub physical_target_id: PhysicalTargetId,
    pub target_incarnation: IncarnationId,
    pub run_id: RunId,
    pub creation_receipt: ArtifactRef,
    pub authority_revision: Revision,
    pub created_at: Timestamp,
}
pub struct BootstrapRecoveryKey {
    pub target: InspectionTarget,
    pub physical_target_id: PhysicalTargetId,
    pub intended_incarnation: IncarnationId,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub plan: ArtifactRef,
}
pub struct ValidationEntry {
    pub id: Name,
    pub result: CheckResult,
}
pub enum GuardState {
    Held {
        session_generation: SessionGeneration,
        evidence: Vec<ArtifactRef>,
    },
    Lost {
        evidence: Vec<ArtifactRef>,
    },
    Unknown {
        evidence: Vec<ArtifactRef>,
    },
}
pub struct ValidationReport {
    pub authority_revision: Revision,
    pub entries: Vec<ValidationEntry>,
    pub identity: CheckResult,
    pub authorization: CheckResult,
    pub profile: CheckResult,
    pub guard: GuardState,
    pub stamp: ObservationStamp,
}
pub enum AdmissionMode {
    New,
    Resume {
        run_id: RunId,
        activation_id: ActivationId,
        recovery: ArtifactRef,
        expected_run_revision: Revision,
    },
    ReserveEffects {
        run_id: RunId,
        activation_id: ActivationId,
        expected_run_revision: Revision,
        reservation_request_id: RequestId,
        reservation_meaning_digest: Digest,
    },
}
pub enum EffectIdentity {
    Fixed {
        effect_id: EffectId,
    },
    Batch {
        namespace: EffectNamespaceId,
        body_step: StepPath,
        stable_key: BlobRef,
        source_version: BlobRef,
    },
}
pub struct EffectIntent {
    pub qualified_step: StepPath,
    pub target: TargetBinding,
    pub identity: EffectIdentity,
    pub unit_digest: Digest,
    pub attempt_id: AttemptId,
    pub session_generation: SessionGeneration,
    pub expected_effect_revision: ExpectedRevision,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionChange {
    RunCreated,
    RunResumed,
    EffectsReserved,
}
pub struct EffectTicket {
    pub admission: AdmissionRecord,
    pub target: TargetBinding,
    pub attempt: AttemptRef,
    pub qualified_step: StepPath,
    pub unit_digest: Digest,
    pub expected_effect_revision: ExpectedRevision,
    pub authority_proof: ArtifactRef,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchStage {
    NotDispatched,
    Dispatched,
    Unknown,
}
pub enum OutputState {
    Available {
        schema: SchemaRef,
        value: BlobRef,
        receipt: Box<ArtifactRef>,
    },
    NotRequired,
    Unavailable {
        diagnostics: Diagnostics,
    },
    Unknown {
        evidence: Vec<ArtifactRef>,
    },
}
pub enum EffectOutcome {
    NotStarted {
        evidence: Vec<ArtifactRef>,
    },
    Running {
        job: Option<ArtifactRef>,
    },
    Committed {
        receipt: ArtifactRef,
    },
    RolledBack {
        receipt: ArtifactRef,
    },
    Failed {
        receipt: ArtifactRef,
        diagnostics: Diagnostics,
    },
    StateSatisfied {
        evidence: ArtifactRef,
    },
    Unknown {
        evidence: Vec<ArtifactRef>,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Continuation {
    ObserveOriginal,
    RecoverOutput,
    ExplicitResume,
    StopConfirmed,
    NoFurtherDispatch,
}
pub struct DispatchReport {
    pub attempt: AttemptRef,
    pub unit_digest: Digest,
    pub stage: DispatchStage,
    pub effect: EffectOutcome,
    pub changes: ChangeKnowledge,
    pub output: OutputState,
    pub guard: GuardState,
    pub continuation: Continuation,
    pub authority_revision: Option<Revision>,
    pub effect_revision: Option<Revision>,
    pub stamp: ObservationStamp,
    pub diagnostics: Diagnostics,
    pub recovery: RecoveryKey,
}
pub enum SessionState {
    Open,
    Poisoned,
    Lost,
    Closing,
    Closed,
}
pub enum SessionClosure {
    ConfirmedClosed,
    Unknown,
}
pub enum GuardRelease {
    ConfirmedReleased,
    Unknown,
}
pub struct CloseReport {
    pub session_generation: SessionGeneration,
    pub session: SessionClosure,
    pub guard_release: GuardRelease,
    pub stamp: ObservationStamp,
    pub diagnostics: Diagnostics,
}
pub struct EffectObservation {
    pub attempt: AttemptRef,
    pub effect: EffectOutcome,
    pub changes: ChangeKnowledge,
    pub output: OutputState,
    pub guard: GuardState,
    pub authority_revision: Option<Revision>,
    pub effect_revision: Option<Revision>,
    pub coverage: Coverage,
    pub stamp: ObservationStamp,
    pub diagnostics: Diagnostics,
}
pub enum CancelDelivery {
    NotSent,
    Attempted,
    Acknowledged,
}
pub enum SubsequentDispatch {
    Blocked,
    Unknown,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedProgram {
    pub executable: ArtifactRef,
    pub runtime: ArtifactRef,
    pub arguments: Vec<String>,
    pub cwd_snapshot: ArtifactRef,
    pub environment_names: Vec<String>,
    pub public_environment: BTreeMap<String, String>,
    pub policy: ArtifactRef,
}
pub struct WriterResult {
    pub compile_attempt: CompileAttemptId,
    pub output: LoweredOperations,
    pub output_receipt: ArtifactRef,
    pub attempt_revision: Revision,
    pub observations: Vec<ArtifactRef>,
}
pub struct RunnerCapability {
    pub survive_client_exit: bool,
    pub survive_logout: bool,
    pub restart_after_host_failure: bool,
    pub observe_process_exit: bool,
    pub stop_process_group: bool,
    pub fence_stale_dispatch: bool,
    pub receipt_retention: bool,
    pub credential_resolution: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunnerRef {
    pub runner_id: RunnerId,
    pub registration: ArtifactRef,
    pub runtime: ArtifactRef,
}
pub struct RunnerInspection {
    pub runner: RunnerRef,
    pub capabilities: RunnerCapability,
    pub eligible: CheckResult,
    pub stamp: ObservationStamp,
}
pub struct ExecutionPins {
    pub closure_manifest: ArtifactRef,
    pub runtime_pin_receipt: ArtifactRef,
    pub artifact_pin_receipt: ArtifactRef,
    pub provider_lifetime_evidence: Vec<ArtifactRef>,
}
pub struct RunnerAcceptance {
    pub runner: RunnerRef,
    pub admission: AdmissionRecord,
    pub job_locator: ArtifactRef,
    pub receipt: ArtifactRef,
    pub request_revision: Revision,
    pub stamp: ObservationStamp,
}
pub enum RunnerProcessState {
    NotStarted,
    Running,
    Exited,
    Unknown,
}
pub struct RunnerObservation {
    pub acceptance: Option<RunnerAcceptance>,
    pub process: RunnerProcessState,
    pub run_observation: Option<ArtifactRef>,
    pub stamp: ObservationStamp,
}
pub enum ExecutionOwner {
    Foreground,
    Registered {
        runner: Box<RunnerRef>,
        detach: bool,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunExecutionState {
    NotStarted,
    Running,
    Partial,
    Complete,
    Failed,
    Unknown,
}
pub struct ExecutionResult {
    pub admission: Option<AdmissionRecord>,
    pub state: RunExecutionState,
    pub changes: ChangeKnowledge,
    pub observation: Option<ArtifactRef>,
    pub condition: CheckResult,
    pub output: OutputState,
    pub diagnostics: Diagnostics,
    pub replayed: bool,
}
pub enum WaitUntil {
    Completed,
}
pub enum WaitOutcome {
    Completed { result: ExecutionResult },
    TerminalFailure { result: ExecutionResult },
    Unknown { result: ExecutionResult },
    DeadlineReached { result: ExecutionResult },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CredentialTarget {
    Unresolved { target: InspectionTarget },
    Resolved { target: TargetBinding },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecutionSecretPurpose {
    Semantic {
        slot: Name,
        provider_version: String,
        protected_snapshot: Option<ArtifactRef>,
    },
    Authentication {
        issuer: IssuerId,
        principal: PrincipalId,
        audience: String,
        target: Box<CredentialTarget>,
        allowed_actions: Vec<Name>,
        renewable: bool,
    },
}
pub struct SecretMetadata {
    pub provider: ArtifactRef,
    pub purpose: ExecutionSecretPurpose,
    pub expires_at: Option<Timestamp>,
    pub recoverable: bool,
    pub delegable: bool,
    pub evidence: Vec<ArtifactRef>,
}
pub enum SecretDelivery {
    RestrictedDescriptor { slot: Name },
    PrivateFile { slot: Name },
    NamedEnvironment { name: String },
}
pub struct SecretDeliveryReceipt {
    pub recipient: ArtifactRef,
    pub channel: SecretDelivery,
    pub metadata: SecretMetadata,
    pub evidence: Vec<ArtifactRef>,
}
pub enum BuiltinSecretRole {
    Authentication,
    SemanticPayload,
}
pub struct BuiltinSecretRecipient {
    pub component: ArtifactRef,
    pub profile: RuntimeProfileRef,
    pub role: BuiltinSecretRole,
}
pub struct SecretUseReceipt {
    pub recipient: BuiltinSecretRecipient,
    pub metadata: SecretMetadata,
    pub evidence: Vec<ArtifactRef>,
}
pub enum AdapterPackageSource {
    LockedClosure {
        lock: ArtifactRef,
        package: ArtifactRef,
        descriptor: ArtifactRef,
    },
    FixedBundle {
        bundle: BlobRef,
        manifest: ArtifactRef,
        package: ArtifactRef,
        descriptor: ArtifactRef,
    },
}
pub struct AdapterMaterialization {
    pub adapter_id: AdapterId,
    pub package: ArtifactRef,
    pub descriptor: ArtifactRef,
    pub platform: Name,
    pub installation_id: InstallationId,
    pub revision: Revision,
    pub content_manifest: ArtifactRef,
    pub runtime_pin_receipt: ArtifactRef,
    pub receipt: ArtifactRef,
    pub stamp: ObservationStamp,
}

/// Pure validation over an explicitly composed, trusted evidence owner.
pub trait ExecutionSemantics {
    fn validate_program(&self, program: &TrustedProgram) -> Result<(), Diagnostics>;
    fn operation_view<'a>(&self, operation: &'a ValidatedOperation) -> ValidatedOperationView<'a>;
    fn validate_coverage(&self, coverage: &Coverage) -> Result<(), Diagnostics>;
    fn validate_operation(
        &self,
        operation: Operation,
        descriptor: &AdapterDescriptor,
        profile: &RuntimeProfileRef,
        evidence: ArtifactRef,
    ) -> Result<ValidatedOperation, Diagnostics>;
    fn validate_manifest(&self, manifest: &ExecutionManifest) -> Result<(), Diagnostics>;
    fn validate_dispatch_report(&self, report: &DispatchReport) -> Result<(), Diagnostics>;
    fn validate_observation(&self, observation: &EffectObservation) -> Result<(), Diagnostics>;
    fn validate_secret_metadata(&self, metadata: &SecretMetadata) -> Result<(), Diagnostics>;
}
