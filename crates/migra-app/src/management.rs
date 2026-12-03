//! Management, initialization and user-scenario boundaries.
pub mod commit;
pub mod context_plan;
pub mod context_read;
pub mod drafts;
pub mod environment_binding;
pub mod environment_plan;
pub mod environment_read;
pub mod environments;
pub mod journal;
pub mod publication;
pub mod record_read;
pub mod target_lifecycle;
pub mod target_plan;
pub mod target_read;
use crate::execution::{ActorScope, AuthHandle};
use crate::foundation::*;
use crate::{authoring, execution, planning, storage};
use migra_contracts::{cli, commands, release};
use migra_core::*;
use std::collections::BTreeMap;

pub enum IdentityPurpose {
    Project,
    Draft,
    Change,
    CompileAttempt,
    Operation,
    Request,
    Run,
    Activation,
    Effect,
    Attempt,
    Session,
    Environment,
    Binding,
    Waiver,
}
pub enum AllocatedIdentity {
    Project(ProjectId),
    Draft(DraftId),
    Change(ChangeId),
    CompileAttempt(CompileAttemptId),
    Operation(OperationId),
    Request(RequestId),
    Run(RunId),
    Activation(ActivationId),
    Effect(EffectId),
    Attempt(AttemptId),
    Session(SessionGeneration),
    Environment(EnvironmentId),
    Binding(BindingId),
    Waiver(WaiverId),
}
pub trait IdentitySourcePort: Send + Sync {
    fn allocate(
        &self,
        call: &CallContext,
        purpose: IdentityPurpose,
    ) -> Result<AllocatedIdentity, PortError>;
}

pub enum ExpectedAbsent {
    Absent,
}
pub struct ProjectInitReservation {
    pub call: CallContext,
    pub auth: AuthHandle,
    pub actor: ActorScope,
    pub request_id: RequestId,
    pub intent_digest: Digest,
    pub source_root: SourceRootId,
    pub requested_project_id: Option<ProjectId>,
    pub name: Option<Name>,
    pub template_profile: ArtifactRef,
    pub expected: ExpectedAbsent,
}
#[derive(Eq, PartialEq)]
pub struct InitMapping {
    pub request_id: RequestId,
    pub intent_digest: Digest,
    pub operation_id: OperationId,
    pub project_id: ProjectId,
    pub source_root: SourceRootId,
    pub host_authority: ArtifactRef,
    pub template_profile: ArtifactRef,
    pub revision: Revision,
}
pub struct InitialSourceFile {
    pub path: storage::SourcePath,
    pub content: BlobRef,
    pub bytes: Bytes,
}
pub struct ProjectInitRequest {
    pub call: CallContext,
    pub auth: AuthHandle,
    pub mapping: InitMapping,
    pub bound_meaning_digest: Digest,
    pub files: Vec<InitialSourceFile>,
}
pub struct InitializedSourceFile {
    pub path: storage::SourcePath,
    pub blob: BlobRef,
    pub revision: Revision,
}
pub struct InitializedProject {
    pub project_id: ProjectId,
    pub catalog: ArtifactRef,
    pub files: Vec<InitializedSourceFile>,
    pub creation_receipt: ArtifactRef,
    pub execution_eligible: bool,
    pub missing_pins: Vec<Name>,
}
pub enum InitPhase {
    HostJournal,
    SourcePublication,
    ProjectCatalog,
    ResultPublication,
}
pub struct PartialSourceFile {
    pub path: storage::SourcePath,
    pub content: BlobRef,
}
pub enum InitObservation {
    NotRecorded {
        coverage: ArtifactRef,
    },
    InProgress {
        mapping: InitMapping,
        phase: InitPhase,
        written: Vec<PartialSourceFile>,
        evidence: Vec<EvidenceRef>,
    },
    Completed {
        mapping: InitMapping,
        project: InitializedProject,
    },
    Unknown {
        mapping: InitMapping,
        phase: InitPhase,
        evidence: Vec<EvidenceRef>,
        reconcile: ReconcileKey,
    },
}
pub struct InitLookup {
    pub call: CallContext,
    pub auth: AuthHandle,
    pub source_root: SourceRootId,
    pub request_id: RequestId,
    pub intent_digest: Digest,
}
pub trait ProjectInitPort: Send + Sync {
    fn reserve<'a>(
        &'a self,
        request: ProjectInitReservation,
    ) -> PortFuture<'a, MutationOutcome<InitMapping>>;
    fn initialize<'a>(
        &'a self,
        request: ProjectInitRequest,
    ) -> PortFuture<'a, MutationOutcome<InitializedProject>>;
    fn lookup<'a>(
        &'a self,
        query: InitLookup,
    ) -> PortFuture<'a, Result<InitObservation, PortError>>;
}

pub enum MetadataKind {
    Schema,
    Compiler,
    Writer,
    Operation,
    Runtime,
    Adapter,
}
pub struct MetadataRequirement {
    pub kind: MetadataKind,
    pub id: Name,
    pub exact_version: String,
    pub expected_digest: Option<Digest>,
}
pub enum MetadataSelection {
    Components {
        requirements: Vec<MetadataRequirement>,
        source_profile: ArtifactRef,
    },
    CliRelease {
        exact_version: String,
        local_manifest: ArtifactRef,
    },
}
pub struct MetadataQuery {
    pub context: UseCaseContext,
    pub current_lock: ArtifactRef,
    pub query: MetadataSelection,
}
pub struct ResolvedMetadataEntry {
    pub requirement: MetadataRequirement,
    pub manifest: ArtifactRef,
    pub schemas: Vec<SchemaRef>,
    pub trust_evidence: Vec<EvidenceRef>,
}
pub enum ResolvedMetadata {
    Components {
        entries: Vec<ResolvedMetadataEntry>,
    },
    CliRelease {
        pin: release::CliPin,
        trust_evidence: Vec<EvidenceRef>,
    },
}
pub trait MetadataSourcePort: Send + Sync {
    fn resolve<'a>(
        &'a self,
        query: MetadataQuery,
    ) -> PortFuture<'a, Result<ResolvedMetadata, PortError>>;
}

pub struct EditorRequest {
    pub context: ManagementContext,
    pub program: TrustedProgram,
    pub input: BlobRef,
    pub source_revision: Revision,
    pub interactive_tty: bool,
}
pub enum EditorOutcome {
    Edited {
        content: BlobRef,
        process_receipt: ArtifactRef,
    },
    Unchanged {
        process_receipt: ArtifactRef,
    },
    Rejected {
        error: PortError,
    },
    Failed {
        process_receipt: ArtifactRef,
        diagnostics: Diagnostics,
    },
    Unknown {
        request_id: RequestId,
        evidence: Vec<EvidenceRef>,
        reconcile: ArtifactRef,
    },
}
pub struct EditorQuery {
    pub context: UseCaseContext,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub program: TrustedProgram,
}
pub trait EditorPort: Send + Sync {
    fn edit<'a>(&'a self, request: EditorRequest) -> PortFuture<'a, EditorOutcome>;
    fn observe<'a>(&'a self, query: EditorQuery) -> PortFuture<'a, EditorOutcome>;
}

pub struct WaiverStatement {
    pub request: ArtifactRef,
    pub plan: ArtifactRef,
    pub finding_ids: Vec<Name>,
    pub issuer: IssuerId,
    pub audience: Name,
    pub policy: ArtifactRef,
    pub policy_revision: Revision,
    pub scope: BindingIdentity,
    pub expires_at: Timestamp,
}
pub struct WaiverIssueRequest {
    pub context: ManagementContext,
    pub statement: WaiverStatement,
    pub request_revision: Revision,
    pub issuer_profile: ArtifactRef,
    pub policy_evidence: Vec<EvidenceRef>,
}
pub struct WaiverRevokeRequest {
    pub context: ManagementContext,
    pub grant: ArtifactRef,
    pub expected_issuer_revision: Revision,
    pub issuer_profile: ArtifactRef,
    pub reason: String,
}
pub enum WaiverStatus {
    Issued,
    Revoked,
}
pub struct WaiverGrant {
    pub statement: ArtifactRef,
    pub signed_evidence: ArtifactRef,
    pub issuer_revision: Revision,
    pub status: WaiverStatus,
    pub revocation_evidence: Option<ArtifactRef>,
}
pub struct WaiverAuthorityQuery {
    pub call: CallContext,
    pub auth: AuthHandle,
    pub issuer_profile: ArtifactRef,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
}
pub trait WaiverAuthorityPort: Send + Sync {
    fn issue<'a>(
        &'a self,
        request: WaiverIssueRequest,
    ) -> PortFuture<'a, MutationOutcome<WaiverGrant>>;
    fn revoke<'a>(
        &'a self,
        request: WaiverRevokeRequest,
    ) -> PortFuture<'a, MutationOutcome<WaiverGrant>>;
    fn lookup<'a>(
        &'a self,
        query: WaiverAuthorityQuery,
    ) -> PortFuture<'a, Result<Option<WaiverGrant>, PortError>>;
}

pub enum ScenarioSuiteKind {
    TestSuite,
}
pub struct ScenarioSuite {
    pub kind: ScenarioSuiteKind,
    pub dsl_version: PositiveInt,
    pub source: ArtifactRef,
    pub reader_profile: ArtifactRef,
    pub lock: ArtifactRef,
    pub cases: Vec<ScenarioCase>,
}
pub enum CleanupPolicy {
    OnConfirmedSafe,
    Retain,
}
pub enum ScenarioPhase {
    Setup,
    Migration,
    Assertion,
    Cleanup,
}
pub struct ScenarioCase {
    pub id: Name,
    pub start_entry: ArtifactRef,
    pub fixture: ArtifactRef,
    pub setup: Vec<ScenarioAction>,
    pub migration: Vec<ScenarioAction>,
    pub assertions: Vec<ScenarioAssertion>,
    pub cleanup: Vec<ScenarioAction>,
    pub cleanup_policy: CleanupPolicy,
}
pub enum ScenarioAction {
    Migration {
        intent: Box<PlanIntent>,
        candidate: Option<ArtifactRef>,
    },
    NativeOperation {
        operation: Box<Operation>,
    },
    ExistingRunner {
        program: Box<TrustedProgram>,
        input: ArtifactRef,
    },
}
pub enum ScenarioExpected {
    Success,
    Failure {
        exit_codes: Vec<i32>,
        diagnostic_codes: Vec<Name>,
        effect_condition: ArtifactRef,
    },
    Predicate {
        probe: Box<Operation>,
        expect: Box<Expectation>,
        coverage: Box<ObjectCoverage>,
    },
}
pub struct ScenarioAssertion {
    pub phase: ScenarioPhase,
    pub expected: ScenarioExpected,
}
pub struct ScenarioBuildRequest {
    pub suite: ScenarioSuite,
    pub case_id: Name,
    pub phase: ScenarioPhase,
    pub operation: Operation,
    pub source: SourceSnapshot,
    pub lock: LockSnapshot,
    pub bindings: Vec<PlanBinding>,
    pub context: CandidateContext,
    pub builder: PinnedComponent,
}
pub trait ScenarioBuilderPort: Send + Sync {
    fn compile(&self, request: ScenarioBuildRequest) -> Result<CandidateBundle, Diagnostics>;
}
pub struct FixtureAccessRequest {
    pub context: UseCaseContext,
    pub fixture_id: FixtureId,
    pub declaration: ArtifactRef,
}
pub struct FixtureFacts {
    pub fixture: ArtifactRef,
    pub bindings: Vec<PlanBinding>,
    pub ownership_evidence: Vec<EvidenceRef>,
    pub allowed_cleanup: Vec<EffectScope>,
    pub retention_pin: PinId,
    pub isolation_profile: ArtifactRef,
}
pub enum FixtureRelease {
    Released {
        evidence: Vec<EvidenceRef>,
    },
    Retained {
        fixture: ArtifactRef,
        diagnostics: Diagnostics,
    },
}
/// Unique active lease. Copyable facts do not grant this capability.
pub trait FixtureAccess: Send + Sync {
    fn facts(&self) -> FixtureFacts;
    fn release(self: Box<Self>, evidence: Vec<EvidenceRef>) -> PortFuture<'static, FixtureRelease>;
}
pub trait FixturePort: Send + Sync {
    fn open_existing<'a>(
        &'a self,
        request: FixtureAccessRequest,
    ) -> PortFuture<'a, Result<Box<dyn FixtureAccess>, PortError>>;
}
pub struct ScenarioProcessRequest<'a> {
    pub context: ManagementContext,
    pub fixture: &'a dyn FixtureAccess,
    pub expected_fixture: ArtifactRef,
    pub case_id: Name,
    pub phase: ScenarioPhase,
    pub program: TrustedProgram,
    pub input: ArtifactRef,
    pub effects: Vec<EffectScope>,
    pub runtime_pins: Vec<PinId>,
}
pub enum ScenarioProcessState {
    Running,
    Exited { code: i32 },
    Signalled { signal: i32 },
    Unknown,
}
pub enum ScenarioEffectStatus {
    NotStarted,
    Partial,
    Complete,
    Unknown,
}
pub struct ScenarioProcessReceipt {
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub job: ArtifactRef,
    pub process: ScenarioProcessState,
    pub stdout: Option<BlobRef>,
    pub stderr: Option<BlobRef>,
    pub effect_status: ScenarioEffectStatus,
    pub effect_evidence: Vec<EvidenceRef>,
    pub revision: Revision,
}
pub enum ScenarioProcessOutcome {
    Observed {
        receipt: Box<ScenarioProcessReceipt>,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        request_id: RequestId,
        evidence: Vec<EvidenceRef>,
        reconcile: ArtifactRef,
    },
}
pub struct ScenarioProcessQuery {
    pub context: UseCaseContext,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub program: TrustedProgram,
}
pub trait ScenarioProcessPort: Send + Sync {
    fn run<'a>(
        &'a self,
        request: ScenarioProcessRequest<'a>,
    ) -> PortFuture<'a, ScenarioProcessOutcome>;
    fn observe<'a>(&'a self, query: ScenarioProcessQuery)
    -> PortFuture<'a, ScenarioProcessOutcome>;
}

/// Fixed application services, not a dynamic service locator. Factory/DB/process
/// initialization is outside the construction contract.
pub struct UseCaseResources<'a> {
    pub identities: Option<&'a dyn IdentitySourcePort>,
    pub authorization: Option<&'a dyn execution::AuthorizationPort>,
    pub source: Option<&'a dyn storage::SourceSnapshotPort>,
    pub source_write: Option<&'a dyn storage::SourceWritePort>,
    pub output: Option<&'a dyn storage::ExplicitOutputPort>,
    pub project_init: Option<&'a dyn ProjectInitPort>,
    pub artifacts: Option<&'a dyn storage::ArtifactStorePort>,
    pub project: Option<&'a dyn storage::ProjectStorePort>,
    pub archive: Option<&'a dyn storage::ArchivePort>,
    pub pins: Option<&'a dyn storage::RuntimePinPort>,
    pub prune: Option<&'a dyn storage::PrunePort>,
    pub authoring: Option<&'a dyn authoring::AuthoringPort>,
    pub builtin_writers: BTreeMap<RuntimeProfileRef, &'a dyn execution::StaticWriter>,
    pub targets: BTreeMap<RuntimeProfileRef, &'a dyn execution::TargetAdapter>,
    pub writer: Option<&'a dyn execution::WriterPort>,
    pub runner: Option<&'a dyn execution::RunnerPort>,
    pub secrets: Option<&'a dyn execution::SecretProvider>,
    pub adapters: Option<&'a dyn execution::AdapterMaterializationPort>,
    pub metadata: Option<&'a dyn MetadataSourcePort>,
    pub editor: Option<&'a dyn EditorPort>,
    pub waivers: Option<&'a dyn WaiverAuthorityPort>,
    pub fixtures: Option<&'a dyn FixturePort>,
    pub scenarios: Option<&'a dyn ScenarioProcessPort>,
    pub scenario_builder: Option<&'a dyn ScenarioBuilderPort>,
}
pub struct AppServices<'a> {
    pub resources: UseCaseResources<'a>,
    pub spec: &'a commands::CommandSpec,
}
pub trait AppServicesFactory: Send + Sync {
    fn create<'a>(
        &'a self,
        resources: UseCaseResources<'a>,
        spec: &'a commands::CommandSpec,
    ) -> Result<AppServices<'a>, PortError>;
}

/// A statically registered command determines both input and output types.
/// There is no string action/JSON dispatch escape hatch or default handler.
/// Once entered, every rejection, failure or uncertain effect is an assessed
/// outcome. A bare PortError here would discard whether dispatch occurred.
pub trait CommandUseCase<C: commands::CommandContract>: Send + Sync {
    fn execute<'a>(
        &'a self,
        context: CommandEntryContext,
        input: C::Input,
    ) -> PortFuture<'a, UseCaseResult<C::Data>>;
}
pub trait Application:
    authoring::AuthoringUseCases + planning::PlanningUseCases + execution::ExecutionUseCases
{
}

// These names anchor the contract's authoritative registration types without
// providing a dispatcher. CLI and worker implementations must use the same set.
pub type RegisteredCommandInput = cli::CommandInput;
pub type RegisteredCommandData = cli::CommandData;
