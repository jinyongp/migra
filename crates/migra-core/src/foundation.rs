use std::collections::BTreeMap;
use std::marker::PhantomData;

mod scalar;
pub use scalar::StandardScalars;

/// A namespace-specific identity. Only a semantic constructor may create one.
///
/// ```compile_fail
/// use migra_core::{GraphId, ScopeId};
/// fn wrong(scope: ScopeId) -> GraphId { scope }
/// ```
/// ```compile_fail
/// let forged = migra_core::Name(String::from("unvalidated"));
/// ```
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Id<Tag> {
    value: String,
    tag: PhantomData<Tag>,
}

pub mod identity {
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Request {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Invocation {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Run {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Activation {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Effect {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Attempt {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum SessionGeneration {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum PhysicalTarget {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum RegisteredTarget {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Incarnation {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Project {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Scope {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Graph {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Environment {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Binding {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Worktree {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Operation {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Actor {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Change {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Writer {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum CompileAttempt {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Obligation {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Draft {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Adapter {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Profile {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Squash {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Cursor {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Snapshot {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Principal {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Issuer {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Provider {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Runner {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Installation {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum EffectNamespace {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Correlation {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Waiver {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum SourceRoot {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Source {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Plan {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Fixture {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Worker {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Release {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Asset {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Catalog {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Host {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Pin {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Rule {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Schema {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum ArchiveHold {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum ArchiveProfile {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum ArchiveReceipt {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum CatalogProfile {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum CatalogRoot {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Context {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum FsProfile {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Hold {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum OsOwner {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum OutputRoot {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Prune {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Selection {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum SupportEntry {}
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub enum Tombstone {}
}

pub type RequestId = Id<identity::Request>;
pub type InvocationId = Id<identity::Invocation>;
pub type RunId = Id<identity::Run>;
pub type ActivationId = Id<identity::Activation>;
pub type EffectId = Id<identity::Effect>;
pub type AttemptId = Id<identity::Attempt>;
pub type SessionGeneration = Id<identity::SessionGeneration>;
pub type PhysicalTargetId = Id<identity::PhysicalTarget>;
pub type RegisteredTargetId = Id<identity::RegisteredTarget>;
pub type IncarnationId = Id<identity::Incarnation>;
pub type ProjectId = Id<identity::Project>;
pub type ScopeId = Id<identity::Scope>;
pub type GraphId = Id<identity::Graph>;
pub type EnvironmentId = Id<identity::Environment>;
pub type BindingId = Id<identity::Binding>;
pub type WorktreeId = Id<identity::Worktree>;
pub type OperationId = Id<identity::Operation>;
pub type ActorId = Id<identity::Actor>;
pub type ChangeId = Id<identity::Change>;
pub type WriterId = Id<identity::Writer>;
pub type CompileAttemptId = Id<identity::CompileAttempt>;
pub type ObligationId = Id<identity::Obligation>;
pub type DraftId = Id<identity::Draft>;
pub type AdapterId = Id<identity::Adapter>;
pub type ProfileId = Id<identity::Profile>;
pub type SquashId = Id<identity::Squash>;
pub type CursorId = Id<identity::Cursor>;
pub type SnapshotId = Id<identity::Snapshot>;
pub type PrincipalId = Id<identity::Principal>;
pub type IssuerId = Id<identity::Issuer>;
pub type ProviderId = Id<identity::Provider>;
pub type RunnerId = Id<identity::Runner>;
pub type InstallationId = Id<identity::Installation>;
pub type EffectNamespaceId = Id<identity::EffectNamespace>;
pub type CorrelationId = Id<identity::Correlation>;
pub type WaiverId = Id<identity::Waiver>;
pub type SourceRootId = Id<identity::SourceRoot>;
pub type SourceId = Id<identity::Source>;
pub type PlanId = Id<identity::Plan>;
pub type FixtureId = Id<identity::Fixture>;
pub type WorkerId = Id<identity::Worker>;
pub type ReleaseId = Id<identity::Release>;
pub type AssetId = Id<identity::Asset>;
pub type CatalogId = Id<identity::Catalog>;
pub type HostId = Id<identity::Host>;
pub type PinId = Id<identity::Pin>;
pub type RuleId = Id<identity::Rule>;
pub type SchemaId = Id<identity::Schema>;
pub type ArchiveHoldId = Id<identity::ArchiveHold>;
pub type ArchiveProfileId = Id<identity::ArchiveProfile>;
pub type ArchiveReceiptId = Id<identity::ArchiveReceipt>;
pub type CatalogProfileId = Id<identity::CatalogProfile>;
pub type CatalogRootId = Id<identity::CatalogRoot>;
pub type ContextId = Id<identity::Context>;
pub type FsProfileId = Id<identity::FsProfile>;
pub type HoldId = Id<identity::Hold>;
pub type OsOwnerId = Id<identity::OsOwner>;
pub type OutputRootId = Id<identity::OutputRoot>;
pub type PruneId = Id<identity::Prune>;
pub type SelectionId = Id<identity::Selection>;
pub type SupportEntryId = Id<identity::SupportEntry>;
pub type TombstoneId = Id<identity::Tombstone>;

/// Preserves arbitrary environment names; creation belongs to `ScalarSemantics`.
/// ```compile_fail
/// let raw: migra_core::Name = "production".into();
/// ```
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Name(String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Revision(String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Timestamp(String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct JsonPointer(String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct VirtualPath(String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PositiveInt(u32);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SafeInt(i64);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StepPath(Vec<Name>);
/// ```compile_fail
/// let bytes = migra_core::CanonicalJson(vec![b'{', b'}']);
/// ```
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CanonicalJson(Vec<u8>);
pub type Pointer = JsonPointer;
pub type Bytes = Vec<u8>;
pub type UInt64 = u64;
pub type Int64 = i64;
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DurationMs(pub UInt64);

/// A digest cannot be reassigned to a different semantic domain by field update.
/// ```compile_fail
/// fn retag(d: &mut migra_core::Digest, domain: migra_core::Name) {
///     d.domain = domain;
/// }
/// ```
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Digest {
    domain: Name,
    algorithm: DigestAlgorithm,
    bytes: [u8; 32],
}
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DigestAlgorithm {
    Sha256,
}

/// No public field, Deserialize, Default, or unchecked constructor can claim validation.
/// ```compile_fail
/// use migra_core::{Validated, RecipeIr};
/// fn forged(raw: RecipeIr) -> Validated<RecipeIr> { Validated(raw) }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Validated<T>(T);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryKey {
    pub physical_target_id: PhysicalTargetId,
    pub target_incarnation: IncarnationId,
    pub project_id: ProjectId,
    pub scope_id: ScopeId,
    pub graph_id: GraphId,
}
/// Structural ordering supports exact-reference collections; it does not imply
/// authority precedence, revision chronology, or artifact compatibility.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ArtifactRef {
    pub kind: Name,
    pub format_revision: PositiveInt,
    pub digest: Digest,
    pub byte_length: UInt64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobRef {
    pub digest: Digest,
    pub byte_length: UInt64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SchemaRef {
    pub id: Name,
    pub revision: PositiveInt,
    pub digest: Digest,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExpectedRevision {
    Absent,
    Exact { revision: Revision },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceRef {
    pub artifact: ArtifactRef,
    pub subject: Name,
    pub coverage_digest: Digest,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileKey {
    pub authority: ArtifactRef,
    pub operation_id: OperationId,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceBudget {
    pub limits: BTreeMap<Name, UInt64>,
}
pub type Budget = ResourceBudget;
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Observation<T> {
    Observed {
        value: T,
        observed_at: Timestamp,
        coverage: ArtifactRef,
    },
    Unknown {
        reason: Diagnostic,
        evidence: Vec<EvidenceRef>,
    },
    NotChecked {
        reason: Name,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PageConsistency {
    Snapshot { snapshot_id: SnapshotId },
    Live,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<CursorId>,
    pub observed_at: Timestamp,
    pub coverage: ArtifactRef,
    pub consistency: PageConsistency,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceSpan {
    pub source: BlobRef,
    pub start_byte: UInt64,
    pub end_byte: UInt64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Location {
    None,
    JsonPointer { pointer: JsonPointer },
    SourceSpan { span: SourceSpan },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Severity {
    Error,
    Warning,
    Info,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Diagnostic {
    pub code: Name,
    pub severity: Severity,
    pub message: String,
    pub path: Location,
    pub related: Vec<Location>,
    pub redacted_details: BTreeMap<Name, String>,
}
pub type Diagnostics = Vec<Diagnostic>;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Retry {
    Never,
    SameRequest,
    ReconcileFirst,
    AfterInput,
    AfterDependency,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    BeforeDispatch,
    Observation,
    Materialization,
    Reporting,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainViolation {
    pub code: DomainViolationCode,
    pub diagnostics: Diagnostics,
}

/// Required scalar validation entry points.
pub trait ScalarSemantics {
    fn identity<Tag>(&self, raw: String) -> Result<Id<Tag>, DomainViolation>;
    fn name(&self, raw: String) -> Result<Name, DomainViolation>;
    fn revision(&self, raw: String) -> Result<Revision, DomainViolation>;
    fn timestamp(&self, raw: String) -> Result<Timestamp, DomainViolation>;
    fn pointer(&self, raw: String) -> Result<JsonPointer, DomainViolation>;
    fn virtual_path(&self, raw: String) -> Result<VirtualPath, DomainViolation>;
    fn positive_int(&self, raw: u32) -> Result<PositiveInt, DomainViolation>;
    fn safe_int(&self, raw: i64) -> Result<SafeInt, DomainViolation>;
    fn step_path(&self, raw: Vec<Name>) -> Result<StepPath, DomainViolation>;
    fn digest(
        &self,
        domain: Name,
        algorithm: DigestAlgorithm,
        raw: [u8; 32],
    ) -> Result<Digest, DomainViolation>;
}
