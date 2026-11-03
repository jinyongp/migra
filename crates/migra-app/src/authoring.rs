use crate::execution::{ActorScope, AuthHandle};
use crate::foundation::{CallContext, PortError, PortFuture};
use migra_core::*;

pub use crate::execution::StaticWriter;

pub struct ParseRequest {
    pub context: CallContext,
    pub source: SourceFile,
    pub expected_kind: DocumentKind,
    pub reader: ReaderSelection,
    pub schemas: SchemaClosure,
}

pub struct CheckRequest {
    pub context: CallContext,
    pub snapshot: SourceSnapshot,
    pub entry: VirtualPath,
    pub reader: ReaderSelection,
    pub lock: Option<LockSnapshot>,
    pub schemas: SchemaClosure,
    pub graph_id: Option<GraphId>,
    pub build_inputs: Vec<CompileInput>,
}

pub struct CheckReport {
    pub documents: Vec<ParsedDocument>,
    pub layers: Vec<LayerResult>,
    pub locked: bool,
    pub reader: ReaderSelection,
    pub checked_snapshot: Digest,
    pub diagnostics: Diagnostics,
}

pub struct CompileRequest {
    pub context: CallContext,
    pub snapshot: CompilationSnapshot,
    pub writer: WriterInput,
}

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
        error: PortError,
    },
}

pub struct FormatRequest {
    pub context: CallContext,
    pub document: ParsedDocument,
    pub source_revision: Revision,
    pub formatter: PinnedComponent,
    pub schemas: SchemaClosure,
}

pub struct FormatReport {
    pub source: VirtualPath,
    pub expected_source_revision: Revision,
    pub original_digest: Digest,
    pub formatted: Bytes,
    pub formatted_digest: Digest,
    pub changed: bool,
    pub normalized_before: Digest,
    pub normalized_after: Digest,
    pub preserved_comments: bool,
    pub diagnostics: Diagnostics,
}

pub struct UpgradeRequest {
    pub context: CallContext,
    pub snapshot: SourceSnapshot,
    pub reader: ReaderSelection,
    pub target: ReaderProfile,
    pub transformer: PinnedComponent,
    pub schemas: SchemaClosure,
    pub destination_root: VirtualPath,
}

pub struct DocumentDiff {
    pub source: VirtualPath,
    pub destination: VirtualPath,
    pub before: Digest,
    pub after: Digest,
    pub semantic_change: bool,
    pub diagnostics: Diagnostics,
}

pub enum UpgradeIssueKind {
    Lossy,
    Unsupported,
    ManualAction,
}

pub struct UpgradeIssue {
    pub kind: UpgradeIssueKind,
    pub source: VirtualPath,
    pub pointer: Option<Pointer>,
    pub diagnostics: Diagnostics,
}

pub struct ProposedLock {
    pub artifact: ArtifactRef,
    pub bytes: Bytes,
}

pub struct UpgradeReport {
    pub sources: Vec<SourceFile>,
    pub differences: Vec<DocumentDiff>,
    pub issues: Vec<UpgradeIssue>,
    pub proposed_lock: Option<ProposedLock>,
    pub requires_new_candidate: bool,
    pub original_snapshot: Digest,
    pub target: ReaderProfile,
    pub diagnostics: Diagnostics,
}

/// Pure owned-snapshot boundaries. No source/store/secret/network handles are accepted.
pub trait AuthoringPort: Send + Sync {
    fn parse(&self, request: ParseRequest) -> Result<ParsedDocument, PortError>;
    fn check(&self, request: CheckRequest) -> Result<CheckReport, PortError>;
    fn compile(&self, request: CompileRequest) -> CompileOutcome;
    fn format(&self, request: FormatRequest) -> Result<FormatReport, PortError>;
    fn upgrade(&self, request: UpgradeRequest) -> Result<UpgradeReport, PortError>;
}

pub struct BuildRequest {
    pub context: CallContext,
    pub auth: AuthHandle,
    pub actor: ActorScope,
    pub request_id: RequestId,
    pub draft_id: DraftId,
    pub expected_draft_revision: Revision,
    pub graph_id: GraphId,
    pub build_inputs: Vec<CompileInput>,
    pub execute_writer: Option<WriterId>,
}

pub struct WorkingSource {
    pub root_ref: ArtifactRef,
    pub entry: VirtualPath,
}
pub enum DraftStatus {
    Active,
    Removed,
}

pub struct DraftRecord {
    pub draft_id: DraftId,
    pub project_id: ProjectId,
    pub graphs: Vec<GraphId>,
    pub working_source: WorkingSource,
    pub status: DraftStatus,
    pub owning_worktree: Option<WorktreeId>,
}

pub struct DraftView {
    pub record: DraftRecord,
    pub record_revision: Revision,
    pub source_fingerprint: Digest,
    pub view_revision: Revision,
}

pub enum CompileUnknownPhase {
    BeforeStart,
    Running,
    OutputCapture,
    Publication,
}
pub enum CompileAttemptState {
    Prepared,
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
        phase: CompileUnknownPhase,
        evidence: Vec<EvidenceRef>,
    },
}

pub struct CompileAttemptRecord {
    pub attempt_id: CompileAttemptId,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub snapshot: ArtifactRef,
    pub writer: WriterBinding,
    pub state: CompileAttemptState,
}

pub struct BuildReceipt {
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub draft_id: DraftId,
    pub draft_revision: Revision,
    pub snapshot: Digest,
    pub candidate: ArtifactRef,
    pub compile_attempt: Option<CompileAttemptId>,
    pub receipt: ArtifactRef,
}

pub enum SourceAfterSnapshot {
    Unchanged,
    Changed,
    NotChecked,
}
pub enum BuildOutcome {
    Published {
        receipt: BuildReceipt,
        draft_revision: Revision,
        source_after_snapshot: SourceAfterSnapshot,
    },
    Existing {
        receipt: BuildReceipt,
        original_observed_at: Timestamp,
    },
    WriterRequired {
        writer: WriterBinding,
        snapshot: Digest,
        diagnostics: Diagnostics,
    },
    Pending {
        attempt_id: CompileAttemptId,
        snapshot: Digest,
        diagnostics: Diagnostics,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        request_id: RequestId,
        meaning_digest: Digest,
        attempt: Option<CompileAttemptId>,
        evidence: Vec<EvidenceRef>,
        reconcile: ArtifactRef,
    },
}

pub struct ComposeRequest {
    pub context: CallContext,
    pub auth: AuthHandle,
    pub actor: ActorScope,
    pub snapshot: SourceSnapshot,
    pub lock: LockSnapshot,
    pub graph_id: GraphId,
}

pub struct ObjectOwnership {
    pub object: ObjectSelector,
    pub owner: Name,
}
pub struct ComposedSource {
    pub manifest: ArtifactRef,
    pub bytes: Bytes,
    pub fragments: Vec<ArtifactRef>,
    pub ownership: Vec<ObjectOwnership>,
    pub obligations: Vec<Obligation>,
    pub provenance: Vec<ProvenanceEntry>,
}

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
        error: PortError,
    },
}

pub trait AuthoringUseCases: Send + Sync {
    fn build<'a>(&'a self, request: BuildRequest) -> PortFuture<'a, BuildOutcome>;
    fn compose<'a>(&'a self, request: ComposeRequest) -> PortFuture<'a, ComposeOutcome>;
}
