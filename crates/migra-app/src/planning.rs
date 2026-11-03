use crate::authoring::BuildReceipt;
use crate::execution::{ActorScope, AuthHandle};
use crate::foundation::{CallContext, PortError, PortFuture};
use migra_core::*;

pub struct CreatePlanRequest {
    pub context: CallContext,
    pub auth: AuthHandle,
    pub actor: ActorScope,
    pub request_id: RequestId,
    pub intent: PlanIntent,
    pub selection: PlanSelection,
    pub candidate: Option<ArtifactSelector>,
    pub plan_inputs: Vec<CompileInput>,
    pub semantic_secret_refs: Vec<SemanticSecretBinding>,
    pub waiver_refs: Vec<ArtifactRef>,
}

pub struct PlanReceipt {
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub plan: ArtifactRef,
    pub core: BoundPlanCore,
    pub observation_refs: Vec<ArtifactRef>,
    pub receipt: ArtifactRef,
}

pub enum PlanChildOutcome {
    Planned {
        selection: ScalarTargetSelection,
        receipt: Box<PlanReceipt>,
    },
    Rejected {
        selection: ScalarTargetSelection,
        error: PortError,
    },
    Unknown {
        selection: ScalarTargetSelection,
        request_id: RequestId,
        meaning_digest: Digest,
        evidence: Vec<EvidenceRef>,
        reconcile: ArtifactRef,
    },
}

/// An index is deliberately not an executable BoundPlanBundle.
/// ```compile_fail
/// use migra_app::planning::PlanSetIndex;
/// use migra_core::BoundPlanBundle;
/// fn executable(index: PlanSetIndex) -> BoundPlanBundle { index }
/// ```
pub struct PlanSetIndex {
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub children: Vec<PlanChildOutcome>,
}

pub enum PlanSetCompleteness {
    Complete,
    Partial,
    Unknown,
}
pub enum PlanOutcome {
    Created {
        receipt: PlanReceipt,
    },
    Existing {
        receipt: PlanReceipt,
        original_observed_at: Timestamp,
    },
    Set {
        index: ArtifactRef,
        result: PlanSetIndex,
        completeness: PlanSetCompleteness,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        request_id: RequestId,
        meaning_digest: Digest,
        evidence: Vec<EvidenceRef>,
        reconcile: ArtifactRef,
    },
}

pub trait PlanningUseCases: Send + Sync {
    fn create_plan<'a>(&'a self, request: CreatePlanRequest) -> PortFuture<'a, PlanOutcome>;
}

pub enum ProjectRequestWorkflow {
    Build {
        draft_id: DraftId,
        draft_revision: Revision,
        graph_id: GraphId,
    },
    Plan {
        intent: Box<PlanIntent>,
        selection: Box<PlanSelection>,
    },
    SourceWrite {
        root_locator: SourceRootId,
        expected_revision: Revision,
    },
    Management {
        command_id: Name,
    },
}

pub enum ProjectRequestResult {
    Build { receipt: Box<BuildReceipt> },
    Plan { receipt: Box<PlanReceipt> },
    PlanSet { index: ArtifactRef },
    SourceWrite { result: ArtifactRef },
    Management { result: ArtifactRef },
}

pub enum ProjectRequestState {
    Prepared {
        operation_id: OperationId,
        closure: ArtifactRef,
        compile_attempt: Option<CompileAttemptId>,
    },
    Running {
        operation_id: OperationId,
        closure: ArtifactRef,
        compile_attempt: Option<CompileAttemptId>,
    },
    Completed {
        result: Box<ProjectRequestResult>,
        observed_at: Timestamp,
    },
    Unknown {
        operation_id: OperationId,
        compile_attempt: Option<CompileAttemptId>,
        evidence: Vec<EvidenceRef>,
        reconcile: ArtifactRef,
    },
    Rejected {
        error: PortError,
    },
}

pub struct ProjectRequestRecord {
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub workflow: ProjectRequestWorkflow,
    pub state: ProjectRequestState,
}
