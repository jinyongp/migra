use crate::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchKnowledge {
    NotStarted,
    Sent,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletionKnowledge {
    Pending,
    Running,
    Committed,
    RolledBack,
    FailedConfirmed,
    StateSatisfied,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangeKnowledge {
    None,
    Partial,
    Complete,
    Unknown,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutputKnowledge {
    NotRequired,
    Available { values: Vec<OutputValue> },
    Unavailable { diagnostics: Diagnostics },
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptStatus {
    Prepared,
    Dispatched,
    Observing,
    Closed,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelKnowledge {
    None,
    Requested,
    Attempted,
    Confirmed,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptState {
    pub attempt_id: AttemptId,
    pub generation: SessionGeneration,
    pub profile: RuntimeProfileRef,
    pub status: AttemptStatus,
    pub cancel: CancelKnowledge,
    pub dispatch_fenced: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryState {
    Open,
    ReconcileRequired,
    ResumeForbidden,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectState {
    pub effect_id: EffectId,
    pub step: StepPath,
    pub iteration_key: Option<BlobRef>,
    pub dispatch: DispatchKnowledge,
    pub completion: CompletionKnowledge,
    pub changes: ChangeKnowledge,
    pub output: OutputKnowledge,
    pub attempts: Vec<AttemptState>,
    pub evidence: Vec<Evidence>,
    pub recovery: RecoveryState,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionKnowledge {
    Admitted,
    Unknown,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunState {
    pub run_id: RunId,
    pub plan: ArtifactRef,
    pub revision: Revision,
    pub effects: Vec<EffectState>,
    pub conditions: BTreeMap<Name, Condition>,
    pub admission: AdmissionKnowledge,
    pub recovery_owner: Option<RunId>,
    pub stop_new_dispatch: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectFact {
    pub effect_id: EffectId,
    pub attempt_id: AttemptId,
    pub generation: SessionGeneration,
    pub dispatch: DispatchKnowledge,
    pub completion: CompletionKnowledge,
    pub changes: ChangeKnowledge,
    pub output: OutputKnowledge,
    pub evidence: Vec<Evidence>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceState {
    Released,
    Unknown,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransitionEvent {
    Prepare {
        expected_revision: Revision,
        effect: Box<EffectState>,
        attempt: Box<AttemptState>,
    },
    DispatchIntent {
        expected_revision: Revision,
        effect_id: EffectId,
        attempt_id: AttemptId,
    },
    Observe {
        expected_revision: Revision,
        fact: EffectFact,
    },
    StoreOutput {
        expected_revision: Revision,
        effect_id: EffectId,
        values: Vec<OutputValue>,
        evidence: Vec<Evidence>,
    },
    RequestCancel {
        expected_revision: Revision,
        effect_id: EffectId,
        attempt_id: AttemptId,
        generation: SessionGeneration,
        transmitted: bool,
        evidence: Vec<Evidence>,
    },
    CloseAttempt {
        expected_revision: Revision,
        effect_id: EffectId,
        attempt_id: AttemptId,
        generation: SessionGeneration,
        resource_state: ResourceState,
        evidence: Vec<Evidence>,
    },
    ReconcileBoundary {
        expected_revision: Revision,
        effect_id: EffectId,
        evidence: Vec<Evidence>,
        original_writer_stopped: bool,
        original_guard_released: bool,
        current_preconditions: Condition,
    },
    RecoveryClaim {
        expected_revision: Revision,
        owner: RunId,
    },
    RecoveryRelease {
        expected_revision: Revision,
        owner: RunId,
        resume_allowed: bool,
        evidence: Vec<Evidence>,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateDelta {
    pub expected_revision: Revision,
    pub next: RunState,
    pub changed_effects: BTreeSet<EffectId>,
    pub required_evidence: Vec<ArtifactRef>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectAssessment {
    None,
    NotStarted,
    Partial,
    Complete,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConditionAssessment {
    NotChecked,
    Satisfied,
    Unsatisfied,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunDisposition {
    Runnable,
    Waiting,
    Completed,
    Failed,
    ReconcileRequired,
    ResumeForbidden,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunAssessment {
    pub effect: EffectAssessment,
    pub condition: ConditionAssessment,
    pub disposition: RunDisposition,
    pub diagnostics: Diagnostics,
}

/// No provider is supplied. Future implementations must preserve effect identity,
/// generation fences, terminal evidence, separate output availability, and CAS.
pub trait RunSemantics {
    fn reduce_run(
        &self,
        current: &Validated<RunState>,
        event: TransitionEvent,
    ) -> Result<Validated<StateDelta>, DomainViolation>;
    fn assess_run(
        &self,
        recipe: &Validated<RecipeIr>,
        state: &Validated<RunState>,
    ) -> Result<RunAssessment, DomainViolation>;
}
