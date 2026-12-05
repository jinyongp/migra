use super::*;

/// Executes on targets that can check a reservation and write its effect and
/// receipt in one transaction. Authority lookups never dispatch an effect.
pub trait AtomicTargetAdapter: TargetInspector + AuthorityBootstrapper {
    fn admit<'a>(
        &'a self,
        request: AtomicAdmissionRequest<'a>,
    ) -> PortFuture<'a, AtomicAdmissionOutcome>;

    fn dispatch_atomic<'a>(
        &'a self,
        request: AtomicDispatchRequest<'a>,
    ) -> PortFuture<'a, AtomicDispatchOutcome>;

    fn observe<'a>(
        &'a self,
        query: AtomicAuthorityQuery<'a>,
    ) -> PortFuture<'a, Result<AtomicAuthorityObservation, PortError>>;
}

pub struct AtomicCall<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub credential: Option<CredentialLease<'a>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AtomicAttempt {
    pub run_id: RunId,
    pub activation_id: ActivationId,
    pub effect_id: EffectId,
    pub attempt_id: AttemptId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AtomicEffectIntent {
    pub attempt: AtomicAttempt,
    pub qualified_step: StepPath,
    pub unit_digest: Digest,
}

pub struct AtomicAdmissionRequest<'a> {
    pub call: AtomicCall<'a>,
    pub binding: &'a ExecutionBinding,
    pub expected_authority_revision: Revision,
    pub action: AtomicAdmissionAction,
}

pub enum AtomicAdmissionAction {
    New {
        run_id: RunId,
        activation_id: ActivationId,
    },
    ReserveEffect {
        expected_run_revision: Revision,
        reservation_request_id: RequestId,
        reservation_meaning_digest: Digest,
        intent: Box<AtomicEffectIntent>,
    },
}

pub struct AtomicEffectTicket {
    pub admission: AdmissionRecord,
    pub intent: AtomicEffectIntent,
    pub reservation_request_id: RequestId,
    pub reservation_meaning_digest: Digest,
    pub reservation_revision: Revision,
    pub reservation_receipt: ArtifactRef,
}

pub enum AtomicAdmissionRecord {
    Run {
        admission: Box<AdmissionRecord>,
        run_revision: Revision,
    },
    Reservation(Box<AtomicEffectTicket>),
}

pub struct AtomicAdmissionSnapshot {
    pub original: AtomicAdmissionRecord,
    pub observed_revisions: AtomicRevisions,
    pub stamp: ObservationStamp,
}

pub enum AtomicAdmissionOutcome {
    New(AtomicAdmissionSnapshot),
    Existing(AtomicAdmissionSnapshot),
    Rejected(PortError),
    Unknown {
        recovery: Box<AtomicRecoveryKey>,
        evidence: Vec<ArtifactRef>,
    },
}

pub struct AtomicDispatchRequest<'a> {
    pub call: AtomicCall<'a>,
    pub ticket: &'a AtomicEffectTicket,
    pub unit: &'a PlannedUnit,
    pub observation: &'a ArtifactRef,
}

pub struct AtomicRevisions {
    pub authority: Revision,
    pub schema: Revision,
}

pub struct AtomicCommitReceipt {
    pub attempt: AtomicAttempt,
    pub receipt: ArtifactRef,
    pub revisions: AtomicRevisions,
}

pub struct AtomicNoEffectReceipt {
    pub attempt: AtomicAttempt,
    pub receipt: ArtifactRef,
    pub revisions: AtomicRevisions,
    pub error: PortError,
}

pub enum AtomicDispatchRejection {
    BeforeDispatch(PortError),
    NoEffect(Box<AtomicNoEffectReceipt>),
}

pub enum AtomicDispatchOutcome {
    Committed {
        original: Box<AtomicCommitReceipt>,
        replayed: bool,
    },
    Rejected(AtomicDispatchRejection),
    Unknown {
        recovery: Box<AtomicRecoveryKey>,
        evidence: Vec<ArtifactRef>,
    },
}

pub struct AtomicRecoveryKey {
    pub binding: ExecutionBinding,
    pub original: AtomicRecoverySubject,
}

pub enum AtomicRecoverySubject {
    Admission,
    Reservation {
        request_id: RequestId,
        meaning_digest: Digest,
    },
    Dispatch(AtomicAttempt),
}

pub struct AtomicAuthorityQuery<'a> {
    pub call: AtomicCall<'a>,
    pub target: AuthorityLookupTarget,
    pub lookup: AuthorityLookup,
}

pub enum AtomicAuthorityItem {
    Admission(AtomicAdmissionRecord),
    Bootstrap(Box<BootstrapRecord>),
    Committed(Box<AtomicCommitReceipt>),
    Rejected(Box<AtomicNoEffectReceipt>),
}

pub enum AtomicAuthorityObservation {
    Found {
        revisions: AtomicRevisions,
        items: Vec<AtomicAuthorityItem>,
        stamp: ObservationStamp,
        next_cursor: Option<String>,
    },
    Absent {
        revisions: AtomicRevisions,
        stamp: ObservationStamp,
    },
    AuthorityMissing {
        stamp: ObservationStamp,
    },
    Indeterminate {
        diagnostics: Diagnostics,
        evidence: Vec<ArtifactRef>,
    },
}
