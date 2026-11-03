use crate::execution::{ActorScope, AuthHandle};
use migra_contracts::{
    CommandDiagnostic, CommandOutcome, ConditionStatus, EffectStatus, NextAction,
};
use migra_core::{
    Budget, Diagnostics, Digest, ErrorCode, EvidenceRef, InvocationId, OperationId, Phase,
    ReconcileKey, RequestId, Retry, Revision,
};
use std::{future::Future, pin::Pin, time::Instant};

/// Runtime-neutral and object-safe I/O return type. Dropping this future is not
/// evidence that a submitted operation stopped or rolled back.
pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type Deadline = Instant;

#[derive(Clone, Debug)]
pub struct CallContext {
    pub correlation_id: InvocationId,
    pub deadline: Option<Deadline>,
    pub budget: Budget,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortError {
    pub code: ErrorCode,
    pub diagnostics: Diagnostics,
    pub retry: Retry,
    pub phase: Phase,
}

/// Only for management changes with an authority-issued revision. Execution,
/// catalog and release operations preserve their own more specific outcomes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MutationOutcome<T> {
    Committed {
        value: T,
        revision: Revision,
    },
    Unchanged {
        value: T,
        revision: Revision,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        operation_id: OperationId,
        evidence_refs: Vec<EvidenceRef>,
        reconcile_key: Box<ReconcileKey>,
    },
}

pub struct UseCaseContext {
    pub call: CallContext,
    pub auth: AuthHandle,
    pub actor: ActorScope,
}

/// A command's transport identity survives frontend dispatch and conversion to
/// core types. Reads may omit it. Mutations must obtain a request identity before
/// entering `ManagementEntryContext`; absence never permits unreserved effects.
pub struct CommandEntryContext {
    pub use_case: UseCaseContext,
    pub request_id: Option<RequestId>,
}

/// The caller supplies no operation ID before durable request reservation.
pub struct ManagementEntryContext {
    pub use_case: UseCaseContext,
    pub request_id: RequestId,
}

/// Internal context created from the authoritative reservation, not CLI input.
pub struct ManagementContext {
    pub use_case: UseCaseContext,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub operation_id: OperationId,
}

pub struct UseCaseResult<T> {
    pub outcome: CommandOutcome,
    pub effect_status: EffectStatus,
    pub condition_status: ConditionStatus,
    pub data: Option<T>,
    pub diagnostics: Vec<CommandDiagnostic>,
    pub next_actions: Vec<NextAction>,
}

pub type LayerResult<T> = Result<T, PortError>;
