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

/// Internal assessed outcome. It has no Deserialize/default or unchecked public
/// fields: transport must retain the original responsibility facts and exit,
/// rather than trying to reconstruct them from messages or error categories.
pub struct UseCaseResult<T> {
    facts: migra_contracts::TypedFailureFacts,
    assessment: migra_contracts::SemanticAssessment,
    data: Option<T>,
    diagnostics: Vec<CommandDiagnostic>,
    next_actions: Vec<NextAction>,
}
pub struct UseCaseResultParts<T> {
    pub facts: migra_contracts::TypedFailureFacts,
    pub assessment: migra_contracts::SemanticAssessment,
    pub data: Option<T>,
    pub diagnostics: Vec<CommandDiagnostic>,
    pub next_actions: Vec<NextAction>,
}
impl<T> UseCaseResult<T> {
    /// Consistency assessment of supplied observations, not authentication or
    /// an authority proof. Providers remain responsible for those observations.
    pub fn assess(
        engine: &migra_contracts::classifier::AssessmentEngine,
        facts: migra_contracts::TypedFailureFacts,
        data: Option<T>,
        diagnostics: Vec<CommandDiagnostic>,
        next_actions: Vec<NextAction>,
    ) -> Result<Self, migra_contracts::classifier::AssessmentError> {
        let assessment = engine.assess(&facts)?;
        Ok(Self {
            facts,
            assessment,
            data,
            diagnostics,
            next_actions,
        })
    }
    pub fn facts(&self) -> &migra_contracts::TypedFailureFacts {
        &self.facts
    }
    pub fn assessment(&self) -> &migra_contracts::SemanticAssessment {
        &self.assessment
    }
    pub fn outcome(&self) -> CommandOutcome {
        self.assessment.outcome
    }
    pub fn effect_status(&self) -> EffectStatus {
        self.assessment.effect_status
    }
    pub fn condition_status(&self) -> ConditionStatus {
        self.assessment.condition_status
    }
    pub fn data(&self) -> Option<&T> {
        self.data.as_ref()
    }
    pub fn diagnostics(&self) -> &[CommandDiagnostic] {
        &self.diagnostics
    }
    pub fn next_actions(&self) -> &[NextAction] {
        &self.next_actions
    }
    /// Reporting has its own failure fact. It cannot undo confirmed changes,
    /// resolve unknown effects, change a gate result or authorize replay.
    pub fn reporting_failure(
        &self,
        engine: &migra_contracts::classifier::AssessmentEngine,
    ) -> Result<migra_contracts::SemanticAssessment, migra_contracts::classifier::AssessmentError>
    {
        use migra_contracts::{FailureBasis, FailureCategory, FailureObligation, TypedFailureFact};
        let mut facts = self.facts.clone();
        facts.reporting_failed = true;
        if !facts
            .failures
            .iter()
            .any(|fact| fact.basis == FailureBasis::ReportingFailure)
        {
            facts.failures.push(TypedFailureFact {
                basis: FailureBasis::ReportingFailure,
                category: FailureCategory::Internal,
                phase: migra_contracts::Phase::Reporting,
                causal_rank: u32::MAX,
                obligation: FailureObligation::Contract,
            });
        }
        engine.assess(&facts)
    }
    /// Mapping public data cannot reassess an operation or change its knowledge.
    pub fn map<U>(self, map: impl FnOnce(T) -> U) -> UseCaseResult<U> {
        UseCaseResult {
            facts: self.facts,
            assessment: self.assessment,
            data: self.data.map(map),
            diagnostics: self.diagnostics,
            next_actions: self.next_actions,
        }
    }
    pub fn into_parts(self) -> UseCaseResultParts<T> {
        UseCaseResultParts {
            facts: self.facts,
            assessment: self.assessment,
            data: self.data,
            diagnostics: self.diagnostics,
            next_actions: self.next_actions,
        }
    }
}

#[cfg(test)]
#[path = "foundation/result_tests.rs"]
mod result_tests;

pub type LayerResult<T> = Result<T, PortError>;
