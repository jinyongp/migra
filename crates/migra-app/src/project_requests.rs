//! Owner-defined request-record projection. All restored values remain raw;
//! transition authority and execution eligibility are separate validations.
//! Decode follows strict bounded artifact admission. Diagnostic callbacks only
//! retain/export fixed-memory provenance; they never resolve providers or refs.
use crate::{
    authoring::BuildReceipt,
    foundation::PortError,
    planning::{self as a, PlanReceipt},
};
use migra_contracts::{self as w, domain as d, raw_core as raw, semantic_json as json};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
type Decode<T> = Result<T, w::codec::CodecFailure>;
type Encode<T> = Result<T, json::SemanticBridgeError>;
const COMPILATION_DOMAIN: &str = "migra/compilation/1/jcs-rfc8785-v1";

/// Domains come from the exact request/evidence reader profiles selected by
/// trusted composition. The wire document cannot select or silently retag them.
pub struct ProjectRequestCodec {
    meaning_domain: c::Name,
    coverage_domain: c::Name,
}
#[cfg(test)]
#[path = "project_requests/tests.rs"]
mod tests;
fn id<T>(value: &c::Id<T>) -> w::OpaqueId {
    w::OpaqueId(value.as_str().into())
}
fn rev(value: &c::Revision) -> w::Revision {
    w::Revision(value.as_str().into())
}
fn invalid() -> w::codec::CodecFailure {
    w::commands::CodecErrorCode::InvalidValue.into()
}
fn code(value: c::ErrorCode) -> d::ProviderErrorCode {
    use c::ErrorCode as C;
    use d::ProviderErrorCode as W;
    match value {
        C::InvalidInput => W::InvalidInput,
        C::Unsupported => W::Unsupported,
        C::Denied => W::Denied,
        C::Conflict => W::Conflict,
        C::NotFound => W::NotFound,
        C::Unavailable => W::Unavailable,
        C::CursorExpired => W::CursorExpired,
        C::BudgetExceeded => W::BudgetExceeded,
        C::CancelledBeforeStart => W::CancelledBeforeStart,
        C::IntegrityFailed => W::IntegrityFailed,
        C::Internal => W::Internal,
    }
}
fn raw_code(value: d::ProviderErrorCode) -> c::ErrorCode {
    use c::ErrorCode as C;
    use d::ProviderErrorCode as W;
    match value {
        W::InvalidInput => C::InvalidInput,
        W::Unsupported => C::Unsupported,
        W::Denied => C::Denied,
        W::Conflict => C::Conflict,
        W::NotFound => C::NotFound,
        W::Unavailable => C::Unavailable,
        W::CursorExpired => C::CursorExpired,
        W::BudgetExceeded => C::BudgetExceeded,
        W::CancelledBeforeStart => C::CancelledBeforeStart,
        W::IntegrityFailed => C::IntegrityFailed,
        W::Internal => C::Internal,
    }
}
fn retry(value: c::Retry) -> w::Retry {
    match value {
        c::Retry::Never => w::Retry::Never,
        c::Retry::SameRequest => w::Retry::SameRequest,
        c::Retry::ReconcileFirst => w::Retry::ReconcileFirst,
        c::Retry::AfterInput => w::Retry::AfterInput,
        c::Retry::AfterDependency => w::Retry::AfterDependency,
    }
}
fn raw_retry(value: w::Retry) -> c::Retry {
    match value {
        w::Retry::Never => c::Retry::Never,
        w::Retry::SameRequest => c::Retry::SameRequest,
        w::Retry::ReconcileFirst => c::Retry::ReconcileFirst,
        w::Retry::AfterInput => c::Retry::AfterInput,
        w::Retry::AfterDependency => c::Retry::AfterDependency,
    }
}
fn phase(value: c::Phase) -> w::Phase {
    match value {
        c::Phase::BeforeDispatch => w::Phase::BeforeDispatch,
        c::Phase::Observation => w::Phase::Observation,
        c::Phase::Materialization => w::Phase::Materialization,
        c::Phase::Reporting => w::Phase::Reporting,
    }
}
fn raw_phase(value: w::Phase) -> c::Phase {
    match value {
        w::Phase::BeforeDispatch => c::Phase::BeforeDispatch,
        w::Phase::Observation => c::Phase::Observation,
        w::Phase::Materialization => c::Phase::Materialization,
        w::Phase::Reporting => c::Phase::Reporting,
    }
}
pub fn retain_port_error(
    value: &crate::foundation::PortError,
    diagnostics: d::Diagnostics,
) -> d::PortErrorDto {
    d::PortErrorDto {
        code: code(value.code),
        diagnostics,
        retry: retry(value.retry),
        phase: phase(value.phase),
    }
}
pub fn restore_port_error(
    value: &d::PortErrorDto,
    diagnostics: c::Diagnostics,
) -> crate::foundation::PortError {
    crate::foundation::PortError {
        code: raw_code(value.code),
        diagnostics,
        retry: raw_retry(value.retry),
        phase: raw_phase(value.phase),
    }
}
fn completed_matches(value: &a::ProjectRequestRecord) -> bool {
    let a::ProjectRequestState::Completed { result, .. } = &value.state else {
        return true;
    };
    match (&value.workflow, result.as_ref()) {
        (
            a::ProjectRequestWorkflow::Build {
                draft_id,
                draft_revision,
                ..
            },
            a::ProjectRequestResult::Build { receipt },
        ) => {
            receipt.request_id == value.request_id
                && receipt.meaning_digest == value.meaning_digest
                && &receipt.draft_id == draft_id
                && &receipt.draft_revision == draft_revision
        }
        (
            a::ProjectRequestWorkflow::Plan { intent, .. },
            a::ProjectRequestResult::Plan { receipt },
        ) => {
            receipt.request_id == value.request_id
                && receipt.meaning_digest == value.meaning_digest
                && receipt.plan == receipt.core.plan
                && &receipt.core.intent == intent.as_ref()
        }
        (a::ProjectRequestWorkflow::Plan { .. }, a::ProjectRequestResult::PlanSet { .. })
        | (
            a::ProjectRequestWorkflow::SourceWrite { .. },
            a::ProjectRequestResult::SourceWrite { .. },
        )
        | (
            a::ProjectRequestWorkflow::Management { .. },
            a::ProjectRequestResult::Management { .. },
        ) => true,
        _ => false,
    }
}
impl ProjectRequestCodec {
    pub fn new(meaning_domain: c::Name, coverage_domain: c::Name) -> Self {
        Self {
            meaning_domain,
            coverage_domain,
        }
    }
    pub fn encode<E>(
        &self,
        value: &a::ProjectRequestRecord,
        diagnostics: &E,
    ) -> Encode<d::ProjectRequestRecord>
    where
        E: Fn(&c::Diagnostics) -> Encode<d::Diagnostics>,
    {
        if !completed_matches(value) {
            return Err(json::SemanticBridgeError::Unrepresentable);
        }
        let meaning = |value| json::digest(value, self.meaning_domain.as_str());
        let meaning_digest = meaning(&value.meaning_digest)?;
        let workflow = match &value.workflow {
            a::ProjectRequestWorkflow::Build {
                draft_id,
                draft_revision,
                graph_id,
            } => d::ProjectRequestWorkflow::Build {
                draft_id: id(draft_id),
                draft_revision: rev(draft_revision),
                graph_id: id(graph_id),
            },
            a::ProjectRequestWorkflow::Plan { intent, selection } => {
                d::ProjectRequestWorkflow::Plan {
                    intent: Box::new(json::plan_intent(intent)?),
                    selection: Box::new(json::plan_selection(selection)?),
                }
            }
            a::ProjectRequestWorkflow::SourceWrite {
                root_locator,
                expected_revision,
            } => d::ProjectRequestWorkflow::SourceWrite {
                root_locator: id(root_locator),
                expected_revision: rev(expected_revision),
            },
            a::ProjectRequestWorkflow::Management { command_id } => {
                d::ProjectRequestWorkflow::Management {
                    command_id: d::Name(command_id.as_str().into()),
                }
            }
        };
        let state = match &value.state {
            a::ProjectRequestState::Prepared {
                operation_id,
                closure,
                compile_attempt,
            } => d::ProjectRequestState::Prepared {
                operation_id: id(operation_id),
                closure: json::artifact_ref(closure)?,
                compile_attempt: compile_attempt.as_ref().map(id),
            },
            a::ProjectRequestState::Running {
                operation_id,
                closure,
                compile_attempt,
            } => d::ProjectRequestState::Running {
                operation_id: id(operation_id),
                closure: json::artifact_ref(closure)?,
                compile_attempt: compile_attempt.as_ref().map(id),
            },
            a::ProjectRequestState::Completed {
                result,
                observed_at,
            } => {
                let result = match result.as_ref() {
                    a::ProjectRequestResult::Build { receipt: r } => {
                        d::ProjectRequestResult::Build {
                            receipt: Box::new(d::BuildReceipt {
                                request_id: id(&r.request_id),
                                meaning_digest: meaning(&r.meaning_digest)?,
                                draft_id: id(&r.draft_id),
                                draft_revision: rev(&r.draft_revision),
                                snapshot: json::digest(&r.snapshot, COMPILATION_DOMAIN)?,
                                candidate: json::artifact_ref(&r.candidate)?,
                                compile_attempt: r.compile_attempt.as_ref().map(id),
                                receipt: json::artifact_ref(&r.receipt)?,
                            }),
                        }
                    }
                    a::ProjectRequestResult::Plan { receipt: r } => d::ProjectRequestResult::Plan {
                        receipt: Box::new(d::PlanReceipt {
                            request_id: id(&r.request_id),
                            meaning_digest: meaning(&r.meaning_digest)?,
                            plan: json::artifact_ref(&r.plan)?,
                            core: json::bound_plan(&r.core, diagnostics)?,
                            observation_refs: r
                                .observation_refs
                                .iter()
                                .map(json::artifact_ref)
                                .collect::<Encode<_>>()?,
                            receipt: json::artifact_ref(&r.receipt)?,
                        }),
                    },
                    a::ProjectRequestResult::PlanSet { index } => {
                        d::ProjectRequestResult::PlanSet {
                            index: json::artifact_ref(index)?,
                        }
                    }
                    a::ProjectRequestResult::SourceWrite { result } => {
                        d::ProjectRequestResult::SourceWrite {
                            result: json::artifact_ref(result)?,
                        }
                    }
                    a::ProjectRequestResult::Management { result } => {
                        d::ProjectRequestResult::Management {
                            result: json::artifact_ref(result)?,
                        }
                    }
                };
                d::ProjectRequestState::Completed {
                    result: Box::new(result),
                    observed_at: d::Timestamp(observed_at.as_str().into()),
                }
            }
            a::ProjectRequestState::Unknown {
                operation_id,
                compile_attempt,
                evidence,
                reconcile,
            } => d::ProjectRequestState::Unknown {
                operation_id: id(operation_id),
                compile_attempt: compile_attempt.as_ref().map(id),
                evidence: evidence
                    .iter()
                    .map(|value| {
                        Ok(w::EvidenceRef {
                            artifact: json::artifact_ref(&value.artifact)?,
                            subject: value.subject.as_str().into(),
                            coverage_digest: json::digest(
                                &value.coverage_digest,
                                self.coverage_domain.as_str(),
                            )?,
                        })
                    })
                    .collect::<Encode<_>>()?,
                reconcile: json::artifact_ref(reconcile)?,
            },
            a::ProjectRequestState::Rejected { error } => {
                let issued = diagnostics(&error.diagnostics)?;
                if issued.len() != error.diagnostics.len() {
                    return Err(json::SemanticBridgeError::Unrepresentable);
                }
                d::ProjectRequestState::Rejected {
                    error: d::PortErrorDto {
                        code: code(error.code),
                        diagnostics: issued,
                        retry: retry(error.retry),
                        phase: phase(error.phase),
                    },
                }
            }
        };
        Ok(d::ProjectRequestRecord {
            kind: d::ProjectRequestKind::MigraProjectRequest,
            format_version: 1,
            request_id: id(&value.request_id),
            meaning_digest,
            workflow,
            state,
        })
    }
    pub fn decode<D>(
        &self,
        value: &d::ProjectRequestRecord,
        budget: &mut raw::ValueBudget,
        diagnostics: &mut D,
    ) -> Decode<a::ProjectRequestRecord>
    where
        D: FnMut(&[w::CommandDiagnostic]) -> Decode<c::Diagnostics>,
    {
        budget.node(0)?;
        budget.text(&value.request_id.0)?;
        budget.text(&value.meaning_digest.0)?;
        if value.format_version != 1 {
            return Err(w::commands::CodecErrorCode::UnsupportedContract.into());
        }
        let meaning = |value| raw::digest(value, self.meaning_domain.as_str());
        let workflow = match &value.workflow {
            d::ProjectRequestWorkflow::Build {
                draft_id,
                draft_revision,
                graph_id,
            } => a::ProjectRequestWorkflow::Build {
                draft_id: raw::identity(draft_id)?,
                draft_revision: raw::revision(draft_revision)?,
                graph_id: raw::identity(graph_id)?,
            },
            d::ProjectRequestWorkflow::Plan { intent, selection } => {
                a::ProjectRequestWorkflow::Plan {
                    intent: Box::new(raw::plan_intent(intent, budget)?),
                    selection: Box::new(raw::plan_selection(selection, budget)?),
                }
            }
            d::ProjectRequestWorkflow::SourceWrite {
                root_locator,
                expected_revision,
            } => a::ProjectRequestWorkflow::SourceWrite {
                root_locator: raw::identity(root_locator)?,
                expected_revision: raw::revision(expected_revision)?,
            },
            d::ProjectRequestWorkflow::Management { command_id } => {
                a::ProjectRequestWorkflow::Management {
                    command_id: raw::name(command_id)?,
                }
            }
        };
        let state = match &value.state {
            d::ProjectRequestState::Prepared {
                operation_id,
                closure,
                compile_attempt,
            } => a::ProjectRequestState::Prepared {
                operation_id: raw::identity(operation_id)?,
                closure: raw::artifact(closure)?,
                compile_attempt: compile_attempt.as_ref().map(raw::identity).transpose()?,
            },
            d::ProjectRequestState::Running {
                operation_id,
                closure,
                compile_attempt,
            } => a::ProjectRequestState::Running {
                operation_id: raw::identity(operation_id)?,
                closure: raw::artifact(closure)?,
                compile_attempt: compile_attempt.as_ref().map(raw::identity).transpose()?,
            },
            d::ProjectRequestState::Completed {
                result,
                observed_at,
            } => {
                let result = match result.as_ref() {
                    d::ProjectRequestResult::Build { receipt: r } => {
                        a::ProjectRequestResult::Build {
                            receipt: Box::new(BuildReceipt {
                                request_id: raw::identity(&r.request_id)?,
                                meaning_digest: meaning(&r.meaning_digest)?,
                                draft_id: raw::identity(&r.draft_id)?,
                                draft_revision: raw::revision(&r.draft_revision)?,
                                snapshot: raw::digest(&r.snapshot, COMPILATION_DOMAIN)?,
                                candidate: raw::artifact(&r.candidate)?,
                                compile_attempt: r
                                    .compile_attempt
                                    .as_ref()
                                    .map(raw::identity)
                                    .transpose()?,
                                receipt: raw::artifact(&r.receipt)?,
                            }),
                        }
                    }
                    d::ProjectRequestResult::Plan { receipt: r } => {
                        let mut observation_refs = Vec::new();
                        for value in &r.observation_refs {
                            budget.node(0)?;
                            observation_refs.push(raw::artifact(value)?);
                        }
                        a::ProjectRequestResult::Plan {
                            receipt: Box::new(PlanReceipt {
                                request_id: raw::identity(&r.request_id)?,
                                meaning_digest: meaning(&r.meaning_digest)?,
                                plan: raw::artifact(&r.plan)?,
                                core: raw::bound_plan(&r.core, budget, diagnostics)?,
                                observation_refs,
                                receipt: raw::artifact(&r.receipt)?,
                            }),
                        }
                    }
                    d::ProjectRequestResult::PlanSet { index } => {
                        a::ProjectRequestResult::PlanSet {
                            index: raw::artifact(index)?,
                        }
                    }
                    d::ProjectRequestResult::SourceWrite { result } => {
                        a::ProjectRequestResult::SourceWrite {
                            result: raw::artifact(result)?,
                        }
                    }
                    d::ProjectRequestResult::Management { result } => {
                        a::ProjectRequestResult::Management {
                            result: raw::artifact(result)?,
                        }
                    }
                };
                a::ProjectRequestState::Completed {
                    result: Box::new(result),
                    observed_at: StandardScalars
                        .timestamp(observed_at.0.clone())
                        .map_err(|_| invalid())?,
                }
            }
            d::ProjectRequestState::Unknown {
                operation_id,
                compile_attempt,
                evidence,
                reconcile,
            } => {
                let mut restored = Vec::new();
                for value in evidence {
                    budget.node(0)?;
                    budget.text(&value.subject)?;
                    restored.push(c::EvidenceRef {
                        artifact: raw::artifact(&value.artifact)?,
                        subject: StandardScalars
                            .name(value.subject.clone())
                            .map_err(|_| invalid())?,
                        coverage_digest: raw::digest(
                            &value.coverage_digest,
                            self.coverage_domain.as_str(),
                        )?,
                    });
                }
                a::ProjectRequestState::Unknown {
                    operation_id: raw::identity(operation_id)?,
                    compile_attempt: compile_attempt.as_ref().map(raw::identity).transpose()?,
                    evidence: restored,
                    reconcile: raw::artifact(reconcile)?,
                }
            }
            d::ProjectRequestState::Rejected { error } => a::ProjectRequestState::Rejected {
                error: PortError {
                    code: raw_code(error.code),
                    diagnostics: raw::import_diagnostics(&error.diagnostics, budget, diagnostics)?,
                    retry: raw_retry(error.retry),
                    phase: raw_phase(error.phase),
                },
            },
        };
        let record = a::ProjectRequestRecord {
            request_id: raw::identity(&value.request_id)?,
            meaning_digest: meaning(&value.meaning_digest)?,
            workflow,
            state,
        };
        if !completed_matches(&record) {
            return Err(invalid());
        }
        Ok(record)
    }
}
