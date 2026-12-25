//! Closed native cause projection and bounded, identity-preserving publication.
//! The invocation owner supplies already-observed scoped facts in memory. This
//! publisher never queries a provider or guesses authority/effect evidence.
use super::*;
use crate::errors::{ObjectValidationError as O, SourceValidationError as S};
use migra_contracts::{
    self as w,
    diagnostic_archive::DiagnosticArchive,
    diagnostics::{
        DiagnosticCatalog, DiagnosticEmission, DiagnosticPublicationError, ObservationContext,
    },
    *,
};
use migra_core::{self as c, ErrorCode};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

#[cfg(test)]
mod tests;

pub enum StorePublicationReason {
    ForeignContext,
    Catalog(DiagnosticPublicationError),
    Archive(w::codec::CodecFailure),
    ArchiveExport(w::semantic_json::SemanticBridgeError),
    MissingDiagnostic,
}
/// Raw native causes remain protected in memory and are never rendered through
/// Debug/Display. The root reports a secondary failure without redispatch.
pub enum StorePublicationFailure {
    Issue {
        original: Box<StoreDiagnosticRequest>,
        reason: StorePublicationReason,
    },
    Export {
        original: PortError,
        call: CallContext,
        reason: StorePublicationReason,
    },
}
pub struct UnpublishedStoreDiagnostics {
    pub failures: Vec<StorePublicationFailure>,
    pub omitted: u64,
    pub inaccessible: bool,
}
pub struct StoreDiagnosticOrigin {
    pub invocation: c::InvocationId,
    pub command: Vec<String>,
    pub authority: ArtifactRef,
}
pub struct PublishedStoreDiagnostics<F> {
    catalog: Arc<DiagnosticCatalog>,
    archive: Arc<DiagnosticArchive>,
    invocation: c::InvocationId,
    command: Vec<String>,
    authority: ArtifactRef,
    facts: F,
    fallback: PortError,
    max_unpublished: usize,
    unpublished: Mutex<Vec<StorePublicationFailure>>,
    omitted: AtomicU64,
    failed: AtomicBool,
}
struct Projection {
    code: ErrorCode,
    diagnostic: &'static str,
    parameter: Option<(&'static str, &'static str)>,
    uncertain_native: bool,
}
fn projection(source: &StoreFailureSource) -> Projection {
    use migra_platform::PlatformErrorCode as N;
    use w::storage::CatalogErrorCode as K;
    let (code, diagnostic, parameter) = match source {
        StoreFailureSource::Native(error) if error.may_have_mutated => (
            ErrorCode::Unavailable,
            "migra.storage.native_mutation_unresolved",
            None,
        ),
        StoreFailureSource::Native(error) => match error.code {
            N::InvalidPath => (
                ErrorCode::InvalidInput,
                "migra.storage.request_invalid",
                Some(("request", "store.native-path")),
            ),
            N::Missing => (
                ErrorCode::NotFound,
                "migra.dependency.unavailable",
                Some(("dependency", "store.native-object")),
            ),
            N::PermissionDenied => (
                ErrorCode::Denied,
                "migra.authority.denied",
                Some(("action", "store.native-access")),
            ),
            N::AlreadyExists => (
                ErrorCode::Conflict,
                "migra.storage.transition_conflict",
                Some(("reason", "store.native-object")),
            ),
            N::IdentityChanged => (
                ErrorCode::Conflict,
                "migra.platform.object_identity_changed",
                None,
            ),
            N::Unsupported => (
                ErrorCode::Unsupported,
                "migra.platform.unsupported_guarantee",
                Some(("guarantee", "selected.store-profile")),
            ),
            N::Busy | N::Deadline | N::Io => (
                ErrorCode::Unavailable,
                "migra.dependency.unavailable",
                Some(("dependency", "store.native-io")),
            ),
            N::BudgetExceeded => (
                ErrorCode::BudgetExceeded,
                "migra.storage.budget_exceeded",
                Some(("budget", "store.native")),
            ),
            N::Corrupt => (
                ErrorCode::IntegrityFailed,
                "migra.storage.record_inconsistent",
                Some(("record", "store.native-object")),
            ),
            N::Internal => (
                ErrorCode::Internal,
                "migra.internal.unexpected",
                Some(("boundary", "store.native")),
            ),
        },
        StoreFailureSource::Catalog(error) => match error.code {
            K::Invalid => (
                ErrorCode::InvalidInput,
                "migra.storage.request_invalid",
                Some(("request", "catalog.request")),
            ),
            K::Missing => (
                ErrorCode::NotFound,
                "migra.storage.catalog_unavailable",
                None,
            ),
            K::UnsupportedProfile => (
                ErrorCode::Unsupported,
                "migra.storage.catalog_unsupported",
                Some(("profile", "selected.catalog")),
            ),
            K::Inaccessible => (
                ErrorCode::Denied,
                "migra.authority.denied",
                Some(("action", "store.catalog-access")),
            ),
            K::Conflict => (
                ErrorCode::Conflict,
                "migra.storage.transition_conflict",
                Some(("reason", "store.catalog-revision")),
            ),
            K::IdentityChanged => (
                ErrorCode::Conflict,
                "migra.platform.object_identity_changed",
                None,
            ),
            K::Busy => (ErrorCode::Unavailable, "migra.storage.catalog_busy", None),
            K::BudgetExceeded => (
                ErrorCode::BudgetExceeded,
                "migra.storage.budget_exceeded",
                Some(("budget", "store.catalog")),
            ),
            K::Corrupt => (
                ErrorCode::IntegrityFailed,
                "migra.storage.catalog_corrupt",
                None,
            ),
            K::StorageUnavailable => (
                ErrorCode::Unavailable,
                "migra.storage.catalog_unavailable",
                None,
            ),
            K::Internal => (
                ErrorCode::Internal,
                "migra.internal.unexpected",
                Some(("boundary", "store.catalog")),
            ),
        },
        StoreFailureSource::Validation(error) => match error {
            O::InvalidDescriptor | O::InvalidOffset { .. } | O::InvalidChunkRange => (
                ErrorCode::InvalidInput,
                "migra.storage.request_invalid",
                Some(("request", "store.descriptor-or-range")),
            ),
            O::UnsupportedMarker | O::WrongFilesystemProfile => (
                ErrorCode::Unsupported,
                "migra.platform.unsupported_guarantee",
                Some(("guarantee", "selected.store-marker-profile")),
            ),
            O::GenerationMismatch { .. } | O::ReplayBytesDiffer | O::UploadPoisoned => (
                ErrorCode::Conflict,
                "migra.storage.transition_conflict",
                Some(("reason", "store.upload")),
            ),
            O::BudgetExceeded => (
                ErrorCode::BudgetExceeded,
                "migra.storage.budget_exceeded",
                Some(("budget", "store.materialization")),
            ),
            O::DigestMismatch => (
                ErrorCode::IntegrityFailed,
                "migra.storage.integrity_mismatch",
                None,
            ),
            O::SubjectMismatch
            | O::MarkerMismatch
            | O::LengthMismatch { .. }
            | O::LengthOutsideDescriptor { .. } => (
                ErrorCode::IntegrityFailed,
                "migra.storage.record_inconsistent",
                Some(("record", "store.object")),
            ),
        },
        StoreFailureSource::SourceValidation(error) => match error {
            S::StaleSourceRevision { .. } => (
                ErrorCode::Conflict,
                "migra.conflict.revision_conflict",
                None,
            ),
            S::PinNotLive { .. } => (
                ErrorCode::Unavailable,
                "migra.storage.protection_not_live",
                None,
            ),
            S::InvalidRequest
            | S::InvalidPath
            | S::DuplicatePath { .. }
            | S::DuplicateObject { .. } => (
                ErrorCode::InvalidInput,
                "migra.storage.request_invalid",
                Some(("request", "source.entries")),
            ),
            S::ExpectedDigestMismatch { .. } | S::SnapshotDigestMismatch => (
                ErrorCode::IntegrityFailed,
                "migra.storage.integrity_mismatch",
                None,
            ),
            S::BudgetExceeded => (
                ErrorCode::BudgetExceeded,
                "migra.storage.budget_exceeded",
                Some(("budget", "source.capture")),
            ),
            S::UnsupportedConsistency => (
                ErrorCode::Unsupported,
                "migra.platform.unsupported_guarantee",
                Some(("guarantee", "selected.source-consistency")),
            ),
            S::SnapshotReferenceMismatch
            | S::PreparedManifestMismatch
            | S::SnapshotRootMismatch => (
                ErrorCode::IntegrityFailed,
                "migra.storage.record_inconsistent",
                Some(("record", "source.snapshot")),
            ),
        },
    };
    Projection {
        code,
        diagnostic,
        parameter,
        uncertain_native: matches!(source,StoreFailureSource::Native(error) if error.may_have_mutated),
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
fn bound(
    facts: &DiagnosticFactsDto,
    invocation: &c::InvocationId,
    command: &[String],
    authority: &ArtifactRef,
) -> bool {
    facts.responsibility
        == DiagnosticScope::Store {
            authority: authority.clone(),
        }
        && invocation_bound(facts, invocation, command)
}
fn invocation_bound(
    facts: &DiagnosticFactsDto,
    invocation: &c::InvocationId,
    command: &[String],
) -> bool {
    matches!(facts.context_slots.get(&w::catalog::ContextSlot::Invocation),Some(ContextSlotValue::Observed {value}) if matches!(value.as_ref(),ContextObservedValue::Identity {namespace:w::catalog::ContextSlot::Invocation,value} if value.0==invocation.as_str()))
        && matches!(facts.context_slots.get(&w::catalog::ContextSlot::Command),Some(ContextSlotValue::Observed {value}) if matches!(value.as_ref(),ContextObservedValue::Command {program:Program::Migra,path} if path==command))
}
impl<F: Fn(&StoreDiagnosticRequest) -> DiagnosticFactsDto + Send + Sync>
    PublishedStoreDiagnostics<F>
{
    /// `fallback` is a real pre-issued, already-retained reporting diagnostic
    /// for this invocation/store. Reserve it before admitting storage effects.
    /// Capacity exhaustion cannot evict a previous original diagnostic.
    pub fn new(
        catalog: Arc<DiagnosticCatalog>,
        archive: Arc<DiagnosticArchive>,
        origin: StoreDiagnosticOrigin,
        facts: F,
        fallback: PortError,
        max_unpublished: usize,
    ) -> Result<Self, DiagnosticPublicationError> {
        let StoreDiagnosticOrigin {
            invocation,
            command,
            authority,
        } = origin;
        if !(1..=4096).contains(&max_unpublished)
            || command.is_empty()
            || command
                .iter()
                .any(|part| part.is_empty() || part.chars().any(char::is_control))
            || fallback.phase != c::Phase::Reporting
            || fallback.code != ErrorCode::Internal
            || fallback.retry != c::Retry::Never
            || fallback.diagnostics.is_empty()
        {
            return Err(DiagnosticPublicationError::InvalidFacts);
        }
        let records = archive
            .export(&fallback.diagnostics)
            .map_err(|_| DiagnosticPublicationError::InvalidFacts)?;
        for record in &records {
            catalog.validate(record, ObservationContext::OwnedContract)?;
            if record.code.0 != "migra.reporting.failed"
                || !record
                    .facts
                    .as_ref()
                    .is_some_and(|value| bound(value, &invocation, &command, &authority))
                || record
                    .error
                    .as_ref()
                    .is_none_or(|error| error.phase != w::Phase::Reporting)
            {
                return Err(DiagnosticPublicationError::InvalidFacts);
            }
        }
        Ok(Self {
            catalog,
            archive,
            invocation,
            command,
            authority,
            facts,
            fallback,
            max_unpublished,
            unpublished: Mutex::new(vec![]),
            omitted: AtomicU64::new(0),
            failed: AtomicBool::new(false),
        })
    }
    pub fn publication_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }
    /// The root consumes protected causes and an explicit omission count, then
    /// assesses reporting failure alongside the original operation result.
    pub fn take_unpublished(&self) -> UnpublishedStoreDiagnostics {
        let (failures, inaccessible) = match self.unpublished.lock() {
            Ok(mut records) => (std::mem::take(&mut *records), false),
            Err(_) => (vec![], true),
        };
        UnpublishedStoreDiagnostics {
            failures,
            omitted: self.omitted.swap(0, Ordering::AcqRel),
            inaccessible,
        }
    }
    fn retain_failure(&self, failure: StorePublicationFailure) {
        self.failed.store(true, Ordering::Release);
        match self.unpublished.lock() {
            Ok(mut records) if records.len() < self.max_unpublished => records.push(failure),
            _ => {
                let _ = self
                    .omitted
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                        Some(value.saturating_add(1))
                    });
            }
        }
    }
    fn failure(
        &self,
        request: StoreDiagnosticRequest,
        reason: StorePublicationReason,
        code: ErrorCode,
    ) -> PortError {
        self.retain_failure(StorePublicationFailure::Issue {
            original: Box::new(request),
            reason,
        });
        PortError {
            code,
            diagnostics: self.fallback.diagnostics.clone(),
            retry: c::Retry::Never,
            phase: c::Phase::Reporting,
        }
    }
    fn export_failure(
        &self,
        error: &PortError,
        call: &CallContext,
        reason: StorePublicationReason,
    ) -> PortError {
        self.retain_failure(StorePublicationFailure::Export {
            original: error.clone(),
            call: call.clone(),
            reason,
        });
        self.fallback.clone()
    }
}
impl<F: Fn(&StoreDiagnosticRequest) -> DiagnosticFactsDto + Send + Sync> StoreDiagnostics
    for PublishedStoreDiagnostics<F>
{
    fn issue(&self, request: StoreDiagnosticRequest) -> PortError {
        let selected = projection(&request.source);
        let mut facts = (self.facts)(&request);
        if request.call.correlation_id != self.invocation
            || !bound(&facts, &self.invocation, &self.command, &self.authority)
            || request.operation_id.as_ref().is_some_and(|operation| {
                !matches!(facts.context_slots.get(&w::catalog::ContextSlot::Operation),Some(ContextSlotValue::Observed {value}) if matches!(value.as_ref(),ContextObservedValue::Identity {namespace:w::catalog::ContextSlot::Operation,value} if value.0==operation.as_str()))
                    || facts.request.as_ref().and_then(|link| link.operation_id.as_ref()).is_some_and(|id| id.0!=operation.as_str())
            })
        {
            return self.failure(
                request,
                StorePublicationReason::ForeignContext,
                selected.code,
            );
        }
        let actual_phase = phase(request.phase);
        facts.context_slots.insert(
            w::catalog::ContextSlot::Phase,
            ContextSlotValue::Observed {
                value: Box::new(ContextObservedValue::Phase {
                    value: actual_phase,
                }),
            },
        );
        if selected.uncertain_native {
            let evidence_refs = match &facts.effect {
                EffectKnowledge::None => vec![],
                EffectKnowledge::NotStarted { evidence_refs }
                | EffectKnowledge::Partial { evidence_refs }
                | EffectKnowledge::Complete { evidence_refs }
                | EffectKnowledge::Unknown { evidence_refs } => evidence_refs.clone(),
            };
            facts.effect = EffectKnowledge::Unknown { evidence_refs };
            facts.missing_facts.push(MissingFact {
                kind: MissingFactKind::EffectOutcome,
                scope: facts.responsibility.clone(),
            });
            if facts.request.is_none() {
                facts.missing_facts.push(MissingFact {
                    kind: MissingFactKind::OriginalRequestMapping,
                    scope: facts.responsibility.clone(),
                });
            }
        }
        let parameters = selected
            .parameter
            .map(|(key, value)| {
                (
                    key.into(),
                    DiagnosticParameterValue::TextSafe {
                        value: value.into(),
                    },
                )
            })
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        let issued = match self.catalog.issue(DiagnosticEmission {
            code: DiagnosticCode(selected.diagnostic.into()),
            parameters,
            severity: Severity::Error,
            phase: actual_phase,
            retry: w::Retry::Never,
            facts,
            path: Location::None,
            related: vec![],
            observation: ObservationContext::OwnedContract,
        }) {
            Ok(record) => record,
            Err(reason) => {
                return self.failure(
                    request,
                    StorePublicationReason::Catalog(reason),
                    selected.code,
                );
            }
        };
        let diagnostics = match self.archive.import(&[issued]) {
            Ok(value) => value,
            Err(reason) => {
                return self.failure(
                    request,
                    StorePublicationReason::Archive(reason),
                    selected.code,
                );
            }
        };
        PortError {
            code: selected.code,
            diagnostics,
            retry: c::Retry::Never,
            phase: request.phase,
        }
    }
    fn export(
        &self,
        error: &PortError,
        call: &CallContext,
    ) -> Result<w::foundation::PortErrorDto, PortError> {
        if call.correlation_id != self.invocation {
            return Err(self.export_failure(error, call, StorePublicationReason::ForeignContext));
        }
        if error.diagnostics.is_empty() {
            return Err(self.export_failure(
                error,
                call,
                StorePublicationReason::MissingDiagnostic,
            ));
        }
        let diagnostics = self.archive.export(&error.diagnostics).map_err(|reason| {
            self.export_failure(error, call, StorePublicationReason::ArchiveExport(reason))
        })?;
        for record in &diagnostics {
            self.catalog
                .validate(record, ObservationContext::OwnedContract)
                .map_err(|reason| {
                    self.export_failure(error, call, StorePublicationReason::Catalog(reason))
                })?;
        }
        use w::foundation::ProviderErrorCode as W;
        let code = match error.code {
            ErrorCode::InvalidInput => W::InvalidInput,
            ErrorCode::Unsupported => W::Unsupported,
            ErrorCode::Denied => W::Denied,
            ErrorCode::Conflict => W::Conflict,
            ErrorCode::NotFound => W::NotFound,
            ErrorCode::Unavailable => W::Unavailable,
            ErrorCode::CursorExpired => W::CursorExpired,
            ErrorCode::BudgetExceeded => W::BudgetExceeded,
            ErrorCode::CancelledBeforeStart => W::CancelledBeforeStart,
            ErrorCode::IntegrityFailed => W::IntegrityFailed,
            ErrorCode::Internal => W::Internal,
        };
        let retry = match error.retry {
            c::Retry::Never => w::Retry::Never,
            c::Retry::SameRequest => w::Retry::SameRequest,
            c::Retry::ReconcileFirst => w::Retry::ReconcileFirst,
            c::Retry::AfterInput => w::Retry::AfterInput,
            c::Retry::AfterDependency => w::Retry::AfterDependency,
        };
        Ok(w::foundation::PortErrorDto {
            code,
            diagnostics,
            retry,
            phase: phase(error.phase),
        })
    }
}
