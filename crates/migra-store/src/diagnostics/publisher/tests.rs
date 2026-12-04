//! Fixed-memory publication fixtures, not native/catalog authority proofs.
use super::*;
use migra_app::foundation::CallContext;
use migra_core::{ScalarSemantics, StandardScalars};
use migra_platform::{NativeOperationId, PlatformError, PlatformErrorCode, PlatformPhase};
use w::storage::{CatalogError, CatalogErrorCode, CatalogPhase, CatalogRetry};
fn id<T>(value: &str) -> c::Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn authority() -> ArtifactRef {
    ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: w::codec::sha256(b"fixture"),
        byte_length: UInt64Decimal("7".into()),
    }
}
fn call() -> CallContext {
    CallContext {
        correlation_id: id("inv-original"),
        deadline: None,
        budget: c::Budget {
            limits: Default::default(),
        },
    }
}
fn facts(catalog: &DiagnosticCatalog) -> DiagnosticFactsDto {
    let mut facts = catalog.input_facts(
        OpaqueId("inv-original".into()),
        Program::Migra,
        vec!["env".into(), "create".into()],
    );
    facts.responsibility = DiagnosticScope::Store {
        authority: authority(),
    };
    facts.context_slots.insert(
        w::catalog::ContextSlot::ResponsibilityScope,
        ContextSlotValue::Observed {
            value: Box::new(ContextObservedValue::Scope {
                value: facts.responsibility.clone(),
            }),
        },
    );
    for (slot, value) in [
        (w::catalog::ContextSlot::Request, "request-original"),
        (w::catalog::ContextSlot::Operation, "operation-original"),
    ] {
        facts.context_slots.insert(
            slot,
            ContextSlotValue::Observed {
                value: Box::new(ContextObservedValue::Identity {
                    namespace: slot,
                    value: OpaqueId(value.into()),
                }),
            },
        );
    }
    facts.request = Some(RequestLink {
        request_id: OpaqueId("request-original".into()),
        operation_id: Some(OpaqueId("operation-original".into())),
        run_id: None,
        effect_ids: vec![],
        attempt_id: None,
        session_generation: None,
        expected_revision: None,
        observed_revision: None,
    });
    facts.dispatch = DispatchKnowledge::MayHaveSent {
        evidence_refs: vec![],
    };
    facts.effect = EffectKnowledge::Unknown {
        evidence_refs: vec![EvidenceRef {
            artifact: authority(),
            subject: "original-stage".into(),
            coverage_digest: w::codec::sha256(b"fixture coverage"),
        }],
    };
    facts
}
fn publisher(
    capacity: usize,
    max_unpublished: usize,
) -> PublishedStoreDiagnostics<impl Fn(&StoreDiagnosticRequest) -> DiagnosticFactsDto + Send + Sync>
{
    let catalog = Arc::new(DiagnosticCatalog::builtin().unwrap());
    let archive = Arc::new(DiagnosticArchive::new(capacity, 4 * 1024 * 1024));
    let base = facts(&catalog);
    let mut reporting = base.clone();
    reporting.context_slots.insert(
        w::catalog::ContextSlot::Phase,
        ContextSlotValue::Observed {
            value: Box::new(ContextObservedValue::Phase {
                value: w::Phase::Reporting,
            }),
        },
    );
    let record = catalog
        .issue(DiagnosticEmission {
            code: DiagnosticCode("migra.reporting.failed".into()),
            parameters: BTreeMap::new(),
            severity: Severity::Error,
            phase: w::Phase::Reporting,
            retry: w::Retry::Never,
            facts: reporting,
            path: Location::None,
            related: vec![],
            observation: ObservationContext::OwnedContract,
        })
        .unwrap();
    let diagnostics = archive.import(&[record]).unwrap();
    let fallback = PortError {
        code: ErrorCode::Internal,
        diagnostics,
        retry: c::Retry::Never,
        phase: c::Phase::Reporting,
    };
    PublishedStoreDiagnostics::new(
        catalog,
        archive,
        StoreDiagnosticOrigin {
            invocation: id("inv-original"),
            command: vec!["env".into(), "create".into()],
            authority: authority(),
        },
        move |_| base.clone(),
        fallback,
        max_unpublished,
    )
    .unwrap()
}
fn catalog(code: CatalogErrorCode) -> StoreFailureSource {
    StoreFailureSource::Catalog(CatalogError {
        code,
        message: "private-native-message-with-secret".into(),
        record_key: None,
        observed_revision: None,
        phase: CatalogPhase::BeforeTransaction,
        retry: CatalogRetry::Never,
    })
}
fn native(code: PlatformErrorCode, may_have_mutated: bool) -> StoreFailureSource {
    StoreFailureSource::Native(PlatformError {
        code,
        phase: PlatformPhase::Opened,
        os_code: Some(13),
        operation_id: NativeOperationId(b"operation-original".to_vec()),
        may_have_mutated,
    })
}
fn request(source: StoreFailureSource) -> StoreDiagnosticRequest {
    StoreDiagnosticRequest {
        source,
        scope: StoreDiagnosticScope::Catalog,
        phase: c::Phase::Materialization,
        operation_id: Some(id("operation-original")),
        subject: None,
        call: call(),
    }
}
#[test]
fn native_catalog_and_validation_causes_publish_closed_codes_at_the_actual_stage_without_raw_text()
{
    let publisher = publisher(64, 4);
    for (source, expected, code) in [
        (
            catalog(CatalogErrorCode::Busy),
            ErrorCode::Unavailable,
            "migra.storage.catalog_busy",
        ),
        (
            catalog(CatalogErrorCode::Conflict),
            ErrorCode::Conflict,
            "migra.storage.transition_conflict",
        ),
        (
            catalog(CatalogErrorCode::BudgetExceeded),
            ErrorCode::BudgetExceeded,
            "migra.storage.budget_exceeded",
        ),
        (
            native(PlatformErrorCode::PermissionDenied, false),
            ErrorCode::Denied,
            "migra.authority.denied",
        ),
        (
            native(PlatformErrorCode::Missing, false),
            ErrorCode::NotFound,
            "migra.dependency.unavailable",
        ),
        (
            native(PlatformErrorCode::InvalidPath, false),
            ErrorCode::InvalidInput,
            "migra.storage.request_invalid",
        ),
        (
            StoreFailureSource::Validation(O::LengthMismatch {
                expected: 9,
                observed: 8,
            }),
            ErrorCode::IntegrityFailed,
            "migra.storage.record_inconsistent",
        ),
        (
            StoreFailureSource::Validation(O::UploadPoisoned),
            ErrorCode::Conflict,
            "migra.storage.transition_conflict",
        ),
        (
            StoreFailureSource::SourceValidation(S::PinNotLive {
                id: OpaqueId("pin".into()),
                state: None,
            }),
            ErrorCode::Unavailable,
            "migra.storage.protection_not_live",
        ),
    ] {
        let error = publisher.issue(request(source));
        assert_eq!(error.code, expected);
        assert_eq!(error.phase, c::Phase::Materialization);
        let wire = publisher.export(&error, &call()).unwrap();
        assert_eq!(wire.diagnostics[0].code.0, code);
        assert_eq!(
            wire.diagnostics[0].error.as_ref().unwrap().phase,
            w::Phase::Materialization
        );
        let encoded = serde_json::to_string(&wire).unwrap();
        assert!(!encoded.contains("private-native-message-with-secret"));
        assert!(!encoded.contains("os_code"));
        assert!(matches!(
            wire.diagnostics[0].facts.as_ref().unwrap().effect,
            EffectKnowledge::Unknown { .. }
        ));
        assert!(!publisher.publication_failed());
    }
}
#[test]
fn possible_native_changes_keep_original_evidence_and_never_become_no_effect_or_safe_replay() {
    let publisher = publisher(16, 2);
    let error = publisher.issue(request(native(PlatformErrorCode::Io, true)));
    let wire = publisher.export(&error, &call()).unwrap();
    let record = &wire.diagnostics[0];
    assert_eq!(record.code.0, "migra.storage.native_mutation_unresolved");
    let facts = record.facts.as_ref().unwrap();
    assert!(
        matches!(&facts.effect,EffectKnowledge::Unknown {evidence_refs} if evidence_refs.len()==1 && evidence_refs[0].subject=="original-stage")
    );
    assert_eq!(
        facts
            .request
            .as_ref()
            .unwrap()
            .operation_id
            .as_ref()
            .unwrap()
            .0,
        "operation-original"
    );
    assert_eq!(wire.retry, w::Retry::Never);
    assert!(!publisher.publication_failed());
}
#[test]
fn exhausted_archive_preserves_reserved_reporting_record_native_category_and_bounded_protected_causes()
 {
    let publisher = publisher(1, 1);
    for _ in 0..3 {
        let error = publisher.issue(request(catalog(CatalogErrorCode::Busy)));
        assert_eq!(error.code, ErrorCode::Unavailable);
        assert_eq!(error.phase, c::Phase::Reporting);
        let wire = publisher.export(&error, &call()).unwrap();
        assert_eq!(wire.diagnostics[0].code.0, "migra.reporting.failed");
    }
    assert!(publisher.publication_failed());
    let missing = publisher.take_unpublished();
    assert_eq!(missing.failures.len(), 1);
    assert_eq!(missing.omitted, 2);
    assert!(!missing.inaccessible);
    assert!(
        matches!(&missing.failures[0],StorePublicationFailure::Issue {original,reason:StorePublicationReason::Archive(_)} if matches!(&original.source, StoreFailureSource::Catalog(error) if error.code==CatalogErrorCode::Busy && error.message=="private-native-message-with-secret"))
    );
    assert!(
        publisher.publication_failed(),
        "draining causes must not resume a producer"
    );
}
#[test]
fn foreign_invocation_or_operation_and_tampered_diagnostics_cannot_be_exported_as_original() {
    let publisher = publisher(32, 2);
    let mut foreign = request(catalog(CatalogErrorCode::Busy));
    foreign.operation_id = Some(id("operation-other"));
    let error = publisher.issue(foreign);
    assert_eq!(error.phase, c::Phase::Reporting);
    assert!(matches!(
        publisher.take_unpublished().failures[0],
        StorePublicationFailure::Issue {
            reason: StorePublicationReason::ForeignContext,
            ..
        }
    ));
    let mut foreign_call = call();
    foreign_call.correlation_id = id("foreign-invocation");
    assert!(publisher.export(&error, &foreign_call).is_err());
    let mut error = publisher.issue(request(catalog(CatalogErrorCode::Corrupt)));
    error.diagnostics[0].message.push_str("changed");
    assert!(publisher.export(&error, &call()).is_err());
    assert!(publisher.publication_failed());
    assert!(
        matches!(&publisher.take_unpublished().failures[0],StorePublicationFailure::Export {original,..} if original.code==ErrorCode::Unavailable)
    );
}

#[test]
fn cold_original_diagnostics_retain_their_own_invocation_command_and_scope() {
    let publisher = publisher(32, 2);
    let original = publisher
        .catalog
        .codec_error(
            w::codec::CodecFailure::from(w::commands::CodecErrorCode::DuplicateKey),
            w::diagnostics::CodecDiagnosticSubject::UserRequest,
            w::Phase::BeforeDispatch,
            publisher.catalog.input_facts(
                OpaqueId("past-original-invocation".into()),
                Program::Migra,
                vec!["document".into(), "check".into()],
            ),
        )
        .unwrap();
    let diagnostics = publisher.archive.import(&original.diagnostics).unwrap();
    let error = PortError {
        code: ErrorCode::InvalidInput,
        diagnostics,
        retry: c::Retry::AfterInput,
        phase: c::Phase::BeforeDispatch,
    };
    let exported = publisher.export(&error, &call()).unwrap();
    assert_eq!(exported.diagnostics, original.diagnostics);
    assert!(!publisher.publication_failed());
}
