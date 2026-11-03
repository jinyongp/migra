use super::*;
use crate::{codec::CodecFailure, commands::CodecErrorCode};
fn facts(catalog: &DiagnosticCatalog) -> DiagnosticFactsDto {
    catalog.input_facts(
        OpaqueId("invocation-test".into()),
        Program::Migra,
        vec!["version".into()],
    )
}

#[test]
fn codec_native_failure_publishes_registered_code_with_real_scope() {
    let catalog = DiagnosticCatalog::builtin().unwrap();
    let error = catalog
        .codec_error(
            CodecErrorCode::DuplicateKey.into(),
            CodecDiagnosticSubject::UserRequest,
            Phase::BeforeDispatch,
            facts(&catalog),
        )
        .unwrap();
    assert_eq!(error.diagnostics.len(), 1);
    assert_eq!(error.diagnostics[0].code.0, "migra.input.duplicate_key");
    assert_eq!(
        error.diagnostics[0].message,
        "The input contains a duplicate key."
    );
    assert_eq!(error.diagnostics[0].scope, DiagnosticScope::Invocation);
}

#[test]
fn missing_field_requires_declared_parameter_and_original_context() {
    let catalog = DiagnosticCatalog::builtin().unwrap();
    let mut failure: CodecFailure = CodecErrorCode::MissingField.into();
    failure.field = Some("/body/source".into());
    let error = catalog
        .codec_error(
            failure,
            CodecDiagnosticSubject::UserRequest,
            Phase::BeforeDispatch,
            facts(&catalog),
        )
        .unwrap();
    assert_eq!(
        error.diagnostics[0].message,
        "Required field /body/source is missing."
    );
    let mut altered = error.diagnostics[0].clone();
    altered
        .facts
        .as_mut()
        .unwrap()
        .context_slots
        .remove(&ContextSlot::Invocation);
    assert_eq!(
        catalog.validate(&altered, ObservationContext::OwnedContract),
        Err(DiagnosticPublicationError::InvalidFacts)
    );
    let mut altered = error.diagnostics[0].clone();
    altered.parameters.insert(
        "field".into(),
        DiagnosticParameterValue::TextSafe {
            value: "password\nsecret".into(),
        },
    );
    assert_eq!(
        catalog.validate(&altered, ObservationContext::OwnedContract),
        Err(DiagnosticPublicationError::InvalidParameters)
    );
}

#[test]
fn input_error_cannot_erase_existing_effects_or_change_phase() {
    let catalog = DiagnosticCatalog::builtin().unwrap();
    let mut original = facts(&catalog);
    original.effect = EffectKnowledge::Unknown {
        evidence_refs: vec![],
    };
    assert_eq!(
        catalog
            .codec_error(
                CodecErrorCode::DuplicateKey.into(),
                CodecDiagnosticSubject::UserRequest,
                Phase::BeforeDispatch,
                original
            )
            .unwrap_err(),
        DiagnosticPublicationError::InvalidFacts
    );
    assert_eq!(
        catalog
            .codec_error(
                CodecErrorCode::DuplicateKey.into(),
                CodecDiagnosticSubject::UserRequest,
                Phase::Reporting,
                facts(&catalog)
            )
            .unwrap_err(),
        DiagnosticPublicationError::InvalidFacts
    );
}

#[test]
fn known_original_revision_cannot_be_replaced_in_context_slots() {
    let catalog = DiagnosticCatalog::builtin().unwrap();
    let mut original = facts(&catalog);
    let request_id = OpaqueId("request-original".into());
    original.request = Some(RequestLink {
        request_id: request_id.clone(),
        operation_id: None,
        run_id: None,
        effect_ids: vec![],
        attempt_id: None,
        session_generation: None,
        expected_revision: Some(Revision("revision-original".into())),
        observed_revision: None,
    });
    original.context_slots.insert(
        ContextSlot::Request,
        ContextSlotValue::Observed {
            value: Box::new(ContextObservedValue::Identity {
                namespace: ContextSlot::Request,
                value: request_id,
            }),
        },
    );
    original.context_slots.insert(
        ContextSlot::ExpectedRevision,
        ContextSlotValue::Observed {
            value: Box::new(ContextObservedValue::Revision {
                value: Revision("different-revision".into()),
            }),
        },
    );
    assert_eq!(
        catalog
            .codec_error(
                CodecErrorCode::DuplicateKey.into(),
                CodecDiagnosticSubject::UserRequest,
                Phase::BeforeDispatch,
                original.clone()
            )
            .unwrap_err(),
        DiagnosticPublicationError::InvalidFacts
    );
    original.context_slots.insert(
        ContextSlot::ExpectedRevision,
        ContextSlotValue::Observed {
            value: Box::new(ContextObservedValue::Revision {
                value: Revision("revision-original".into()),
            }),
        },
    );
    assert!(
        catalog
            .codec_error(
                CodecErrorCode::DuplicateKey.into(),
                CodecDiagnosticSubject::UserRequest,
                Phase::BeforeDispatch,
                original
            )
            .is_ok()
    );
}
