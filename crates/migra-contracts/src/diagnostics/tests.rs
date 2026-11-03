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
