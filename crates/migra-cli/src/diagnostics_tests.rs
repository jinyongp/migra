use super::*;
fn publisher() -> InvocationDiagnostics {
    InvocationDiagnostics::new(
        Arc::new(DiagnosticCatalog::builtin().unwrap()),
        OpaqueId("invocation-original".into()),
        None,
    )
    .unwrap()
}
#[test]
fn native_input_failures_publish_distinct_codes_with_real_invocation_and_no_target_claims() {
    let publisher = publisher();
    for (native, suffix, category) in [
        (
            Native::Missing,
            "source_missing",
            FailureCategory::Dependency,
        ),
        (
            Native::PermissionDenied,
            "source_denied",
            FailureCategory::Authority,
        ),
        (Native::Busy, "source_busy", FailureCategory::Dependency),
        (
            Native::IdentityChanged,
            "source_changed",
            FailureCategory::Conflict,
        ),
        (
            Native::Deadline,
            "source_deadline",
            FailureCategory::Dependency,
        ),
        (Native::Io, "source_unreadable", FailureCategory::Dependency),
        (
            Native::Unsupported,
            "source_unsupported",
            FailureCategory::Unsupported,
        ),
    ] {
        let issue = InputIssue::Native(migra_platform::input::InputFailure {
            code: native,
            os_code: Some(2),
        });
        let diagnostics = publisher.input(&issue).unwrap();
        let diagnostic = &diagnostics[0];
        assert_eq!(diagnostic.code.0, format!("migra.input.{suffix}"));
        assert_eq!(diagnostic.error.as_ref().unwrap().category, category);
        assert_eq!(diagnostic.scope, DiagnosticScope::Invocation);
        let facts = diagnostic.facts.as_ref().unwrap();
        assert_eq!(facts.effect, EffectKnowledge::None);
        assert_eq!(facts.dispatch, DispatchKnowledge::NotApplicable);
        assert!(facts.authority_scope.is_none());
        assert!(facts.request.is_none());
        assert!(facts.evidence_refs.is_empty());
        assert!(
            matches!(facts.context_slots.get(&catalog::ContextSlot::Invocation), Some(ContextSlotValue::Observed { value })
            if matches!(value.as_ref(), ContextObservedValue::Identity { value, .. } if value.0 == "invocation-original"))
        );
    }
}
#[test]
fn toml_syntax_and_utf8_and_budget_are_not_mislabeled_as_json_errors() {
    let publisher = publisher();
    use migra_authoring::AuthoringBoundaryFailure as A;
    for (kind, expected) in [
        (A::TomlSyntax, "migra.input.invalid_toml"),
        (A::InvalidUtf8, "migra.input.invalid_utf8"),
        (A::BudgetExceeded, "migra.input.budget_exceeded"),
        (A::UnknownSemanticField, "migra.input.unknown_field"),
        (A::ProjectInlineVersion, "migra.input.invalid"),
        (A::UnsafeInteger, "migra.input.unsafe_integer"),
    ] {
        let issue = InputIssue::Document(migra_authoring::toml::ReadFailure {
            kind,
            range: None,
            pointer: Some("/credential-do-not-echo".into()),
            related: vec![],
        });
        let diagnostics = publisher.input(&issue).unwrap();
        assert_eq!(diagnostics[0].code.0, expected);
        assert!(
            !serde_json::to_string(&diagnostics)
                .unwrap()
                .contains("credential-do-not-echo")
        );
    }
}
#[test]
fn boundary_labels_never_invent_input_values_and_already_published_diagnostics_are_preserved() {
    let publisher = publisher();
    let diagnostic = publisher
        .codec(
            migra_contracts::commands::CodecErrorCode::InvalidValue.into(),
            AdmissionBoundary::Arguments,
        )
        .unwrap();
    assert_eq!(
        diagnostic.diagnostics[0].parameters["contract"],
        DiagnosticParameterValue::TextSafe {
            value: "arguments".into()
        }
    );
    let original = diagnostic.diagnostics.clone();
    assert_eq!(
        publisher
            .failure(&diagnostic.into(), AdmissionBoundary::RequestDocument)
            .unwrap(),
        original
    );
    let foreign = InvocationDiagnostics::new(
        publisher.catalog.clone(),
        OpaqueId("other-invocation".into()),
        None,
    )
    .unwrap();
    let error: ParseFailure = publisher
        .codec(
            migra_contracts::commands::CodecErrorCode::InvalidJson.into(),
            AdmissionBoundary::RequestDocument,
        )
        .unwrap()
        .into();
    assert_eq!(
        foreign.failure(&error, AdmissionBoundary::RequestDocument),
        Err(Failure::InvalidFacts)
    );
    let command = publisher
        .codec(
            migra_contracts::commands::CodecErrorCode::InvalidValue.into(),
            AdmissionBoundary::CommandSelection,
        )
        .unwrap();
    assert_eq!(command.diagnostics[0].code.0, "migra.input.invalid_command");
}

#[test]
fn forbidden_config_version_diagnostics_use_the_actual_known_root_field_and_range() {
    let publisher = publisher();
    for field in documents::FORBIDDEN_PROJECT_VERSION_FIELDS {
        let raw = format!("{field}=1\nkind='migra.project'\n");
        let issue = migra_authoring::toml::read(
            raw.as_bytes(),
            migra_authoring::toml::ReadLimits::default(),
        )
        .unwrap_err();
        assert_eq!(
            issue.kind,
            migra_authoring::AuthoringBoundaryFailure::ProjectInlineVersion
        );
        assert_eq!(issue.pointer.as_deref(), Some(format!("/{field}").as_str()));
        assert!(issue.range.is_some());
        let diagnostic = publisher
            .input(&InputIssue::Document(issue))
            .unwrap()
            .remove(0);
        assert_eq!(diagnostic.code.0, "migra.input.forbidden_config_version");
        assert_eq!(
            diagnostic.parameters["field"],
            DiagnosticParameterValue::TextSafe {
                value: format!("/{field}")
            }
        );
    }
}

#[test]
fn selection_keeps_encoding_budget_and_unknown_flag_failures_distinct_from_command_paths() {
    let publisher = publisher();
    use commands::CodecErrorCode as C;
    for (code, expected) in [
        (C::ResourceLimit, "migra.input.budget_exceeded"),
        (C::InvalidUtf8, "migra.input.invalid_utf8"),
        (C::UnknownField, "migra.input.unknown_field"),
    ] {
        let result = publisher
            .codec(code.into(), AdmissionBoundary::CommandSelection)
            .unwrap();
        assert_eq!(result.code, code);
        assert_eq!(result.diagnostics[0].code.0, expected);
    }
}

#[test]
fn invalid_internal_policies_and_assessment_facts_are_not_attributed_to_user_input() {
    let publisher = publisher();
    for (cause, expected) in [
        (
            classifier::AssessmentError::InvalidPolicy,
            "migra.internal.unexpected",
        ),
        (
            classifier::AssessmentError::InvalidFacts("fixed producer invariant"),
            "migra.internal.invalid_result",
        ),
    ] {
        let failure: ParseFailure = cause.into();
        assert!(failure.cause.codec().is_none());
        let diagnostic = publisher
            .failure(&failure, AdmissionBoundary::StaticQuery)
            .unwrap()
            .remove(0);
        assert_eq!(diagnostic.code.0, expected);
        assert_eq!(
            diagnostic.error.unwrap().category,
            FailureCategory::Internal
        );
    }
}
