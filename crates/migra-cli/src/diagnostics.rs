//! Invocation admission publication only. No application/target effect facts
//! are inferred here, and arbitrary input values/paths/excerpts are not echoed.
use crate::{
    inputs::InputIssue,
    parse::{AdmissionCause, ParseFailure},
};
use migra_contracts::{
    codec::CodecFailure,
    commands::{CodecError, CommandSpec},
    diagnostics::{
        CodecDiagnosticSubject, DiagnosticCatalog, DiagnosticEmission,
        DiagnosticPublicationError as Failure, ObservationContext,
    },
    *,
};
use migra_platform::PlatformErrorCode as Native;
use std::{collections::BTreeMap, sync::Arc};

#[cfg(test)]
#[path = "diagnostics_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionBoundary {
    CommandSelection,
    Arguments,
    RequestDocument,
    StaticQuery,
}
impl AdmissionBoundary {
    fn label(self) -> &'static str {
        match self {
            Self::CommandSelection => "command",
            Self::Arguments => "arguments",
            Self::RequestDocument => "request",
            Self::StaticQuery => "query",
        }
    }
}
pub struct InvocationDiagnostics {
    catalog: Arc<DiagnosticCatalog>,
    invocation: OpaqueId,
    command: Vec<String>,
}
impl InvocationDiagnostics {
    /// `selected` is the actual registry selection; absent selection stays
    /// empty rather than copying an unrecognized or potentially secret argv.
    pub fn new(
        catalog: Arc<DiagnosticCatalog>,
        invocation: OpaqueId,
        selected: Option<&CommandSpec>,
    ) -> Result<Self, Failure> {
        if invocation.0.is_empty() || invocation.0.chars().any(char::is_control) {
            return Err(Failure::InvalidFacts);
        }
        if selected.is_some_and(|spec| spec.key.executable != Program::Migra) {
            return Err(Failure::InvalidFacts);
        }
        Ok(Self {
            catalog,
            invocation,
            command: selected
                .map(|spec| spec.key.path.clone())
                .unwrap_or_default(),
        })
    }
    fn facts(&self, component: &str) -> DiagnosticFactsDto {
        let mut facts = self.catalog.input_facts(
            self.invocation.clone(),
            Program::Migra,
            self.command.clone(),
        );
        facts.origin = DiagnosticOrigin::Builtin {
            component: component.into(),
        };
        facts
    }
    fn issue(
        &self,
        code: &str,
        parameters: BTreeMap<String, DiagnosticParameterValue>,
        retry: Retry,
        component: &str,
    ) -> Result<CommandDiagnostic, Failure> {
        self.catalog.issue(DiagnosticEmission {
            code: DiagnosticCode(code.into()),
            parameters,
            severity: Severity::Error,
            phase: Phase::BeforeDispatch,
            retry,
            facts: self.facts(component),
            path: Location::None,
            related: vec![],
            observation: ObservationContext::OwnedContract,
        })
    }
    /// A required host service failed before dispatch. Labels are supplied by
    /// composition, never taken from a URL, credential, native error or argv.
    pub fn dependency(&self, label: &'static str) -> Result<CommandDiagnostic, Failure> {
        self.issue(
            "migra.dependency.unavailable",
            BTreeMap::from([(
                "dependency".into(),
                DiagnosticParameterValue::TextSafe {
                    value: label.into(),
                },
            )]),
            Retry::AfterDependency,
            "migra-cli",
        )
    }
    /// A source-style validation result, distinct from target predicates. The
    /// application gate assesses exit5 from its actual comparison, not this code.
    pub fn format_required(
        &self,
        data: &cli::DocumentFormatData,
    ) -> Result<CommandDiagnostic, Failure> {
        if !data.changed
            || data.semantic_digest_before != data.semantic_digest_after
            || !matches!(data.written_revision, Nullable::Null)
        {
            return Err(Failure::InvalidFacts);
        }
        let mut facts = self.facts("migra-authoring");
        facts.context_slots.insert(
            catalog::ContextSlot::ObservedRevision,
            ContextSlotValue::Observed {
                value: Box::new(ContextObservedValue::Revision {
                    value: data.source_revision.clone(),
                }),
            },
        );
        self.catalog.issue(DiagnosticEmission {
            code: DiagnosticCode("migra.authoring.format_required".into()),
            parameters: BTreeMap::new(),
            severity: Severity::Error,
            phase: Phase::BeforeDispatch,
            retry: Retry::AfterInput,
            facts,
            path: Location::None,
            related: vec![],
            observation: ObservationContext::OwnedContract,
        })
    }
    pub fn codec(
        &self,
        cause: CodecFailure,
        boundary: AdmissionBoundary,
    ) -> Result<CodecError, Failure> {
        if matches!(boundary, AdmissionBoundary::CommandSelection)
            && matches!(
                cause.code,
                commands::CodecErrorCode::UnsupportedContract
                    | commands::CodecErrorCode::InvalidValue
            )
        {
            return Ok(CodecError {
                code: cause.code,
                diagnostics: vec![self.issue(
                    "migra.input.invalid_command",
                    BTreeMap::new(),
                    Retry::AfterInput,
                    "migra-cli",
                )?],
            });
        }
        if cause.field.is_none()
            && matches!(
                cause.code,
                commands::CodecErrorCode::InvalidValue
                    | commands::CodecErrorCode::NoncanonicalValue
                    | commands::CodecErrorCode::MissingField
            )
        {
            return Ok(CodecError {
                code: cause.code,
                diagnostics: vec![self.issue(
                    "migra.input.invalid",
                    BTreeMap::from([(
                        "contract".into(),
                        DiagnosticParameterValue::TextSafe {
                            value: boundary.label().into(),
                        },
                    )]),
                    Retry::AfterInput,
                    "migra-cli",
                )?],
            });
        }
        self.catalog.codec_error(
            cause,
            CodecDiagnosticSubject::UserRequest,
            Phase::BeforeDispatch,
            self.facts("migra-cli"),
        )
    }
    pub fn input(&self, issue: &InputIssue) -> Result<Vec<CommandDiagnostic>, Failure> {
        let text = |key: &str, value: &str| {
            BTreeMap::from([(
                key.into(),
                DiagnosticParameterValue::TextSafe {
                    value: value.into(),
                },
            )])
        };
        let mut parameters = BTreeMap::new();
        let (code, retry, component) = match issue {
            InputIssue::Native(issue) => match issue.code {
                Native::Missing => (
                    "migra.input.source_missing",
                    Retry::AfterDependency,
                    "migra-platform",
                ),
                Native::PermissionDenied => (
                    "migra.input.source_denied",
                    Retry::AfterDependency,
                    "migra-platform",
                ),
                Native::Busy | Native::AlreadyExists => (
                    "migra.input.source_busy",
                    Retry::AfterDependency,
                    "migra-platform",
                ),
                Native::IdentityChanged => (
                    "migra.input.source_changed",
                    Retry::AfterInput,
                    "migra-platform",
                ),
                Native::Deadline => (
                    "migra.input.source_deadline",
                    Retry::AfterDependency,
                    "migra-platform",
                ),
                Native::Unsupported => (
                    "migra.input.source_unsupported",
                    Retry::Never,
                    "migra-platform",
                ),
                Native::Io | Native::Corrupt => (
                    "migra.input.source_unreadable",
                    Retry::AfterDependency,
                    "migra-platform",
                ),
                Native::BudgetExceeded => {
                    parameters = text("budget", "explicit_input_bytes");
                    (
                        "migra.input.budget_exceeded",
                        Retry::AfterInput,
                        "migra-platform",
                    )
                }
                Native::InvalidPath => (
                    "migra.input.source_path_invalid",
                    Retry::AfterInput,
                    "migra-platform",
                ),
                Native::Internal => {
                    parameters = text("boundary", "explicit_input");
                    ("migra.internal.unexpected", Retry::Never, "migra-platform")
                }
            },
            InputIssue::Document(issue) => {
                use migra_authoring::AuthoringBoundaryFailure as A;
                let (code, retry) = match issue.kind {
                    A::InvalidUtf8 => ("migra.input.invalid_utf8", Retry::AfterInput),
                    A::TomlSyntax | A::UnsupportedTomlValue => {
                        ("migra.input.invalid_toml", Retry::AfterInput)
                    }
                    A::DuplicateDefinition => ("migra.input.duplicate_key", Retry::AfterInput),
                    A::UnknownSemanticField => ("migra.input.unknown_field", Retry::AfterInput),
                    A::BudgetExceeded => {
                        parameters = text("budget", "toml_admission");
                        ("migra.input.budget_exceeded", Retry::AfterInput)
                    }
                    A::UnsafeInteger => ("migra.input.unsafe_integer", Retry::AfterInput),
                    A::ProjectInlineVersion => {
                        if let Some(pointer) = issue.pointer.as_ref().filter(|pointer| {
                            documents::FORBIDDEN_PROJECT_VERSION_FIELDS
                                .iter()
                                .any(|field| pointer.as_str() == format!("/{field}"))
                        }) {
                            parameters = text("field", pointer);
                            ("migra.input.forbidden_config_version", Retry::AfterInput)
                        } else {
                            parameters = text("contract", "versionless_project");
                            ("migra.input.invalid", Retry::AfterInput)
                        }
                    }
                    A::UnknownDocumentKind | A::UnsupportedDslVersion => {
                        parameters = text("contract", "document_profile");
                        ("migra.input.unsupported_contract", Retry::Never)
                    }
                    A::TypeMismatch => {
                        parameters = text("schema", "authored_document");
                        ("migra.input.schema_mismatch", Retry::AfterInput)
                    }
                    _ => {
                        parameters = text("boundary", "authored_document");
                        ("migra.internal.unexpected", Retry::Never)
                    }
                };
                (code, retry, "migra-authoring")
            }
        };
        Ok(vec![self.issue(code, parameters, retry, component)?])
    }
    pub fn failure(
        &self,
        error: &ParseFailure,
        boundary: AdmissionBoundary,
    ) -> Result<Vec<CommandDiagnostic>, Failure> {
        if !error.diagnostics.is_empty() {
            for diagnostic in &error.diagnostics {
                self.catalog
                    .validate(diagnostic, ObservationContext::OwnedContract)?;
                if !matches!(diagnostic.facts.as_ref().and_then(|facts| facts.context_slots.get(&catalog::ContextSlot::Invocation)),
                    Some(ContextSlotValue::Observed { value }) if matches!(value.as_ref(), ContextObservedValue::Identity { namespace: catalog::ContextSlot::Invocation, value } if value == &self.invocation))
                {
                    return Err(Failure::InvalidFacts);
                }
            }
            return Ok(error.diagnostics.clone());
        }
        match &error.cause {
            AdmissionCause::Codec(cause) => Ok(self.codec(cause.clone(), boundary)?.diagnostics),
            AdmissionCause::Input(issue) => self.input(issue),
            AdmissionCause::Assessment(cause) => {
                let (code, parameters) = match cause {
                    classifier::AssessmentError::InvalidPolicy => (
                        "migra.internal.unexpected",
                        BTreeMap::from([(
                            "boundary".into(),
                            DiagnosticParameterValue::TextSafe {
                                value: "assessment.policy".into(),
                            },
                        )]),
                    ),
                    classifier::AssessmentError::InvalidFacts(_) => {
                        ("migra.internal.invalid_result", BTreeMap::new())
                    }
                };
                Ok(vec![self.issue(
                    code,
                    parameters,
                    Retry::Never,
                    "migra-cli",
                )?])
            }
        }
    }
}
