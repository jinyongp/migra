//! Closed catalog publication with typed facts and redacted public parameters.
use crate::{
    catalog::{
        CatalogSource, ContextSlot, DiagnosticGroup, ParameterValidation, ParameterWireKind,
        SeverityPolicy,
    },
    *,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticPublicationError {
    InvalidCatalog,
    UnknownCode,
    InvalidParameters,
    InvalidFacts,
    InvalidLocation,
    InvalidSeverity,
    InvalidRetry,
    InvalidMessage,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationContext {
    OwnedContract,
    SubjectQuery,
    DeclaredPartialQuery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodecDiagnosticSubject {
    UserRequest,
    FixedArtifact,
    ProviderPayload,
    ResultEncoding,
}

pub struct DiagnosticEmission {
    pub code: DiagnosticCode,
    pub parameters: BTreeMap<String, DiagnosticParameterValue>,
    pub severity: Severity,
    pub phase: Phase,
    pub retry: Retry,
    pub facts: DiagnosticFactsDto,
    pub path: Location,
    pub related: Vec<Location>,
    pub observation: ObservationContext,
}

struct Definition {
    rules: DiagnosticGroup,
    template: String,
    parameters: BTreeMap<String, String>,
}
pub struct DiagnosticCatalog {
    source: CatalogSource,
    definitions: BTreeMap<String, Definition>,
    wire: std::sync::OnceLock<Result<jsonschema::Validator, DiagnosticPublicationError>>,
}

fn safe(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_control)
}
fn decimal(value: &str) -> Result<u64, DiagnosticPublicationError> {
    value
        .parse::<u64>()
        .ok()
        .filter(|n| n.to_string() == value)
        .ok_or(DiagnosticPublicationError::InvalidParameters)
}
fn location(value: &Location) -> Result<(), DiagnosticPublicationError> {
    let valid = match value {
        Location::None => true,
        Location::JsonPointer { pointer } => {
            let mut chars = pointer.chars();
            let mut valid = pointer.is_empty() || pointer.starts_with('/');
            while let Some(ch) = chars.next() {
                if ch.is_control() || (ch == '~' && !matches!(chars.next(), Some('0' | '1'))) {
                    valid = false;
                    break;
                }
            }
            valid
        }
        Location::SourceSpan { span } => {
            let (Ok(start), Ok(end), Ok(length)) = (
                decimal(&span.start_byte.0),
                decimal(&span.end_byte.0),
                decimal(&span.source.byte_length.0),
            ) else {
                return Err(DiagnosticPublicationError::InvalidLocation);
            };
            start <= end && end <= length
        }
    };
    if !valid {
        return Err(DiagnosticPublicationError::InvalidLocation);
    }
    Ok(())
}
fn placeholders(template: &str) -> Result<BTreeSet<String>, DiagnosticPublicationError> {
    let mut fields = BTreeSet::new();
    let mut chars = template.chars();
    while let Some(ch) = chars.next() {
        if ch == '}' {
            return Err(DiagnosticPublicationError::InvalidCatalog);
        }
        if ch != '{' {
            continue;
        }
        let mut field = String::new();
        let mut closed = false;
        for ch in chars.by_ref() {
            if ch == '}' {
                closed = true;
                break;
            }
            field.push(ch);
        }
        if !closed
            || field.is_empty()
            || !field
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(DiagnosticPublicationError::InvalidCatalog);
        }
        fields.insert(field);
    }
    Ok(fields)
}

impl DiagnosticCatalog {
    /// Facts for this invocation's input-admission boundary. Unknown identities
    /// stay explicitly unobserved; this creates no request/run/effect identity.
    pub fn input_facts(
        &self,
        invocation: OpaqueId,
        program: Program,
        command: Vec<String>,
    ) -> DiagnosticFactsDto {
        let mut context_slots: BTreeMap<_, _> = self
            .source
            .contexts
            .values()
            .flat_map(|p| p.slots.iter().copied())
            .map(|s| (s, ContextSlotValue::NotObserved))
            .collect();
        for (slot, value) in [
            (
                ContextSlot::Invocation,
                ContextObservedValue::Identity {
                    namespace: ContextSlot::Invocation,
                    value: invocation,
                },
            ),
            (
                ContextSlot::Command,
                ContextObservedValue::Command {
                    program,
                    path: command,
                },
            ),
            (
                ContextSlot::Phase,
                ContextObservedValue::Phase {
                    value: Phase::BeforeDispatch,
                },
            ),
            (
                ContextSlot::ResponsibilityScope,
                ContextObservedValue::Scope {
                    value: DiagnosticScope::Invocation,
                },
            ),
        ] {
            context_slots.insert(
                slot,
                ContextSlotValue::Observed {
                    value: Box::new(value),
                },
            );
        }
        let evidence_slots = self
            .source
            .evidence
            .values()
            .flat_map(|p| p.slots.iter().copied())
            .map(|s| (s, EvidenceSlotValue::NotObserved))
            .collect();
        DiagnosticFactsDto {
            origin: DiagnosticOrigin::Builtin {
                component: "migra-contracts".into(),
            },
            responsibility: DiagnosticScope::Invocation,
            authority_scope: None,
            request: None,
            dispatch: DispatchKnowledge::NotApplicable,
            effect: EffectKnowledge::None,
            condition: ConditionKnowledge::NotChecked,
            context_slots,
            evidence_slots,
            evidence_refs: vec![],
            missing_facts: vec![],
        }
    }

    pub fn codec_error(
        &self,
        failure: crate::codec::CodecFailure,
        subject: CodecDiagnosticSubject,
        phase: Phase,
        facts: DiagnosticFactsDto,
    ) -> Result<crate::commands::CodecError, DiagnosticPublicationError> {
        use crate::commands::CodecErrorCode as C;
        let mut parameters = BTreeMap::new();
        let mut text = |key: &str, value: String| {
            parameters.insert(key.into(), DiagnosticParameterValue::TextSafe { value });
        };
        let code = match subject {
            CodecDiagnosticSubject::ResultEncoding => {
                text("contract", "result_schema".into());
                "migra.reporting.serialization_failed"
            }
            CodecDiagnosticSubject::ProviderPayload => {
                text("contract", "provider_protocol".into());
                "migra.adapter.protocol_violation"
            }
            CodecDiagnosticSubject::FixedArtifact
                if !matches!(failure.code, C::UnsupportedContract | C::UnresolvedSchema) =>
            {
                "migra.storage.integrity_mismatch"
            }
            _ => match failure.code {
                C::InvalidUtf8 => "migra.input.invalid_utf8",
                C::DuplicateKey => "migra.input.duplicate_key",
                C::TrailingDocument => "migra.input.trailing_document",
                C::InvalidJson => "migra.input.invalid_json",
                C::UnknownField => "migra.input.unknown_field",
                C::MissingField => {
                    text(
                        "field",
                        failure
                            .field
                            .clone()
                            .ok_or(DiagnosticPublicationError::InvalidParameters)?,
                    );
                    "migra.input.missing_field"
                }
                C::InvalidType => {
                    text(
                        "schema",
                        failure
                            .schema
                            .as_ref()
                            .map_or("requested_schema", |s| s.id.as_str())
                            .into(),
                    );
                    "migra.input.schema_mismatch"
                }
                C::InvalidValue | C::NoncanonicalValue => {
                    text(
                        "field",
                        failure
                            .field
                            .clone()
                            .ok_or(DiagnosticPublicationError::InvalidParameters)?,
                    );
                    "migra.input.invalid_value"
                }
                C::UnsupportedContract => {
                    text("contract", "requested_contract".into());
                    "migra.input.unsupported_contract"
                }
                C::UnresolvedSchema => {
                    text("dependency", "exact_schema".into());
                    "migra.dependency.unavailable"
                }
                C::ResourceLimit => {
                    text("budget", "json_admission".into());
                    "migra.input.budget_exceeded"
                }
            },
        };
        if subject == CodecDiagnosticSubject::UserRequest
            && (phase != Phase::BeforeDispatch
                || facts.effect != EffectKnowledge::None
                || !matches!(
                    facts.dispatch,
                    DispatchKnowledge::NotApplicable | DispatchKnowledge::NotSent { .. }
                ))
        {
            return Err(DiagnosticPublicationError::InvalidFacts);
        }
        let retry = if code == "migra.dependency.unavailable" {
            Retry::AfterDependency
        } else if code.starts_with("migra.input.") && code != "migra.input.unsupported_contract" {
            Retry::AfterInput
        } else {
            Retry::Never
        };
        let diagnostic = self.issue(DiagnosticEmission {
            code: DiagnosticCode(code.into()),
            parameters,
            severity: Severity::Error,
            phase,
            retry,
            facts,
            path: Location::None,
            related: vec![],
            observation: ObservationContext::OwnedContract,
        })?;
        Ok(crate::commands::CodecError {
            code: failure.code,
            diagnostics: vec![diagnostic],
        })
    }
    pub fn builtin() -> Result<Self, DiagnosticPublicationError> {
        let source: CatalogSource =
            serde_json::from_str(include_str!("../catalog/diagnostics.json"))
                .map_err(|_| DiagnosticPublicationError::InvalidCatalog)?;
        if source.kind != "migra.diagnostic_catalog" || source.api_version != 1 {
            return Err(DiagnosticPublicationError::InvalidCatalog);
        }
        let mut definitions = BTreeMap::new();
        for (code, entry) in &source.diagnostics {
            let mut rules = source
                .groups
                .get(&entry.group)
                .ok_or(DiagnosticPublicationError::InvalidCatalog)?
                .clone();
            macro_rules! overrides { ($($field:ident),+) => { $(if let Some(value)=&entry.$field { rules.$field=value.clone(); })+ }; }
            overrides!(
                owner,
                allowed_severities,
                context,
                evidence,
                retry_policy,
                recovery_recipes,
                phases
            );
            if let Some(value) = entry.category {
                rules.category = value;
            }
            if let Some(value) = entry.default_severity {
                rules.default_severity = value;
            }
            if let Some(value) = entry.severity_policy {
                rules.severity_policy = value;
            }
            if !source.contexts.contains_key(&rules.context)
                || !source.evidence.contains_key(&rules.evidence)
                || !source.retry_policies.contains_key(&rules.retry_policy)
                || rules.phases.is_empty()
                || rules.allowed_severities.is_empty()
                || placeholders(&entry.template)? != entry.parameters.keys().cloned().collect()
                || entry
                    .parameters
                    .values()
                    .any(|p| !source.parameter_types.contains_key(p))
            {
                return Err(DiagnosticPublicationError::InvalidCatalog);
            }
            definitions.insert(
                code.clone(),
                Definition {
                    rules,
                    template: entry.template.clone(),
                    parameters: entry.parameters.clone(),
                },
            );
        }
        Ok(Self {
            source,
            definitions,
            wire: std::sync::OnceLock::new(),
        })
    }

    fn message(
        &self,
        definition: &Definition,
        parameters: &BTreeMap<String, DiagnosticParameterValue>,
    ) -> Result<String, DiagnosticPublicationError> {
        if parameters.keys().ne(definition.parameters.keys()) {
            return Err(DiagnosticPublicationError::InvalidParameters);
        }
        let mut rendered = BTreeMap::new();
        for (name, value) in parameters {
            let ty = &self.source.parameter_types[&definition.parameters[name]];
            let display = match value {
                DiagnosticParameterValue::TextSafe { value }
                    if ty.wire_kind == ParameterWireKind::TextSafe =>
                {
                    let valid = match ty.validation {
                        ParameterValidation::TrustedLabel => {
                            !value.is_empty()
                                && value
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
                        }
                        ParameterValidation::SchemaField => {
                            (value.starts_with('/') || value.starts_with("--"))
                                && value
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"/_~-".contains(&b))
                        }
                        ParameterValidation::RegisteredDiagnosticCode => {
                            self.definitions.contains_key(value)
                        }
                        ParameterValidation::ExactVersion => {
                            value.bytes().any(|b| b.is_ascii_digit())
                                && value
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
                        }
                        ParameterValidation::Unsigned64 => false,
                    };
                    if !valid {
                        return Err(DiagnosticPublicationError::InvalidParameters);
                    }
                    value.clone()
                }
                DiagnosticParameterValue::UIntBounded { value }
                    if ty.wire_kind == ParameterWireKind::UintBounded
                        && ty.validation == ParameterValidation::Unsigned64 =>
                {
                    decimal(&value.0)?;
                    value.0.clone()
                }
                _ => return Err(DiagnosticPublicationError::InvalidParameters),
            };
            rendered.insert(name.as_str(), display);
        }
        // One pass prevents substituted values from becoming template syntax.
        let mut message = String::new();
        let mut rest = definition.template.as_str();
        while let Some(start) = rest.find('{') {
            message.push_str(&rest[..start]);
            let tail = &rest[start + 1..];
            let end = tail
                .find('}')
                .ok_or(DiagnosticPublicationError::InvalidCatalog)?;
            message.push_str(
                rendered
                    .get(&tail[..end])
                    .ok_or(DiagnosticPublicationError::InvalidParameters)?,
            );
            rest = &tail[end + 1..];
        }
        message.push_str(rest);
        Ok(message)
    }

    pub fn issue(
        &self,
        emission: DiagnosticEmission,
    ) -> Result<CommandDiagnostic, DiagnosticPublicationError> {
        let definition = self
            .definitions
            .get(&emission.code.0)
            .ok_or(DiagnosticPublicationError::UnknownCode)?;
        let message = self.message(definition, &emission.parameters)?;
        let diagnostic = CommandDiagnostic {
            code: emission.code,
            severity: emission.severity,
            message,
            parameters: emission.parameters,
            path: emission.path,
            related: emission.related,
            redacted_details: BTreeMap::new(),
            scope: emission.facts.responsibility.clone(),
            retry: emission.retry,
            error: Some(CommandErrorSummary {
                category: definition.rules.category,
                phase: emission.phase,
            }),
            facts: Some(emission.facts),
        };
        self.validate(&diagnostic, emission.observation)?;
        Ok(diagnostic)
    }

    pub fn validate(
        &self,
        diagnostic: &CommandDiagnostic,
        observation: ObservationContext,
    ) -> Result<(), DiagnosticPublicationError> {
        let definition = self
            .definitions
            .get(&diagnostic.code.0)
            .ok_or(DiagnosticPublicationError::UnknownCode)?;
        let rules = &definition.rules;
        if !rules.allowed_severities.contains(&diagnostic.severity)
            || (diagnostic.severity != Severity::Error
                && !matches!(
                    (rules.severity_policy, observation),
                    (
                        SeverityPolicy::SubjectObservationOnly,
                        ObservationContext::SubjectQuery
                    ) | (
                        SeverityPolicy::PartialQueryOnly,
                        ObservationContext::DeclaredPartialQuery
                    )
                ))
        {
            return Err(DiagnosticPublicationError::InvalidSeverity);
        }
        let facts = diagnostic
            .facts
            .as_ref()
            .ok_or(DiagnosticPublicationError::InvalidFacts)?;
        if diagnostic.scope != facts.responsibility || !diagnostic.redacted_details.is_empty() {
            return Err(DiagnosticPublicationError::InvalidFacts);
        }
        if let Some(error) = &diagnostic.error {
            if error.category != rules.category || !rules.phases.contains(&error.phase) {
                return Err(DiagnosticPublicationError::InvalidFacts);
            }
        } else if diagnostic.severity == Severity::Error {
            return Err(DiagnosticPublicationError::InvalidFacts);
        }
        if !self.source.retry_policies[&rules.retry_policy]
            .eligible
            .contains(&diagnostic.retry)
        {
            return Err(DiagnosticPublicationError::InvalidRetry);
        }
        if !safe(&diagnostic.message)
            || diagnostic.message != self.message(definition, &diagnostic.parameters)?
        {
            return Err(DiagnosticPublicationError::InvalidMessage);
        }
        let wire = self
            .wire
            .get_or_init(|| {
                let schema: serde_json::Value = serde_json::from_str(include_str!(
                    "../schemas/command-diagnostic-v1.schema.json"
                ))
                .map_err(|_| DiagnosticPublicationError::InvalidCatalog)?;
                crate::codec::offline_validator(&schema)
                    .map_err(|_| DiagnosticPublicationError::InvalidCatalog)
            })
            .as_ref()
            .map_err(|error| *error)?;
        if !wire.is_valid(
            &serde_json::to_value(diagnostic)
                .map_err(|_| DiagnosticPublicationError::InvalidFacts)?,
        ) {
            return Err(DiagnosticPublicationError::InvalidFacts);
        }
        location(&diagnostic.path)?;
        for related in &diagnostic.related {
            location(related)?;
        }
        for slot in &self.source.contexts[&rules.context].slots {
            if !facts.context_slots.contains_key(slot) {
                return Err(DiagnosticPublicationError::InvalidFacts);
            }
        }
        for slot in &self.source.evidence[&rules.evidence].slots {
            if !facts.evidence_slots.contains_key(slot) {
                return Err(DiagnosticPublicationError::InvalidFacts);
            }
        }
        for slot in &self.source.context_slots.minimum {
            if !matches!(
                facts.context_slots.get(slot),
                Some(ContextSlotValue::Observed { .. })
            ) {
                return Err(DiagnosticPublicationError::InvalidFacts);
            }
        }
        for (slot, value) in &facts.context_slots {
            if let ContextSlotValue::Observed { value } = value {
                if !context_value(*slot, value, facts, diagnostic)? {
                    return Err(DiagnosticPublicationError::InvalidFacts);
                }
            }
        }
        if let Some(request) = &facts.request {
            for (slot, id) in [
                (ContextSlot::Request, Some(&request.request_id)),
                (ContextSlot::Operation, request.operation_id.as_ref()),
                (ContextSlot::Run, request.run_id.as_ref()),
                (ContextSlot::Attempt, request.attempt_id.as_ref()),
                (
                    ContextSlot::SessionGeneration,
                    request.session_generation.as_ref(),
                ),
            ] {
                if let (Some(expected), Some(actual)) = (id, facts.context_slots.get(&slot)) {
                    if !matches!(actual,ContextSlotValue::Observed { value } if matches!(value.as_ref(),ContextObservedValue::Identity { namespace,value } if *namespace==slot && value==expected))
                    {
                        return Err(DiagnosticPublicationError::InvalidFacts);
                    }
                }
            }
            for (slot, expected) in [
                (
                    ContextSlot::ExpectedRevision,
                    request.expected_revision.as_ref(),
                ),
                (
                    ContextSlot::ObservedRevision,
                    request.observed_revision.as_ref(),
                ),
            ] {
                if let (Some(expected), Some(actual)) = (expected, facts.context_slots.get(&slot)) {
                    if !matches!(actual,ContextSlotValue::Observed { value } if matches!(value.as_ref(),ContextObservedValue::Revision { value } if value==expected))
                    {
                        return Err(DiagnosticPublicationError::InvalidFacts);
                    }
                }
            }
        }
        for value in facts.evidence_slots.values() {
            if let EvidenceSlotValue::Available { evidence_refs } = value {
                if evidence_refs.is_empty() || evidence_refs.iter().any(|e| !safe(&e.subject)) {
                    return Err(DiagnosticPublicationError::InvalidFacts);
                }
            }
        }
        if matches!(&facts.dispatch,DispatchKnowledge::NotSent { evidence_refs }|DispatchKnowledge::Sent { evidence_refs } if evidence_refs.is_empty())
            || matches!(&facts.effect,EffectKnowledge::NotStarted { evidence_refs }|EffectKnowledge::Partial { evidence_refs }|EffectKnowledge::Complete { evidence_refs } if evidence_refs.is_empty())
            || matches!(&facts.condition,ConditionKnowledge::Satisfied { evidence_refs }|ConditionKnowledge::Unsatisfied { evidence_refs } if evidence_refs.is_empty())
        {
            return Err(DiagnosticPublicationError::InvalidFacts);
        }
        if rules.category == FailureCategory::Unknown
            && facts.request.is_none()
            && !facts.missing_facts.iter().any(|f| {
                f.kind == MissingFactKind::OriginalRequestMapping && f.scope == facts.responsibility
            })
        {
            return Err(DiagnosticPublicationError::InvalidFacts);
        }
        if matches!(facts.effect, EffectKnowledge::Unknown { .. })
            && observation == ObservationContext::OwnedContract
            && diagnostic.retry == Retry::SameRequest
        {
            return Err(DiagnosticPublicationError::InvalidRetry);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

fn context_value(
    slot: ContextSlot,
    value: &ContextObservedValue,
    facts: &DiagnosticFactsDto,
    diagnostic: &CommandDiagnostic,
) -> Result<bool, DiagnosticPublicationError> {
    use ContextObservedValue as V;
    use ContextSlot as S;
    Ok(match (slot, value) {
        (
            S::Invocation
            | S::Request
            | S::Project
            | S::Operation
            | S::Run
            | S::Effect
            | S::Attempt
            | S::SessionGeneration
            | S::RuntimeCatalog,
            V::Identity { namespace, value },
        ) => *namespace == slot && safe(&value.0),
        (S::Command, V::Command { path, .. }) => path.iter().all(|v| safe(v)),
        (S::Phase, V::Phase { value }) => diagnostic
            .error
            .as_ref()
            .is_none_or(|error| error.phase == *value),
        (S::ResponsibilityScope, V::Scope { value }) => *value == facts.responsibility,
        (S::BindingRevision | S::ExpectedRevision | S::ObservedRevision, V::Revision { value }) => {
            safe(&value.0)
        }
        (S::SourceSnapshot, V::Artifact { .. } | V::Source { .. }) => true,
        (S::SourceLocation, V::Location { value }) => {
            location(value)?;
            true
        }
        (S::PhysicalIdentity, V::Binding { .. }) | (S::Profile, V::Profile { .. }) => true,
        (
            S::Selection
            | S::Authority
            | S::Artifact
            | S::Closure
            | S::RuntimeRequirement
            | S::Query
            | S::Coverage
            | S::Subject,
            V::Artifact { .. },
        ) => true,
        (S::Subject, V::Identity { namespace, value }) => *namespace == slot && safe(&value.0),
        (S::ObservedAt, V::Timestamp { value }) => safe(value),
        _ => false,
    })
}
