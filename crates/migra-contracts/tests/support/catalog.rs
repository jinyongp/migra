//! Development-only validation. These helpers are not a product registry loader.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use migra_contracts::catalog::*;
use migra_contracts::{
    CommandDiagnostic, ConditionKnowledge, ContextObservedValue, ContextSlotValue,
    DiagnosticFactsDto, DiagnosticParameterValue, DispatchKnowledge, EffectKnowledge,
    EvidenceSlotValue, FailureCategory, Location, MissingFactKind, Phase, Retry, Severity,
};
use serde_json::Value;

pub const CATALOG: &str = include_str!("../../catalog/diagnostics.toml");

#[derive(Clone, Debug)]
pub struct ExpandedDiagnostic {
    pub rules: DiagnosticGroup,
    pub summary: String,
    pub template: String,
    pub parameters: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct ExpandedCatalog {
    pub source: CatalogSource,
    pub diagnostics: BTreeMap<String, ExpandedDiagnostic>,
}

/// Taplo's parser alone does not reject duplicate keys; DOM validation is required.
pub fn toml_value(source: &str) -> Result<Value, String> {
    let parsed = taplo::parser::parse(source);
    if !parsed.errors.is_empty() {
        return Err(format!("TOML syntax: {:?}", parsed.errors));
    }
    let dom = parsed.into_dom();
    dom.validate()
        .map_err(|errors| format!("TOML semantics: {errors:?}"))?;
    serde_json::to_value(dom).map_err(|e| e.to_string())
}

pub fn parse_catalog(source: &str) -> Result<CatalogSource, String> {
    serde_json::from_value(toml_value(source)?).map_err(|e| e.to_string())
}

pub fn load_catalog() -> Result<ExpandedCatalog, String> {
    validate_catalog(parse_catalog(CATALOG)?)
}

fn require(ok: bool, message: impl Into<String>, errors: &mut Vec<String>) {
    if !ok {
        errors.push(message.into());
    }
}

fn unique<T: PartialEq>(values: &[T]) -> bool {
    values
        .iter()
        .enumerate()
        .all(|(i, v)| !values[..i].contains(v))
}

pub fn valid_code(code: &str) -> bool {
    let parts: Vec<_> = code.split('.').collect();
    parts.len() == 3
        && parts[0] == "migra"
        && parts[1..].iter().all(|p| {
            p.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

fn identifier(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn safe_text(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(char::is_control)
}

pub fn template_parameters(template: &str) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    let mut open: Option<String> = None;
    for ch in template.chars() {
        match (ch, open.as_mut()) {
            ('{', None) => open = Some(String::new()),
            ('{', Some(_)) => return Err("nested template placeholder".into()),
            ('}', None) => return Err("unmatched closing template brace".into()),
            ('}', Some(_)) => {
                let name = open.take().expect("open placeholder");
                if !identifier(&name) {
                    return Err("invalid template placeholder".into());
                }
                names.insert(name);
            }
            (c, Some(name)) => name.push(c),
            _ => {}
        }
    }
    if open.is_some() {
        return Err("unclosed template placeholder".into());
    }
    Ok(names)
}

fn expand(group: &DiagnosticGroup, entry: &DiagnosticEntry) -> DiagnosticGroup {
    DiagnosticGroup {
        owner: entry.owner.clone().unwrap_or_else(|| group.owner.clone()),
        category: entry.category.unwrap_or(group.category),
        default_severity: entry.default_severity.unwrap_or(group.default_severity),
        allowed_severities: entry
            .allowed_severities
            .clone()
            .unwrap_or_else(|| group.allowed_severities.clone()),
        severity_policy: entry.severity_policy.unwrap_or(group.severity_policy),
        context: entry
            .context
            .clone()
            .unwrap_or_else(|| group.context.clone()),
        evidence: entry
            .evidence
            .clone()
            .unwrap_or_else(|| group.evidence.clone()),
        retry_policy: entry
            .retry_policy
            .clone()
            .unwrap_or_else(|| group.retry_policy.clone()),
        recovery_recipes: entry
            .recovery_recipes
            .clone()
            .unwrap_or_else(|| group.recovery_recipes.clone()),
        phases: entry.phases.clone().unwrap_or_else(|| group.phases.clone()),
    }
}

fn validate_rules(
    name: &str,
    rules: &DiagnosticGroup,
    source: &CatalogSource,
    errors: &mut Vec<String>,
) {
    const OWNERS: &[&str] = &[
        "migra-core",
        "migra-platform",
        "migra-contracts",
        "migra-app",
        "migra-catalog",
        "migra-authoring",
        "migra-adapter-postgres",
        "migra-release",
        "migra-store",
        "migra-host",
        "migra-cli",
        "migra-installer",
    ];
    require(
        OWNERS.contains(&rules.owner.as_str()),
        format!("{name}: unknown owner"),
        errors,
    );
    require(
        source.categories.contains(&rules.category),
        format!("{name}: undeclared category"),
        errors,
    );
    require(
        !rules.allowed_severities.is_empty() && unique(&rules.allowed_severities),
        format!("{name}: invalid severity set"),
        errors,
    );
    require(
        rules.allowed_severities.contains(&rules.default_severity),
        format!("{name}: default severity is not allowed"),
        errors,
    );
    if rules
        .allowed_severities
        .iter()
        .any(|s| *s != Severity::Error)
    {
        require(
            matches!(
                rules.severity_policy,
                SeverityPolicy::SubjectObservationOnly | SeverityPolicy::PartialQueryOnly
            ),
            format!("{name}: non-error severity lacks explicit observation policy"),
            errors,
        );
    }
    require(
        !rules.phases.is_empty()
            && unique(&rules.phases)
            && rules.phases.iter().all(|p| source.phases.contains(p)),
        format!("{name}: invalid phase set"),
        errors,
    );
    require(
        source.contexts.contains_key(&rules.context),
        format!("{name}: missing context profile"),
        errors,
    );
    require(
        source.evidence.contains_key(&rules.evidence),
        format!("{name}: missing evidence profile"),
        errors,
    );
    require(
        source.retry_policies.contains_key(&rules.retry_policy),
        format!("{name}: missing retry policy"),
        errors,
    );
    require(
        !rules.recovery_recipes.is_empty()
            && unique(&rules.recovery_recipes)
            && rules
                .recovery_recipes
                .iter()
                .all(|r| source.recovery_recipes.contains_key(r)),
        format!("{name}: invalid recovery recipe closure"),
        errors,
    );
}

pub fn validate_catalog(source: CatalogSource) -> Result<ExpandedCatalog, String> {
    let mut errors = Vec::new();
    require(
        source.kind == "migra.diagnostic_catalog"
            && source.api_version == 1
            && source.status == "specified",
        "invalid catalog identity/version/status",
        &mut errors,
    );
    require(
        source.default_locale == "en",
        "catalog requires the fixed English source locale",
        &mut errors,
    );
    require(
        source.code_pattern == r"^migra\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$",
        "code grammar changed",
        &mut errors,
    );
    let categories = [
        FailureCategory::Input,
        FailureCategory::Unsupported,
        FailureCategory::Authority,
        FailureCategory::Conflict,
        FailureCategory::Execution,
        FailureCategory::Unknown,
        FailureCategory::Incomplete,
        FailureCategory::Dependency,
        FailureCategory::Internal,
    ];
    require(
        source.categories.len() == categories.len()
            && unique(&source.categories)
            && categories.iter().all(|c| source.categories.contains(c)),
        "category universe must remain the agreed nine categories",
        &mut errors,
    );
    let phases = [
        Phase::BeforeDispatch,
        Phase::Observation,
        Phase::Materialization,
        Phase::Reporting,
    ];
    require(
        source.phases.len() == phases.len()
            && unique(&source.phases)
            && phases.iter().all(|p| source.phases.contains(p)),
        "phase universe must remain the agreed four phases",
        &mut errors,
    );
    require(
        !source.diagnostics.is_empty() && !source.groups.is_empty(),
        "empty catalog",
        &mut errors,
    );
    require(
        source
            .diagnostics
            .contains_key(&source.unknown_provider_code),
        "unknown-provider fallback is not registered",
        &mut errors,
    );
    require(
        source.unknown_consumer_code_policy == "preserve_observed_facts_disable_automatic_action",
        "unsafe unknown consumer policy",
        &mut errors,
    );
    require(
        !source.generation.implemented,
        "contract source must not claim a product runtime registry implemented",
        &mut errors,
    );
    for text in [
        &source.template_contract.grammar,
        &source.template_contract.parameter_rule,
        &source.template_contract.escaping,
        &source.template_contract.localization,
        &source.template_contract.machine_branching,
        &source.context_slots.observed_values,
        &source.evidence_contract.available,
        &source.evidence_contract.unknown_rule,
        &source.evidence_contract.scope,
    ] {
        require(
            safe_text(text),
            "missing or unsafe contract metadata",
            &mut errors,
        );
    }
    require(
        unique(&source.template_contract.forbidden_values)
            && source
                .template_contract
                .forbidden_values
                .iter()
                .any(|s| s == "credential")
            && source
                .template_contract
                .forbidden_values
                .iter()
                .any(|s| s == "raw_exception"),
        "unsafe public parameter exclusions",
        &mut errors,
    );
    let context_states = [
        ContextAvailability::Observed,
        ContextAvailability::NotCreated,
        ContextAvailability::NotObserved,
        ContextAvailability::Withheld,
        ContextAvailability::Unavailable,
        ContextAvailability::NotApplicable,
    ];
    require(
        source.context_slots.states.len() == context_states.len()
            && unique(&source.context_slots.states)
            && context_states
                .iter()
                .all(|s| source.context_slots.states.contains(s)),
        "invalid context availability universe",
        &mut errors,
    );
    let minimum = [
        ContextSlot::Invocation,
        ContextSlot::Command,
        ContextSlot::Phase,
        ContextSlot::ResponsibilityScope,
    ];
    require(
        source.context_slots.minimum.len() == minimum.len()
            && unique(&source.context_slots.minimum)
            && minimum
                .iter()
                .all(|s| source.context_slots.minimum.contains(s)),
        "invalid minimum context slots",
        &mut errors,
    );
    for (name, profile) in &source.contexts {
        require(
            identifier(name)
                && unique(&profile.slots)
                && minimum.iter().all(|s| profile.slots.contains(s)),
            format!("{name}: context does not contain the minimum unique slots"),
            &mut errors,
        );
    }
    let evidence_states = [
        EvidenceAvailability::Available,
        EvidenceAvailability::NotObserved,
        EvidenceAvailability::Unavailable,
        EvidenceAvailability::Withheld,
        EvidenceAvailability::NotApplicable,
    ];
    require(
        source.evidence_contract.states.len() == evidence_states.len()
            && unique(&source.evidence_contract.states)
            && evidence_states
                .iter()
                .all(|s| source.evidence_contract.states.contains(s)),
        "invalid evidence availability universe",
        &mut errors,
    );
    for (name, profile) in &source.evidence {
        require(
            identifier(name) && !profile.slots.is_empty() && unique(&profile.slots),
            format!("{name}: empty/duplicate evidence profile slots"),
            &mut errors,
        );
    }
    let execution_context = [
        ContextSlot::Request,
        ContextSlot::Run,
        ContextSlot::Effect,
        ContextSlot::Attempt,
        ContextSlot::SessionGeneration,
        ContextSlot::Authority,
        ContextSlot::Profile,
    ];
    require(
        source
            .contexts
            .get("execution")
            .is_some_and(|p| execution_context.iter().all(|s| p.slots.contains(s))),
        "execution profile must retain original mapping/session/authority/profile slots",
        &mut errors,
    );
    let execution_evidence = [
        EvidenceSlot::OriginalMapping,
        EvidenceSlot::DispatchBoundary,
        EvidenceSlot::EffectObservation,
        EvidenceSlot::ReceiptObservation,
        EvidenceSlot::GuardObservation,
        EvidenceSlot::OutputObservation,
    ];
    require(
        source
            .evidence
            .get("execution")
            .is_some_and(|p| execution_evidence.iter().all(|s| p.slots.contains(s))),
        "execution evidence must retain dispatch/effect/receipt/guard/output availability",
        &mut errors,
    );
    for (name, ty) in &source.parameter_types {
        let compatible = matches!(
            (ty.validation, ty.wire_kind),
            (
                ParameterValidation::Unsigned64,
                ParameterWireKind::UintBounded
            ) | (
                ParameterValidation::TrustedLabel
                    | ParameterValidation::SchemaField
                    | ParameterValidation::RegisteredDiagnosticCode
                    | ParameterValidation::ExactVersion,
                ParameterWireKind::TextSafe
            )
        );
        require(
            identifier(name) && compatible && safe_text(&ty.description),
            format!("{name}: invalid parameter type"),
            &mut errors,
        );
        require(
            !ty.allow_unavailable,
            format!("{name}: unavailable parameter display has no registered projection"),
            &mut errors,
        );
    }
    for (name, retry) in &source.retry_policies {
        require(
            identifier(name)
                && !retry.eligible.is_empty()
                && unique(&retry.eligible)
                && safe_text(&retry.rule),
            format!("{name}: invalid retry policy"),
            &mut errors,
        );
    }
    if let Some(policy) = source.retry_policies.get("reconcile_original") {
        require(
            !policy.eligible.contains(&Retry::SameRequest),
            "reconcile-first profile cannot allow direct same-request replay",
            &mut errors,
        );
    } else {
        errors.push("missing reconcile_original policy".into());
    }
    for (name, recovery) in &source.recovery_recipes {
        require(
            identifier(name)
                && !recovery.steps.is_empty()
                && recovery.steps.iter().all(|s| safe_text(s)),
            format!("{name}: empty/unsafe recovery recipe"),
            &mut errors,
        );
    }
    for (name, group) in &source.groups {
        validate_rules(name, group, &source, &mut errors);
    }
    let mut expanded = BTreeMap::new();
    for (code, entry) in &source.diagnostics {
        require(
            valid_code(code),
            format!("{code}: invalid qualified code"),
            &mut errors,
        );
        require(
            safe_text(&entry.summary) && safe_text(&entry.template),
            format!("{code}: unsafe/empty template or summary"),
            &mut errors,
        );
        let Some(group) = source.groups.get(&entry.group) else {
            errors.push(format!("{code}: missing group"));
            continue;
        };
        let rules = expand(group, entry);
        validate_rules(code, &rules, &source, &mut errors);
        match template_parameters(&entry.template) {
            Ok(params) => require(
                params == entry.parameters.keys().cloned().collect(),
                format!("{code}: template/parameter mismatch"),
                &mut errors,
            ),
            Err(e) => errors.push(format!("{code}: {e}")),
        }
        for (name, ty) in &entry.parameters {
            require(
                identifier(name)
                    && !source.template_contract.forbidden_values.contains(name)
                    && source.parameter_types.contains_key(ty),
                format!("{code}: invalid parameter declaration"),
                &mut errors,
            );
        }
        expanded.insert(
            code.clone(),
            ExpandedDiagnostic {
                rules,
                summary: entry.summary.clone(),
                template: entry.template.clone(),
                parameters: entry.parameters.clone(),
            },
        );
    }
    let mut mapping_keys = BTreeSet::new();
    for mapping in &source.legacy_mappings {
        require(
            mapping_keys.insert((
                mapping.source_namespace,
                mapping.source_code.clone(),
                mapping.predicate,
            )),
            "duplicate scoped native mapping",
            &mut errors,
        );
        require(
            identifier(&mapping.source_code),
            "invalid native reason identifier",
            &mut errors,
        );
        let Some(target) = expanded.get(&mapping.target) else {
            errors.push("native mapping target is not registered".into());
            continue;
        };
        require(
            mapping
                .parameter_sources
                .keys()
                .eq(target.parameters.keys()),
            "native mapping parameter sources do not match its target",
            &mut errors,
        );
        if mapping.predicate == MappingPredicate::PossibleEffectAfterDispatch {
            require(
                mapping.target == "migra.execution.outcome_unknown",
                "possible dispatch cannot map to input admission rejection",
                &mut errors,
            );
        }
        if mapping.predicate == MappingPredicate::InputBudgetBeforeDispatch {
            require(
                mapping.target == "migra.input.budget_exceeded",
                "input budget mapping has changed meaning",
                &mut errors,
            );
        }
    }
    if errors.is_empty() {
        Ok(ExpandedCatalog {
            source,
            diagnostics: expanded,
        })
    } else {
        Err(errors.join("\n"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationContext {
    OwnedContract,
    SubjectQuery,
    DeclaredPartialQuery,
}

fn canonical_u64(value: &str) -> Result<u64, String> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| "unsigned decimal is out of range")?;
    if parsed.to_string() != value {
        return Err("noncanonical unsigned decimal".into());
    }
    Ok(parsed)
}

pub fn validate_location(location: &Location) -> Result<(), String> {
    match location {
        Location::None => Ok(()),
        Location::SourceSpan { span } => {
            let start = canonical_u64(&span.start_byte.0)?;
            let end = canonical_u64(&span.end_byte.0)?;
            let length = canonical_u64(&span.source.byte_length.0)?;
            if start > end || end > length {
                return Err("source span exceeds its fixed source bytes".into());
            }
            Ok(())
        }
        Location::JsonPointer { pointer } => {
            if !pointer.is_empty() && !pointer.starts_with('/') {
                return Err("invalid JSON pointer prefix".into());
            }
            let mut chars = pointer.chars();
            while let Some(ch) = chars.next() {
                if ch.is_control() {
                    return Err("unsafe JSON pointer control character".into());
                }
                if ch == '~' && !matches!(chars.next(), Some('0' | '1')) {
                    return Err("invalid JSON pointer escape".into());
                }
            }
            Ok(())
        }
    }
}

fn validate_slots(
    catalog: &ExpandedCatalog,
    spec: &ExpandedDiagnostic,
    diagnostic: &CommandDiagnostic,
    facts: &DiagnosticFactsDto,
) -> Result<(), String> {
    for slot in &catalog.source.contexts[&spec.rules.context].slots {
        if !facts.context_slots.contains_key(slot) {
            return Err(format!("required context slot {slot:?} is missing"));
        }
    }
    for slot in &catalog.source.evidence[&spec.rules.evidence].slots {
        if !facts.evidence_slots.contains_key(slot) {
            return Err(format!("required evidence slot {slot:?} is missing"));
        }
    }
    for slot in &catalog.source.context_slots.minimum {
        if !matches!(
            facts.context_slots.get(slot),
            Some(ContextSlotValue::Observed { .. })
        ) {
            return Err(format!(
                "known invocation context {slot:?} must be observed"
            ));
        }
    }
    for (slot, observation) in &facts.context_slots {
        let ContextSlotValue::Observed { value } = observation else {
            continue;
        };
        let correct_kind = match (slot, value.as_ref()) {
            (
                ContextSlot::Invocation
                | ContextSlot::Request
                | ContextSlot::Project
                | ContextSlot::Operation
                | ContextSlot::Run
                | ContextSlot::Effect
                | ContextSlot::Attempt
                | ContextSlot::SessionGeneration
                | ContextSlot::RuntimeCatalog,
                ContextObservedValue::Identity { namespace, value },
            ) => namespace == slot && safe_text(&value.0),
            (ContextSlot::Command, ContextObservedValue::Command { path, .. }) => {
                path.iter().all(|p| safe_text(p))
            }
            (ContextSlot::Phase, ContextObservedValue::Phase { value }) => {
                diagnostic.error.as_ref().is_none_or(|e| e.phase == *value)
            }
            (ContextSlot::ResponsibilityScope, ContextObservedValue::Scope { value }) => {
                *value == facts.responsibility
            }
            (
                ContextSlot::BindingRevision
                | ContextSlot::ExpectedRevision
                | ContextSlot::ObservedRevision,
                ContextObservedValue::Revision { value },
            ) => safe_text(&value.0),
            (
                ContextSlot::SourceSnapshot,
                ContextObservedValue::Artifact { .. } | ContextObservedValue::Source { .. },
            ) => true,
            (ContextSlot::SourceLocation, ContextObservedValue::Location { value }) => {
                validate_location(value)?;
                true
            }
            (ContextSlot::PhysicalIdentity, ContextObservedValue::Binding { .. }) => true,
            (ContextSlot::Profile, ContextObservedValue::Profile { .. }) => true,
            (
                ContextSlot::Selection
                | ContextSlot::Authority
                | ContextSlot::Artifact
                | ContextSlot::Closure
                | ContextSlot::RuntimeRequirement
                | ContextSlot::Query
                | ContextSlot::Coverage,
                ContextObservedValue::Artifact { .. },
            ) => true,
            (ContextSlot::Subject, ContextObservedValue::Artifact { .. }) => true,
            (ContextSlot::Subject, ContextObservedValue::Identity { namespace, value }) => {
                *namespace == ContextSlot::Subject && safe_text(&value.0)
            }
            (ContextSlot::ObservedAt, ContextObservedValue::Timestamp { value }) => {
                let schema = serde_json::json!({"type": "string", "format": "date-time"});
                let validator = jsonschema::options()
                    .should_validate_formats(true)
                    .build(&schema)
                    .map_err(|e| e.to_string())?;
                validator.is_valid(&Value::String(value.clone()))
            }
            _ => false,
        };
        if !correct_kind {
            return Err(format!("context slot {slot:?} has the wrong typed value"));
        }
    }
    if let Some(request) = &facts.request {
        for (slot, value) in [
            (ContextSlot::Request, Some(&request.request_id)),
            (ContextSlot::Operation, request.operation_id.as_ref()),
            (ContextSlot::Run, request.run_id.as_ref()),
            (ContextSlot::Attempt, request.attempt_id.as_ref()),
            (
                ContextSlot::SessionGeneration,
                request.session_generation.as_ref(),
            ),
        ] {
            if let (Some(expected), Some(actual)) = (value, facts.context_slots.get(&slot))
                && !matches!(actual, ContextSlotValue::Observed { value } if matches!(value.as_ref(), ContextObservedValue::Identity { namespace, value } if *namespace == slot && value == expected))
            {
                return Err(format!(
                    "known original mapping {slot:?} is contradicted or hidden"
                ));
            }
        }
    }
    for evidence in facts.evidence_slots.values() {
        if let EvidenceSlotValue::Available { evidence_refs } = evidence {
            if evidence_refs.is_empty() {
                return Err("available evidence slot must contain references".into());
            }
            if evidence_refs.iter().any(|r| !safe_text(&r.subject)) {
                return Err("evidence reference requires a subject".into());
            }
        }
    }
    Ok(())
}

/// Strict by default: a warning/info requires an explicit observation context.
pub fn validate_diagnostic(
    catalog: &ExpandedCatalog,
    diagnostic: &CommandDiagnostic,
) -> Result<(), String> {
    validate_diagnostic_for(catalog, diagnostic, ObservationContext::OwnedContract)
}

pub fn validate_diagnostic_for(
    catalog: &ExpandedCatalog,
    diagnostic: &CommandDiagnostic,
    context: ObservationContext,
) -> Result<(), String> {
    let code = &diagnostic.code.0;
    let spec = catalog
        .diagnostics
        .get(code)
        .ok_or("unregistered diagnostic code")?;
    let facts = match catalog.source.facts_requirement {
        FactsRequirement::Required => diagnostic
            .facts
            .as_ref()
            .ok_or("registered diagnostics require explicit typed facts and slot availability")?,
    };
    if !spec.rules.allowed_severities.contains(&diagnostic.severity) {
        return Err("severity not allowed for code".into());
    }
    if diagnostic.severity != Severity::Error {
        let allowed = matches!(
            (spec.rules.severity_policy, context),
            (
                SeverityPolicy::SubjectObservationOnly,
                ObservationContext::SubjectQuery
            ) | (
                SeverityPolicy::PartialQueryOnly,
                ObservationContext::DeclaredPartialQuery
            )
        );
        if !allowed {
            return Err(
                "non-error severity is not permitted in this command responsibility".into(),
            );
        }
    }
    if let Some(error) = &diagnostic.error {
        if error.category != spec.rules.category || !spec.rules.phases.contains(&error.phase) {
            return Err("diagnostic category/phase disagrees with registry".into());
        }
    } else if diagnostic.severity == Severity::Error {
        return Err("error severity requires category and phase".into());
    }
    let policy = &catalog.source.retry_policies[&spec.rules.retry_policy];
    if !policy.eligible.contains(&diagnostic.retry) {
        return Err("retry is not eligible for this diagnostic policy".into());
    }
    if diagnostic.parameters.keys().ne(spec.parameters.keys()) {
        return Err("diagnostic parameter names do not match registry".into());
    }
    let mut expected_message = spec.template.clone();
    for (name, value) in &diagnostic.parameters {
        let ty = &catalog.source.parameter_types[&spec.parameters[name]];
        match value {
            DiagnosticParameterValue::Unavailable { .. } if ty.allow_unavailable => {
                return Err(
                    "no display projection is registered for unavailable parameters".into(),
                );
            }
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
                            && safe_text(value)
                            && value
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"/_~-".contains(&b))
                    }
                    ParameterValidation::RegisteredDiagnosticCode => {
                        catalog.diagnostics.contains_key(value)
                    }
                    ParameterValidation::ExactVersion => {
                        !value.is_empty()
                            && value
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
                            && value.bytes().any(|b| b.is_ascii_digit())
                    }
                    ParameterValidation::Unsigned64 => false,
                };
                if !valid {
                    return Err(format!("{name}: invalid public parameter value"));
                }
            }
            DiagnosticParameterValue::UIntBounded { value }
                if ty.wire_kind == ParameterWireKind::UintBounded
                    && ty.validation == ParameterValidation::Unsigned64 =>
            {
                if value
                    .0
                    .parse::<u64>()
                    .ok()
                    .is_none_or(|n| n.to_string() != value.0)
                {
                    return Err("noncanonical or out-of-range unsigned parameter".into());
                }
            }
            _ => return Err(format!("{name}: wrong tagged parameter kind")),
        }
        let display = match value {
            DiagnosticParameterValue::TextSafe { value } => value.as_str(),
            DiagnosticParameterValue::UIntBounded { value } => value.0.as_str(),
            _ => return Err("no display projection is registered for this parameter kind".into()),
        };
        expected_message = expected_message.replace(&format!("{{{name}}}"), display);
    }
    if !safe_text(&diagnostic.message) {
        return Err("unsafe/empty rendered message".into());
    }
    if diagnostic.message != expected_message {
        return Err("message does not match the registered fixed English template".into());
    }
    if !diagnostic.redacted_details.is_empty() {
        return Err("no public legacy detail keys are registered for this catalog".into());
    }
    validate_location(&diagnostic.path)?;
    for location in &diagnostic.related {
        validate_location(location)?;
    }
    validate_slots(catalog, spec, diagnostic, facts)?;
    {
        if facts.request.is_none()
            && spec.rules.category == FailureCategory::Unknown
            && !facts
                .missing_facts
                .iter()
                .any(|f| f.kind == MissingFactKind::OriginalRequestMapping)
        {
            return Err("unknown must preserve original mapping or state its absence".into());
        }
        for refs in match &facts.dispatch {
            DispatchKnowledge::NotSent { evidence_refs }
            | DispatchKnowledge::Sent { evidence_refs } => Some(evidence_refs),
            _ => None,
        }
        .into_iter()
        {
            if refs.is_empty() {
                return Err("confirmed dispatch fact requires evidence".into());
            }
        }
        match &facts.effect {
            EffectKnowledge::Complete { evidence_refs }
            | EffectKnowledge::Partial { evidence_refs }
            | EffectKnowledge::NotStarted { evidence_refs }
                if evidence_refs.is_empty() =>
            {
                return Err("confirmed effect fact requires evidence".into());
            }
            _ => {}
        }
        match &facts.condition {
            ConditionKnowledge::Satisfied { evidence_refs }
            | ConditionKnowledge::Unsatisfied { evidence_refs }
                if evidence_refs.is_empty() =>
            {
                return Err("confirmed predicate fact requires evidence".into());
            }
            _ => {}
        }
        if matches!(facts.effect, EffectKnowledge::Unknown { .. })
            && context == ObservationContext::OwnedContract
            && diagnostic.retry == Retry::SameRequest
        {
            return Err("unknown owned effect cannot authorize direct request replay".into());
        }
    }
    Ok(())
}
