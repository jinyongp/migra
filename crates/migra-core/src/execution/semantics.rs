use super::*;
use crate::execution_reports::{
    ExecutionReportValidator, ReportContext, ReportEvidenceVerifier, ReportLimits,
};
use std::collections::BTreeSet;

pub const OPERATION_DIGEST_DOMAIN: &str = "migra/operation/1/jcs-rfc8785-v1";

/// Trusted fixed-memory validation. Authenticate exact descriptor/payload/schema
/// bytes, runtime/capability conformance, canonical operation digest and evidence
/// provenance. Manifest validation also binds the candidate, recipe, lowered
/// units, role/container support and original binding identities. Program/secret
/// checks use already authenticated policy/clock observations, never I/O here.
/// Caller-authored wire reports, matching hashes and receipt presence alone are
/// not attestations. Selecting this implementation belongs to trusted host code.
pub trait ExecutionEvidenceVerifier: ReportEvidenceVerifier {
    fn program(&self, program: &TrustedProgram) -> Result<(), Diagnostics>;
    fn operation(
        &self,
        operation: &Operation,
        descriptor: &AdapterDescriptor,
        profile: &RuntimeProfileRef,
        evidence: &ArtifactRef,
    ) -> Result<Digest, Diagnostics>;
    fn manifest(&self, manifest: &ExecutionManifest) -> Result<(), Diagnostics>;
    /// Retrieve the actual admitted context from the original private attempt
    /// owner. Never reconstruct expected request/target/unit facts from a report.
    fn original_attempt(&self, attempt: &AttemptRef) -> Result<ReportContext, Diagnostics>;
    fn secret_metadata(&self, metadata: &SecretMetadata) -> Result<(), Diagnostics>;
}
pub struct ExecutionLimits {
    pub max_program_entries: usize,
    pub max_program_bytes: usize,
    pub max_descriptor_entries: usize,
    pub max_payload_nodes: usize,
    pub max_payload_depth: usize,
    pub max_payload_bytes: usize,
    pub max_manifest_entries: usize,
    pub reports: ReportLimits,
}
pub struct StandardExecutionSemantics<V> {
    verifier: V,
    limits: ExecutionLimits,
}
impl<V> StandardExecutionSemantics<V> {
    pub fn new(verifier: V, limits: ExecutionLimits) -> Self {
        Self { verifier, limits }
    }
}
fn diagnostic(code: &str, message: &str) -> Diagnostics {
    vec![Diagnostic {
        code: StandardScalars
            .name(code.into())
            .expect("fixed diagnostic code"),
        severity: Severity::Error,
        message: message.into(),
        path: Location::None,
        related: vec![],
        redacted_details: BTreeMap::new(),
    }]
}
fn invalid(message: &str) -> Diagnostics {
    diagnostic("migra.input.invalid_value", message)
}
fn exhausted(message: &str) -> Diagnostics {
    diagnostic("migra.input.budget_exceeded", message)
}
fn spend(remaining: &mut usize, amount: usize) -> Result<(), Diagnostics> {
    *remaining = remaining
        .checked_sub(amount)
        .ok_or_else(|| exhausted("Execution validation exceeds its explicit budget."))?;
    Ok(())
}
fn unique<T: PartialEq>(values: &[T]) -> bool {
    values
        .iter()
        .enumerate()
        .all(|(i, v)| !values[..i].contains(v))
}
struct PayloadBudget {
    nodes: usize,
    depth: usize,
    bytes: usize,
}
impl PayloadBudget {
    fn expression(&mut self, expression: &ValueExpr) -> Result<(), Diagnostics> {
        spend(&mut self.nodes, 1)?;
        if let ValueExpr::Literal { value } = expression {
            let mut pending = vec![(value, 1usize)];
            while let Some((value, depth)) = pending.pop() {
                spend(&mut self.nodes, 1)?;
                if depth > self.depth {
                    return Err(exhausted("The operation value exceeds its nesting budget."));
                }
                match value {
                    PublicValue::String(v) => spend(&mut self.bytes, v.len())?,
                    PublicValue::List(items) => {
                        if items.len().saturating_add(pending.len()) > self.nodes {
                            return Err(exhausted("The operation value exceeds its node budget."));
                        }
                        pending.extend(items.iter().map(|v| (v, depth + 1)));
                    }
                    PublicValue::Object(items) => {
                        if items.len().saturating_add(pending.len()) > self.nodes {
                            return Err(exhausted("The operation value exceeds its node budget."));
                        }
                        for (name, value) in items {
                            spend(&mut self.bytes, name.len())?;
                            pending.push((value, depth + 1));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
    fn payload(&mut self, payload: &SchemaBoundPayload) -> Result<(), Diagnostics> {
        spend(&mut self.nodes, 1)?;
        for (pointer, expression) in &payload.bindings {
            spend(&mut self.bytes, pointer.as_str().len())?;
            self.expression(expression)?;
        }
        Ok(())
    }
    fn operation(&mut self, operation: &Operation) -> Result<(), Diagnostics> {
        spend(&mut self.nodes, operation.effects.len())?;
        spend(&mut self.nodes, operation.required_capabilities.len())?;
        self.payload(&operation.payload)?;
        self.recovery(&operation.recovery)
    }
    fn recovery(&mut self, recovery: &RecoveryContract) -> Result<(), Diagnostics> {
        match recovery {
            RecoveryContract::ProviderIdempotency {
                key_input, lookup, ..
            } => {
                self.expression(key_input)?;
                self.payload(lookup)?;
            }
            RecoveryContract::EffectProbe { probe, .. } => self.payload(probe)?,
            RecoveryContract::ResumableExecutor { protocol, .. } => self.payload(protocol)?,
            _ => {}
        }
        Ok(())
    }
    fn assertion(&mut self, assertion: &AssertStep) -> Result<(), Diagnostics> {
        spend(&mut self.nodes, assertion.coverage.required_facets.len())?;
        if let Expectation::Typed { predicate, .. } = &assertion.expect {
            self.payload(predicate)?;
        }
        Ok(())
    }
    fn atomic(&mut self, atomic: &AtomicStep) -> Result<(), Diagnostics> {
        for value in atomic.bindings.values() {
            self.expression(value)?;
        }
        for output in atomic.outputs.values() {
            self.expression(&output.source)?;
        }
        Ok(())
    }
    fn batch(&mut self, batch: &BatchStep) -> Result<(), Diagnostics> {
        for value in batch.bindings.values() {
            self.expression(value)?;
        }
        self.payload(&batch.iterator)?;
        self.expression(&batch.identity.source_version)?;
        self.payload(&batch.identity.source_set_policy)?;
        self.recovery(&batch.checkpoint.recovery)?;
        self.payload(&batch.termination.predicate)?;
        spend(
            &mut self.nodes,
            batch.termination.required_coverage.required_facets.len(),
        )?;
        Ok(())
    }
}
struct BorrowedVerifier<'a, V>(&'a V);
impl<V: ReportEvidenceVerifier> ReportEvidenceVerifier for BorrowedVerifier<'_, V> {
    fn dispatch(
        &self,
        context: &ReportContext,
        report: &DispatchReport,
    ) -> Result<(), Diagnostics> {
        self.0.dispatch(context, report)
    }
    fn observation(
        &self,
        context: &ReportContext,
        report: &EffectObservation,
    ) -> Result<(), Diagnostics> {
        self.0.observation(context, report)
    }
}
impl<V: ExecutionEvidenceVerifier> StandardExecutionSemantics<V> {
    fn reports(&self) -> ExecutionReportValidator<BorrowedVerifier<'_, V>> {
        ExecutionReportValidator::new(
            BorrowedVerifier(&self.verifier),
            ReportLimits {
                max_coverage_entries: self.limits.reports.max_coverage_entries,
                max_evidence: self.limits.reports.max_evidence,
                max_diagnostics: self.limits.reports.max_diagnostics,
            },
        )
    }
    fn payload_budget(&self) -> PayloadBudget {
        PayloadBudget {
            nodes: self.limits.max_payload_nodes,
            depth: self.limits.max_payload_depth,
            bytes: self.limits.max_payload_bytes,
        }
    }
    fn bound_operation(
        &self,
        operation: &ValidatedOperation,
        target: &TargetBinding,
    ) -> Result<(), Diagnostics> {
        if operation.operation.resource != target.resource_name
            || operation.profile != target.profile
            || operation.descriptor != target.profile.descriptor
        {
            return Err(invalid(
                "A lowered operation differs from its original resource/profile binding.",
            ));
        }
        Ok(())
    }
}
impl<V: ExecutionEvidenceVerifier> ExecutionSemantics for StandardExecutionSemantics<V> {
    fn validate_program(&self, program: &TrustedProgram) -> Result<(), Diagnostics> {
        let mut entries = self.limits.max_program_entries;
        let mut bytes = self.limits.max_program_bytes;
        spend(&mut entries, program.arguments.len())?;
        spend(&mut entries, program.environment_names.len())?;
        spend(&mut entries, program.public_environment.len())?;
        let mut names = BTreeSet::new();
        for name in &program.environment_names {
            spend(&mut bytes, name.len())?;
            if name.is_empty() || name.contains(['\0', '=']) || !names.insert(name) {
                return Err(invalid(
                    "The program environment allow list contains an invalid or duplicate name.",
                ));
            }
        }
        for argument in &program.arguments {
            spend(&mut bytes, argument.len())?;
            if argument.contains('\0') {
                return Err(invalid("A program argument contains NUL."));
            }
        }
        for (name, value) in &program.public_environment {
            spend(&mut bytes, name.len())?;
            spend(&mut bytes, value.len())?;
            if !names.contains(name) || value.contains('\0') {
                return Err(invalid(
                    "A public environment value is outside the explicit allow list or contains NUL.",
                ));
            }
        }
        self.verifier.program(program)
    }
    fn operation_view<'a>(&self, operation: &'a ValidatedOperation) -> ValidatedOperationView<'a> {
        ValidatedOperationView {
            operation: &operation.operation,
            operation_digest: &operation.operation_digest,
            descriptor: &operation.descriptor,
            profile: &operation.profile,
            validation_evidence: &operation.validation_evidence,
        }
    }
    fn validate_coverage(&self, coverage: &Coverage) -> Result<(), Diagnostics> {
        self.reports().coverage(coverage)
    }
    fn validate_operation(
        &self,
        operation: Operation,
        descriptor: &AdapterDescriptor,
        profile: &RuntimeProfileRef,
        evidence: ArtifactRef,
    ) -> Result<ValidatedOperation, Diagnostics> {
        let mut entries = self.limits.max_descriptor_entries;
        spend(&mut entries, descriptor.operations.len())?;
        spend(&mut entries, descriptor.profiles.len())?;
        spend(&mut entries, descriptor.roles.len())?;
        if descriptor.adapter_id != profile.adapter_id
            || descriptor.roles.is_empty()
            || !unique(&descriptor.roles)
        {
            return Err(invalid(
                "The adapter identity or declared roles differ from the selected profile.",
            ));
        }
        let mut operations = BTreeSet::new();
        let mut selected = None;
        for item in &descriptor.operations {
            spend(&mut entries, item.roles.len())?;
            let qualified = format!("{}.{}", item.key.namespace.as_str(), item.key.name.as_str());
            if !operations.insert((qualified.clone(), item.key.semantic_revision.get()))
                || item.roles.is_empty()
                || !unique(&item.roles)
                || item.roles.iter().any(|r| !descriptor.roles.contains(r))
            {
                return Err(invalid(
                    "The adapter contains ambiguous operation identities or incompatible roles.",
                ));
            }
            if qualified == operation.r#type.as_str()
                && item.key.semantic_revision == operation.version
            {
                selected = Some(item);
            }
        }
        let Some(selected) = selected else {
            return Err(invalid(
                "The exact operation type/revision is absent from this adapter.",
            ));
        };
        let mut profiles = BTreeSet::new();
        let mut active = None;
        for item in &descriptor.profiles {
            spend(&mut entries, item.operations.len())?;
            spend(&mut entries, item.capabilities.len())?;
            if !profiles.insert(&item.profile) {
                return Err(invalid("The adapter repeats an exact runtime profile."));
            }
            let mut keys = BTreeSet::new();
            for key in &item.operations {
                let qualified = format!("{}.{}", key.namespace.as_str(), key.name.as_str());
                if !operations.contains(&(qualified.clone(), key.semantic_revision.get()))
                    || !keys.insert((qualified, key.semantic_revision.get()))
                {
                    return Err(invalid(
                        "The profile repeats an operation or references an undeclared operation.",
                    ));
                }
            }
            let mut capabilities = BTreeSet::new();
            for capability in &item.capabilities {
                if !capabilities.insert(&capability.name) {
                    return Err(invalid("The profile repeats a capability name."));
                }
            }
            if &item.profile == profile {
                active = Some((item, keys));
            }
        }
        let Some((active, keys)) = active else {
            return Err(invalid(
                "The complete selected runtime profile is absent from this adapter.",
            ));
        };
        if !keys.contains(&(
            operation.r#type.as_str().to_owned(),
            operation.version.get(),
        )) || operation.payload.schema != selected.payload_schema
            || operation
                .output
                .as_ref()
                .is_some_and(|o| Some(&o.r#type.schema) != selected.output_schema.as_ref())
            || (operation.completion == CompletionRequirement::StateSatisfaction
                && !selected.supports_state_satisfaction)
        {
            return Err(invalid(
                "The operation payload/output/completion contract is not supported by this exact profile.",
            ));
        }
        for required in &operation.required_capabilities {
            if !active.capabilities.iter().any(|c| {
                &c.name == required
                    && c.declared
                    && matches!(c.conformance, ConformanceDeclaration::Recorded { .. })
            }) {
                return Err(invalid(
                    "A required capability lacks declared, recorded conformance in this profile.",
                ));
            }
        }
        self.payload_budget().operation(&operation)?;
        let operation_digest = self
            .verifier
            .operation(&operation, descriptor, profile, &evidence)?;
        if operation_digest.domain().as_str() != OPERATION_DIGEST_DOMAIN {
            return Err(diagnostic(
                "migra.storage.integrity_mismatch",
                "The operation attestation returned a digest from another semantic domain.",
            ));
        }
        Ok(ValidatedOperation {
            operation,
            operation_digest,
            descriptor: profile.descriptor.clone(),
            profile: profile.clone(),
            validation_evidence: evidence,
            _validated: (),
        })
    }
    fn validate_manifest(&self, manifest: &ExecutionManifest) -> Result<(), Diagnostics> {
        let mut entries = self.limits.max_manifest_entries;
        spend(&mut entries, manifest.resources.len())?;
        spend(&mut entries, manifest.units.len())?;
        spend(&mut entries, manifest.preconditions.len())?;
        spend(&mut entries, manifest.recipe.resources.len())?;
        spend(&mut entries, manifest.recipe.inputs.len())?;
        spend(&mut entries, manifest.recipe.secrets.len())?;
        spend(&mut entries, manifest.recipe.obligations.len())?;
        if manifest.execution_version.get() != 1 {
            return Err(invalid("This reader supports execution version 1."));
        }
        let mut payloads = self.payload_budget();
        for input in &manifest.recipe.inputs {
            if let Some(value) = &input.default {
                payloads.expression(value)?;
            }
        }
        spend(&mut entries, manifest.recipe.reverse.len())?;
        for reverse in &manifest.recipe.reverse {
            spend(&mut entries, reverse.retained_assets.len())?;
            for prerequisite in &reverse.prerequisites {
                payloads.payload(prerequisite)?;
            }
        }
        for operation in recipe_operations(&manifest.recipe, &mut entries, &mut payloads)? {
            payloads.operation(operation)?;
        }
        let qualified =
            crate::check_recipe_structure(&manifest.recipe).map_err(|e| e.diagnostics)?;
        let recipe_paths: BTreeSet<_> = qualified.iter().map(|s| &s.path).collect();
        let resources: BTreeMap<_, _> = manifest
            .resources
            .iter()
            .map(|r| (&r.resource_name, r))
            .collect();
        if resources.len() != manifest.resources.len()
            || resources.len() != manifest.recipe.resources.len()
            || manifest
                .recipe
                .resources
                .iter()
                .any(|r| !resources.contains_key(&r.name))
        {
            return Err(invalid(
                "Execution resources must bind every declared recipe resource exactly once.",
            ));
        }
        let mut paths = BTreeSet::new();
        let mut effects = BTreeSet::new();
        let mut namespaces = BTreeSet::new();
        for unit in &manifest.units {
            spend(&mut entries, unit.needs.len())?;
            if !recipe_paths.contains(&unit.step)
                || !paths.insert(&unit.step)
                || resources
                    .get(&unit.target.resource_name)
                    .is_none_or(|r| **r != unit.target)
            {
                return Err(invalid(
                    "A planned unit repeats a step or differs from its exact recipe resource binding.",
                ));
            }
            match &unit.template {
                UnitTemplate::Fixed {
                    unit: fixed,
                    effect_id,
                } => {
                    if !effects.insert(effect_id) {
                        return Err(invalid(
                            "Fixed execution effects require unique original identities.",
                        ));
                    }
                    match fixed {
                        ExecutionUnit::Single { operation }
                        | ExecutionUnit::MetadataTransition { operation, .. }
                        | ExecutionUnit::BatchChunk { operation, .. } => {
                            self.bound_operation(operation, &unit.target)?;
                            payloads.operation(&operation.operation)?;
                        }
                        ExecutionUnit::AtomicGroup {
                            members,
                            resource_name,
                        } => {
                            spend(&mut entries, members.len())?;
                            if members.is_empty() || resource_name != &unit.target.resource_name {
                                return Err(invalid(
                                    "An atomic group requires members on its bound resource.",
                                ));
                            }
                            for member in members {
                                let operation = match member {
                                    AtomicMember::Invoke { operation } => operation,
                                    AtomicMember::Assert { probe, .. } => probe,
                                };
                                self.bound_operation(operation, &unit.target)?;
                                payloads.operation(&operation.operation)?;
                                if operation.operation.transaction
                                    == TransactionRequirement::Forbidden
                                {
                                    return Err(invalid(
                                        "An atomic group cannot include an operation that forbids a transaction.",
                                    ));
                                }
                            }
                        }
                    }
                }
                UnitTemplate::Batch {
                    controller,
                    operations,
                    effect_namespace,
                } => {
                    spend(&mut entries, operations.len())?;
                    if operations.is_empty()
                        || controller.budget.batch_size == 0
                        || controller.budget.concurrency == 0
                        || !namespaces.insert(effect_namespace)
                    {
                        return Err(invalid(
                            "A batch requires bounded progress and a unique effect namespace.",
                        ));
                    }
                    payloads.batch(controller)?;
                    for operation in batch_operations(controller, &mut entries, &mut payloads)? {
                        payloads.operation(operation)?;
                    }
                    for operation in operations {
                        self.bound_operation(operation, &unit.target)?;
                        payloads.operation(&operation.operation)?;
                    }
                }
            }
        }
        let mut predecessors = BTreeMap::new();
        let mut successors: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for unit in &manifest.units {
            let needs: BTreeSet<_> = unit.needs.iter().collect();
            if needs.len() != unit.needs.len()
                || needs.contains(&unit.step)
                || needs.iter().any(|p| !paths.contains(p))
            {
                return Err(invalid(
                    "Execution dependencies must name distinct other planned units.",
                ));
            }
            for predecessor in &needs {
                successors.entry(*predecessor).or_default().push(&unit.step);
            }
            predecessors.insert(&unit.step, needs.len());
        }
        let mut ready: Vec<_> = predecessors
            .iter()
            .filter_map(|(path, count)| (*count == 0).then_some(*path))
            .collect();
        let mut visited = BTreeSet::new();
        while let Some(path) = ready.pop() {
            if !visited.insert(path) {
                continue;
            }
            if let Some(children) = successors.get(path) {
                for child in children {
                    let count = predecessors.get_mut(child).expect("known planned unit");
                    *count -= 1;
                    if *count == 0 {
                        ready.push(*child);
                    }
                }
            }
        }
        if visited.len() != manifest.units.len() {
            return Err(invalid("Planned execution dependencies contain a cycle."));
        }
        let mut preconditions = BTreeSet::new();
        if manifest
            .preconditions
            .iter()
            .any(|p| !preconditions.insert(&p.id))
        {
            return Err(invalid("Execution preconditions repeat an identity."));
        }
        self.verifier.manifest(manifest)
    }
    fn validate_dispatch_report(&self, report: &DispatchReport) -> Result<(), Diagnostics> {
        let context = self.verifier.original_attempt(&report.attempt)?;
        self.reports().dispatch(&context, report)
    }
    fn validate_observation(&self, observation: &EffectObservation) -> Result<(), Diagnostics> {
        let context = self.verifier.original_attempt(&observation.attempt)?;
        self.reports().observation(&context, observation)
    }
    fn validate_secret_metadata(&self, metadata: &SecretMetadata) -> Result<(), Diagnostics> {
        if metadata.evidence.len() > self.limits.reports.max_evidence {
            return Err(exhausted(
                "Secret metadata evidence exceeds its explicit budget.",
            ));
        }
        if metadata.evidence.is_empty()
            || metadata.evidence.iter().collect::<BTreeSet<_>>().len() != metadata.evidence.len()
        {
            return Err(invalid(
                "Secret metadata requires nonempty unique provenance evidence.",
            ));
        }
        match &metadata.purpose {
            ExecutionSecretPurpose::Semantic {
                provider_version, ..
            } => {
                if provider_version.len() > self.limits.max_program_bytes {
                    return Err(exhausted(
                        "The secret provider version exceeds its byte budget.",
                    ));
                }
                if provider_version.is_empty() || provider_version.contains('\0') {
                    return Err(invalid(
                        "Semantic secret metadata requires an exact provider version.",
                    ));
                }
            }
            ExecutionSecretPurpose::Authentication {
                audience,
                allowed_actions,
                ..
            } => {
                if audience.len() > self.limits.max_program_bytes
                    || allowed_actions.len() > self.limits.max_program_entries
                {
                    return Err(exhausted(
                        "Authentication metadata exceeds its explicit budget.",
                    ));
                }
                if audience.is_empty()
                    || audience.contains('\0')
                    || allowed_actions.is_empty()
                    || allowed_actions.iter().collect::<BTreeSet<_>>().len()
                        != allowed_actions.len()
                {
                    return Err(invalid(
                        "Authentication metadata requires an audience and unique nonempty actions.",
                    ));
                }
            }
        }
        self.verifier.secret_metadata(metadata)
    }
}
fn recipe_operations<'a>(
    recipe: &'a RecipeIr,
    remaining: &mut usize,
    payloads: &mut PayloadBudget,
) -> Result<Vec<&'a Operation>, Diagnostics> {
    fn atomic<'a>(
        value: &'a AtomicStep,
        output: &mut Vec<&'a Operation>,
        remaining: &mut usize,
        payloads: &mut PayloadBudget,
    ) -> Result<(), Diagnostics> {
        spend(remaining, value.steps.len())?;
        payloads.atomic(value)?;
        for step in &value.steps {
            output.push(match step {
                AtomicChild::Invoke(v) => &v.operation,
                AtomicChild::Assert(v) => {
                    payloads.assertion(v)?;
                    &v.probe
                }
            });
        }
        Ok(())
    }
    spend(remaining, recipe.steps.len())?;
    let mut operations = Vec::new();
    for step in &recipe.steps {
        match step {
            Step::Invoke(v) => operations.push(&v.operation),
            Step::Assert(v) => {
                payloads.assertion(v)?;
                operations.push(&v.probe);
            }
            Step::Atomic(v) => atomic(v, &mut operations, remaining, payloads)?,
            Step::Batch(v) => {
                payloads.batch(v)?;
                spend(remaining, v.body.len())?;
                for child in &v.body {
                    match child {
                        BatchChild::Invoke(v) => operations.push(&v.operation),
                        BatchChild::Assert(v) => {
                            payloads.assertion(v)?;
                            operations.push(&v.probe);
                        }
                        BatchChild::Atomic(v) => atomic(v, &mut operations, remaining, payloads)?,
                    }
                }
            }
        }
    }
    Ok(operations)
}
fn batch_operations<'a>(
    batch: &'a BatchStep,
    remaining: &mut usize,
    payloads: &mut PayloadBudget,
) -> Result<Vec<&'a Operation>, Diagnostics> {
    spend(remaining, batch.body.len())?;
    let mut operations = Vec::new();
    for child in &batch.body {
        match child {
            BatchChild::Invoke(v) => operations.push(&v.operation),
            BatchChild::Assert(v) => {
                payloads.assertion(v)?;
                operations.push(&v.probe);
            }
            BatchChild::Atomic(v) => {
                spend(remaining, v.steps.len())?;
                payloads.atomic(v)?;
                for child in &v.steps {
                    match child {
                        AtomicChild::Invoke(v) => operations.push(&v.operation),
                        AtomicChild::Assert(v) => {
                            payloads.assertion(v)?;
                            operations.push(&v.probe);
                        }
                    }
                }
            }
        }
    }
    Ok(operations)
}

#[cfg(test)]
mod tests;
